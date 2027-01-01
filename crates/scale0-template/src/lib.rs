//! Templates: a ready-made way to deploy (ENG-17).
//!
//! A template is a directory with a `scale0.toml`, `.scale0/template.json` and, where it has code,
//! a `Dockerfile`. This crate reads and checks one, generates its secrets, writes it into a
//! project and takes a newer version of it. Nothing here knows any one app.
//!
//! The file operations block; callers on an async runtime wrap them in `spawn_blocking`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// The manifest's schema this build reads.
pub const SCHEMA: u32 = 1;
/// Where the manifest lives in a template and in a project made from one.
pub const MANIFEST: &str = ".scale0/template.json";
const CONFIG: &str = "scale0.toml";
const MAX_FILES: usize = 2000;

#[derive(Debug, thiserror::Error)]
pub enum TemplateError {
    #[error("{0}")]
    Invalid(String),
    #[error("this needs what is not offered here: {0}")]
    Unmet(String),
    #[error("`{0}` is needed")]
    Missing(String),
    #[error("{0} exists already")]
    Exists(PathBuf),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

fn invalid(message: impl Into<String>) -> TemplateError {
    TemplateError::Invalid(message.into())
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> TemplateError {
    let path = path.to_path_buf();
    move |source| TemplateError::Io { path, source }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct License {
    pub spdx: String,
    /// Where it was read.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub required: bool,
    /// Kept as a secret of the stack and never written into the project.
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Hex,
    Base64,
    Alnum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub name: String,
    /// Random bytes for `hex` and `base64`; characters for `alnum`.
    pub bytes: usize,
    pub format: Format,
    /// The user is told it once, to sign in with.
    #[serde(default)]
    pub show: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Need {
    Postgres,
    Redis,
    Volume,
    AlwaysOn,
    Password,
    /// The app is told its own address as `SCALE0_URL`.
    PublicUrl,
    Udp,
    Smtp,
}

/// What the managed platform offers today.
pub const MANAGED: [Need; 6] = [
    Need::Postgres,
    Need::Redis,
    Need::Volume,
    Need::AlwaysOn,
    Need::Password,
    Need::PublicUrl,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirstSignIn {
    /// The app lets no visitor make an account.
    Closed,
    /// The public services are behind the platform's password.
    Password,
    /// The app has no accounts and holds nothing.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub slug: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub version: String,
    pub license: License,
    #[serde(default)]
    pub inputs: Vec<Input>,
    #[serde(default)]
    pub secrets: Vec<Secret>,
    #[serde(default)]
    pub needs: Vec<Need>,
    pub first_sign_in: FirstSignIn,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub upgrade_notes: String,
}

impl Manifest {
    /// Reads and checks a manifest.
    ///
    /// # Errors
    /// [`TemplateError::Invalid`], naming what is wrong.
    pub fn parse(json: &str) -> Result<Self, TemplateError> {
        // The schema first, so that a newer manifest is reported as such.
        let schema = serde_json::from_str::<serde_json::Value>(json)
            .map_err(|e| invalid(format!("{MANIFEST} is not JSON: {e}")))?
            .get("schema")
            .and_then(serde_json::Value::as_u64);
        if schema != Some(u64::from(SCHEMA)) {
            return Err(invalid(format!(
                "{MANIFEST}: schema must be {SCHEMA}; a newer template needs a newer scale0"
            )));
        }
        let m: Self =
            serde_json::from_str(json).map_err(|e| invalid(format!("{MANIFEST}: {e}")))?;
        if m.license.spdx.trim().is_empty() || !m.license.source.starts_with("https://") {
            return Err(invalid(
                "the licence and the address it was read at are needed",
            ));
        }
        let mut names = BTreeSet::new();
        for name in m
            .secrets
            .iter()
            .map(|s| &s.name)
            .chain(m.inputs.iter().map(|i| &i.name))
        {
            let ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !ok || !names.insert(name) {
                return Err(invalid(format!(
                    "`{name}`: names are unique, in capitals, digits and underscores"
                )));
            }
        }
        if m.secrets.iter().any(|s| !(8..=128).contains(&s.bytes)) {
            return Err(invalid("a secret is 8 to 128 long"));
        }
        Ok(m)
    }

    /// Refuses where `offered` lacks something the template needs (TPL-005).
    ///
    /// # Errors
    /// [`TemplateError::Unmet`] naming every unmet need.
    pub fn check_needs(&self, offered: &[Need]) -> Result<(), TemplateError> {
        let unmet: Vec<String> = self
            .needs
            .iter()
            .filter(|n| !offered.contains(n))
            .map(|n| {
                serde_json::to_value(n)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default()
            })
            .collect();
        if unmet.is_empty() {
            Ok(())
        } else {
            Err(TemplateError::Unmet(unmet.join(", ")))
        }
    }

    /// The inputs with their values: what was given, or the default (TPL-003).
    ///
    /// # Errors
    /// A required input without a value, a value for no input, or one with a line break.
    pub fn take_inputs(
        &self,
        given: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, TemplateError> {
        if let Some(unknown) = given
            .keys()
            .find(|k| !self.inputs.iter().any(|i| &i.name == *k))
        {
            return Err(invalid(format!("this template has no input `{unknown}`")));
        }
        let mut out = BTreeMap::new();
        for input in &self.inputs {
            let value = given
                .get(&input.name)
                .or(input.default.as_ref())
                .filter(|v| !v.is_empty());
            match value {
                Some(v) if v.chars().any(char::is_control) => {
                    return Err(invalid(format!("`{}` holds a line break", input.name)));
                }
                Some(v) => {
                    out.insert(input.name.clone(), v.clone());
                }
                None if input.required => {
                    return Err(TemplateError::Missing(input.name.clone()));
                }
                None => {}
            }
        }
        Ok(out)
    }
}

/// A new value for a secret (TPL-002).
///
/// # Errors
/// When the system gives no random bytes.
pub fn generate(secret: &Secret) -> Result<String, TemplateError> {
    let random = |n: usize| {
        let mut bytes = vec![0u8; n];
        getrandom::fill(&mut bytes).map_err(|e| invalid(format!("no random bytes: {e}")))?;
        Ok::<_, TemplateError>(bytes)
    };
    Ok(match secret.format {
        Format::Hex => hex::encode(random(secret.bytes)?),
        Format::Base64 => base64::engine::general_purpose::STANDARD.encode(random(secret.bytes)?),
        Format::Alnum => {
            const SET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
            // Bytes past the last whole multiple of the set are left out, so none is favoured.
            let limit = 256 / SET.len() * SET.len();
            let mut out = String::new();
            while out.len() < secret.bytes {
                for b in random(secret.bytes)? {
                    if usize::from(b) < limit && out.len() < secret.bytes {
                        out.push(char::from(SET[usize::from(b) % SET.len()]));
                    }
                }
            }
            out
        }
    })
}

/// An optional input that was given no value leaves out the variable that would have held it: an
/// app is not handed an empty address or a secret that does not exist.
fn without_empty(
    config: &str,
    manifest: &Manifest,
    inputs: &BTreeMap<String, String>,
) -> Result<String, TemplateError> {
    let mut doc: toml_edit::DocumentMut = config
        .parse()
        .map_err(|e| invalid(format!("{CONFIG}: {e}")))?;
    let unset: Vec<(&Input, String)> = manifest
        .inputs
        .iter()
        .filter(|i| {
            !i.required && i.default.is_none() && inputs.get(&i.name).is_none_or(String::is_empty)
        })
        .map(|i| {
            let held = if i.secret {
                format!("scale0://{}", i.name)
            } else {
                format!("{{{{{}}}}}", i.name)
            };
            (i, held)
        })
        .collect();
    let takes = |item: &toml_edit::Item| {
        unset.iter().any(|(input, held)| {
            let value = if input.secret {
                item.as_table_like()
                    .and_then(|t| t.get("secret_ref"))
                    .and_then(toml_edit::Item::as_str)
            } else {
                item.as_str()
            };
            value == Some(held)
        })
    };
    let clear = |env: Option<&mut toml_edit::Item>| {
        let Some(env) = env.and_then(toml_edit::Item::as_table_like_mut) else {
            return;
        };
        let gone: Vec<String> = env
            .iter()
            .filter(|(_, v)| takes(v))
            .map(|(k, _)| k.to_string())
            .collect();
        for key in gone {
            env.remove(&key);
        }
    };
    clear(doc.get_mut("env"));
    if let Some(services) = doc
        .get_mut("services")
        .and_then(toml_edit::Item::as_table_like_mut)
    {
        let names: Vec<String> = services.iter().map(|(k, _)| k.to_string()).collect();
        for name in names {
            clear(
                services
                    .get_mut(&name)
                    .and_then(toml_edit::Item::as_table_like_mut)
                    .and_then(|s| s.get_mut("env")),
            );
        }
    }
    Ok(doc.to_string())
}

/// A template read from a directory.
#[derive(Debug, Clone)]
pub struct Template {
    pub dir: PathBuf,
    pub manifest: Manifest,
    /// Its `scale0.toml`, with `{{NAME}}` where an input goes.
    pub config: String,
}

impl Template {
    /// Reads and checks the template in `dir` (TPL-001).
    ///
    /// # Errors
    /// A missing or wrong file, or a file that may hold a secret.
    pub fn load(dir: &Path) -> Result<Self, TemplateError> {
        let read = |name: &str| {
            let path = dir.join(name);
            std::fs::read_to_string(&path).map_err(io(&path))
        };
        let manifest = Manifest::parse(&read(MANIFEST)?)?;
        let config = read(CONFIG)?;
        for file in files(dir)? {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if (name == ".env" || name.starts_with(".env.")) && name != ".env.example"
                || name.ends_with(".pem")
                || name.ends_with(".key")
            {
                return Err(invalid(format!(
                    "{}: a template holds no secrets",
                    file.display()
                )));
            }
        }
        let template = Self {
            dir: dir.to_path_buf(),
            manifest,
            config,
        };
        // It must be a config once every input has a value.
        let sample: BTreeMap<String, String> = template
            .manifest
            .inputs
            .iter()
            .map(|i| (i.name.clone(), "sample".to_string()))
            .collect();
        template.render("sample", &sample)?;
        Ok(template)
    }

    /// The config of a project called `project`, with the inputs in place.
    ///
    /// # Errors
    /// When the result is not a valid `scale0.toml`.
    pub fn render(
        &self,
        project: &str,
        inputs: &BTreeMap<String, String>,
    ) -> Result<String, TemplateError> {
        let mut text = without_empty(&self.config, &self.manifest, inputs)?;
        for input in &self.manifest.inputs {
            let mark = format!("{{{{{}}}}}", input.name);
            if input.secret {
                if text.contains(&mark) {
                    return Err(invalid(format!(
                        "`{}` is a secret and is not written into the config",
                        input.name
                    )));
                }
                continue;
            }
            let value = inputs.get(&input.name).map(String::as_str).unwrap_or("");
            // Inside a quoted TOML string.
            text = text.replace(&mark, &value.replace('\\', "\\\\").replace('"', "\\\""));
        }
        let mut doc: toml_edit::DocumentMut = text
            .parse()
            .map_err(|e| invalid(format!("{CONFIG}: {e}")))?;
        doc["name"] = toml_edit::value(project);
        let text = doc.to_string();
        scale0_spec::parse_config(&text).map_err(|e| invalid(format!("{CONFIG}: {e}")))?;
        Ok(text)
    }

    /// The names of the stack secrets a deploy needs: the generated ones and the secret inputs.
    #[must_use]
    pub fn secret_names(&self) -> Vec<String> {
        self.manifest
            .secrets
            .iter()
            .map(|s| s.name.clone())
            .chain(
                self.manifest
                    .inputs
                    .iter()
                    .filter(|i| i.secret)
                    .map(|i| i.name.clone()),
            )
            .collect()
    }

    /// Writes the template into `target` as the project `project` (TPL-007). Nothing is written
    /// where any file is there already, unless `force`.
    ///
    /// # Errors
    /// An existing file, a file that cannot be written, or a config that does not hold.
    pub fn write(
        &self,
        target: &Path,
        project: &str,
        inputs: &BTreeMap<String, String>,
        force: bool,
    ) -> Result<Vec<PathBuf>, TemplateError> {
        let config = self.render(project, inputs)?;
        let files = files(&self.dir)?;
        if !force && let Some(taken) = files.iter().map(|f| target.join(f)).find(|p| p.exists()) {
            return Err(TemplateError::Exists(taken));
        }
        for file in &files {
            let to = target.join(file);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent).map_err(io(parent))?;
            }
            if file == Path::new(CONFIG) {
                std::fs::write(&to, &config).map_err(io(&to))?;
            } else {
                std::fs::copy(self.dir.join(file), &to).map_err(io(&to))?;
            }
        }
        Ok(files)
    }

    /// The rules an official template keeps (TPL-010).
    ///
    /// # Errors
    /// The first rule broken.
    pub fn check_official(&self) -> Result<(), TemplateError> {
        let m = &self.manifest;
        if self.dir.file_name().and_then(|n| n.to_str()) != Some(m.slug.as_str()) {
            return Err(invalid("the slug is the directory's name"));
        }
        let cfg = scale0_spec::parse_config(&self.render("sample", &self.sample())?)
            .map_err(|e| invalid(e.to_string()))?;
        for (name, s) in &cfg.services {
            if let Some(image) = &s.image {
                let tag = image.rsplit_once('/').map_or(image.as_str(), |(_, t)| t);
                let pinned = image.contains("@sha256:")
                    || tag
                        .split_once(':')
                        .is_some_and(|(_, t)| t.chars().any(|c| c.is_ascii_digit()));
                if !pinned {
                    return Err(invalid(format!(
                        "`{name}`: {image} is not a pinned version"
                    )));
                }
            }
            let public = s.public.unwrap_or(false);
            if public && m.first_sign_in == FirstSignIn::Password && s.password.is_none() {
                return Err(invalid(format!(
                    "`{name}` is public and open to whoever comes first"
                )));
            }
            let asks_url = s
                .env
                .values()
                .any(|e| matches!(e, scale0_spec::EnvEntry::From(f) if f.from == "SCALE0_URL"));
            if asks_url && !m.needs.contains(&Need::PublicUrl) {
                return Err(invalid("its own address is a need of the template"));
            }
            if s.password.is_some() && !m.needs.contains(&Need::Password) {
                return Err(invalid("a password is a need of the template"));
            }
        }
        Ok(())
    }

    fn sample(&self) -> BTreeMap<String, String> {
        self.manifest
            .inputs
            .iter()
            .map(|i| (i.name.clone(), "sample".to_string()))
            .collect()
    }
}

/// The user's config with the images of the newer template's, every other line as it was
/// (TPL-008).
///
/// # Errors
/// When either is not TOML or the result is not a config.
pub fn upgrade_config(user: &str, newer: &str) -> Result<(String, Vec<String>), TemplateError> {
    let parse = |t: &str| {
        t.parse::<toml_edit::DocumentMut>()
            .map_err(|e| invalid(format!("{CONFIG}: {e}")))
    };
    let mut doc = parse(user)?;
    let newer = parse(newer)?;
    let mut changed = Vec::new();
    if let Some(services) = newer.get("services").and_then(|s| s.as_table_like()) {
        for (name, service) in services.iter() {
            let Some(image) = service.get("image").and_then(|i| i.as_str()) else {
                continue;
            };
            let Some(mine) = doc
                .get_mut("services")
                .and_then(|s| s.get_mut(name))
                .and_then(|s| s.get_mut("image"))
            else {
                continue;
            };
            if mine.as_str() == Some(image) {
                continue;
            }
            let decor = mine.as_value().map(|v| v.decor().clone());
            *mine = toml_edit::value(image);
            if let (Some(decor), Some(value)) = (decor, mine.as_value_mut()) {
                *value.decor_mut() = decor;
            }
            changed.push(format!("{name}: {image}"));
        }
    }
    let text = doc.to_string();
    scale0_spec::parse_config(&text).map_err(|e| invalid(format!("{CONFIG}: {e}")))?;
    Ok((text, changed))
}

/// Every file of a template, relative to it. Version control and build output are left out, and
/// a link is not followed out of it.
fn files(dir: &Path) -> Result<Vec<PathBuf>, TemplateError> {
    let mut out = Vec::new();
    let mut left = vec![PathBuf::new()];
    while let Some(under) = left.pop() {
        let path = dir.join(&under);
        for entry in std::fs::read_dir(&path).map_err(io(&path))? {
            let entry = entry.map_err(io(&path))?;
            let name = entry.file_name();
            if matches!(name.to_str(), Some(".git" | "node_modules" | "target")) {
                continue;
            }
            let kind = entry.file_type().map_err(io(&entry.path()))?;
            if kind.is_symlink() {
                return Err(invalid(format!(
                    "{}: a template holds no links",
                    entry.path().display()
                )));
            }
            if kind.is_dir() {
                left.push(under.join(&name));
            } else {
                out.push(under.join(&name));
            }
            if out.len() > MAX_FILES {
                return Err(invalid("too many files for a template"));
            }
        }
    }
    out.sort();
    Ok(out)
}
