//! `scale0 init --template` and `scale0 template upgrade` (ENG-17).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use scale0_template::{MANIFEST, Manifest, Template, TemplateError, upgrade_config};
use serde_json::json;

use crate::cli::Global;
use crate::output::{CliError, Success};
use crate::project::Project;

/// Where the official templates live; `SCALE0_TEMPLATES` names a directory to use instead.
const OFFICIAL: &str = "https://github.com/scale0dev/scale0-templates";

/// `NAME=VALUE` arguments as a map.
///
/// # Errors
/// An argument without `=`.
pub fn inputs(given: &[String]) -> Result<BTreeMap<String, String>, CliError> {
    given
        .iter()
        .map(|pair| {
            pair.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| CliError::usage(format!("--input takes NAME=VALUE, not `{pair}`")))
        })
        .collect()
}

fn error(e: &TemplateError) -> CliError {
    CliError::usage(e.to_string())
}

/// A template on this computer, with what must live as long as it is read.
struct Source {
    dir: PathBuf,
    _clone: Option<tempfile::TempDir>,
}

/// A path, a git address (`<address>#<directory>`) or the name of an official template.
async fn fetch(source: &str) -> Result<Source, CliError> {
    if Path::new(source).join(MANIFEST).is_file() {
        return Ok(Source {
            dir: source.into(),
            _clone: None,
        });
    }
    let official = source
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if official && let Some(root) = std::env::var_os("SCALE0_TEMPLATES") {
        return Ok(Source {
            dir: PathBuf::from(root).join(source),
            _clone: None,
        });
    }
    let (address, sub) = if official {
        (OFFICIAL, source)
    } else {
        source.split_once('#').unwrap_or((source, ""))
    };
    // Nothing that git would read as an option or as a way to run a program.
    if !(address.starts_with("https://") || address.starts_with("git@"))
        || Path::new(sub)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(CliError::usage(format!(
            "`{source}` is not a template: give an official name, a directory or an https git address"
        )));
    }
    let clone = tempfile::tempdir().map_err(|e| CliError::io("making a directory", &e))?;
    let out = tokio::process::Command::new("git")
        .args(["clone", "--quiet", "--depth", "1", "--", address])
        .arg(clone.path())
        .output()
        .await
        .map_err(|e| CliError::io("running git", &e))?;
    if !out.status.success() {
        return Err(CliError::usage(format!(
            "could not fetch {address}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(Source {
        dir: clone.path().join(sub),
        _clone: Some(clone),
    })
}

async fn load(source: &str) -> Result<(Source, Template), CliError> {
    let found = fetch(source).await?;
    let dir = found.dir.clone();
    let template = tokio::task::spawn_blocking(move || Template::load(&dir))
        .await
        .map_err(|e| CliError::internal(e.to_string()))?
        .map_err(|e| error(&e))?;
    Ok((found, template))
}

/// `scale0 init --template <source>`: writes the template here. Secrets are not asked: they are
/// made or given when it is deployed, and never written into the project.
///
/// # Errors
/// A template that cannot be read, a missing input, or a file that is there already.
pub async fn init(
    g: &Global,
    force: bool,
    source: &str,
    given: &[String],
    name: &str,
) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let (_kept, template) = load(source).await?;
    let mut given = inputs(given)?;
    let m = &template.manifest;
    // What is secret is asked at deploy. A value given now only keeps the optional variable
    // that will hold it; it is not written.
    let kept: Vec<String> = m
        .inputs
        .iter()
        .filter(|i| i.secret && given.contains_key(&i.name))
        .map(|i| i.name.clone())
        .collect();
    let left_out: Vec<&str> = m
        .inputs
        .iter()
        .filter(|i| i.secret && !i.required && i.default.is_none() && !given.contains_key(&i.name))
        .map(|i| i.name.as_str())
        .collect();
    let mut plain = m.clone();
    plain.inputs.retain(|i| !i.secret);
    given.retain(|k, _| !m.inputs.iter().any(|i| i.secret && &i.name == k));
    let mut taken = plain
        .take_inputs(&given)
        .map_err(|e| error(&e).hint("pass it with --input NAME=VALUE"))?;
    taken.extend(kept.into_iter().map(|k| (k, "given".to_string())));
    let (root, name) = (project.root.clone(), name.to_string());
    let (t, project_name) = (template.clone(), name.clone());
    let written = tokio::task::spawn_blocking(move || t.write(&root, &project_name, &taken, force))
        .await
        .map_err(|e| CliError::internal(e.to_string()))?
        .map_err(|e| error(&e).hint("pass --force to overwrite"))?;
    let secret: Vec<&str> = m
        .inputs
        .iter()
        .filter(|i| i.secret && i.required)
        .map(|i| i.name.as_str())
        .collect();
    let mut human = format!("{}: {} files written.", m.name, written.len());
    if !secret.is_empty() {
        human.push_str(&format!(
            " At deploy, pass --input for: {}.",
            secret.join(", ")
        ));
    }
    if !left_out.is_empty() {
        human.push_str(&format!(
            " Left out, as no value was given: {}. To keep one, run init again with --force and --input NAME=VALUE.",
            left_out.join(", ")
        ));
    }
    if !m.notes.is_empty() {
        human.push('\n');
        human.push_str(&m.notes);
    }
    Ok(Success::new(
        json!({
            "template": m.slug,
            "version": m.version,
            "files": written,
            "secret_inputs": secret,
        }),
        human,
    ))
}

/// `scale0 template upgrade <source>`: the newer images and secrets, nothing else (TPL-008).
///
/// # Errors
/// No template in this project, or a source that is another template.
pub async fn upgrade(g: &Global, source: &str) -> Result<Success, CliError> {
    let project = Project::locate(g.config.as_deref())?;
    let manifest_path = project.root.join(MANIFEST);
    let old = tokio::fs::read_to_string(&manifest_path)
        .await
        .map_err(|e| {
            CliError::io("reading the project's template.json", &e)
                .hint("this project was not made from a template")
        })?;
    let old = Manifest::parse(&old).map_err(|e| error(&e))?;
    let (kept, template) = load(source).await?;
    let m = &template.manifest;
    if m.slug != old.slug {
        return Err(CliError::usage(format!(
            "this project is from `{}`, not `{}`",
            old.slug, m.slug
        )));
    }
    let user = tokio::fs::read_to_string(&project.config_path)
        .await
        .map_err(|e| CliError::io("reading scale0.toml", &e))?;
    // The template's inputs stand for themselves: only its images are read.
    let newer = template
        .render("upgrade", &BTreeMap::new())
        .map_err(|e| error(&e))?;
    let (text, changed) = upgrade_config(&user, &newer).map_err(|e| error(&e))?;
    let manifest = tokio::fs::read(kept.dir.join(MANIFEST))
        .await
        .map_err(|e| CliError::io("reading the new template.json", &e))?;
    tokio::fs::write(&project.config_path, text)
        .await
        .map_err(|e| CliError::io("writing scale0.toml", &e))?;
    tokio::fs::write(&manifest_path, manifest)
        .await
        .map_err(|e| CliError::io("writing template.json", &e))?;
    let mut human = if changed.is_empty() {
        format!("{} {}: no image changed.", m.name, m.version)
    } else {
        format!(
            "{} {} to {}:\n  {}",
            m.name,
            old.version,
            m.version,
            changed.join("\n  ")
        )
    };
    if !m.upgrade_notes.is_empty() {
        human.push('\n');
        human.push_str(&m.upgrade_notes);
    }
    if !changed.is_empty() {
        human.push_str(
            "\nBack up first (scale0 remote backup <stack>), then scale0 remote deploy <stack>.",
        );
    }
    Ok(Success::new(
        json!({ "from": old.version, "to": m.version, "changed": changed }),
        human,
    ))
}
