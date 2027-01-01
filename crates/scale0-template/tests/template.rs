//! ENG-17: the template contract.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;

use scale0_template::{
    Format, MANAGED, MANIFEST, Need, Secret, Template, TemplateError, generate, upgrade_config,
};

const TOML: &str = r#"name = "demo"
provider = "aws"

[services.web]
image = "nginx:1.29"
port = 80
public = true
password = { secret_ref = "scale0://GATE" }
env = { TITLE = "{{TITLE}}", API_KEY = { secret_ref = "scale0://API_KEY" } }
"#;

fn manifest(extra: &str) -> String {
    format!(
        r#"{{"schema":1,"slug":"demo","name":"Demo","description":"d","version":"1",
        "license":{{"spdx":"MIT","source":"https://example.com/LICENSE"}},
        "inputs":[{{"name":"TITLE","description":"t","default":"Hello"}},
                  {{"name":"API_KEY","description":"k","required":true,"secret":true}}],
        "secrets":[{{"name":"GATE","bytes":20,"format":"alnum","show":true}}],
        "needs":["password"],"first_sign_in":"password"{extra}}}"#
    )
}

fn template(root: &Path, toml: &str, json: &str) -> std::path::PathBuf {
    let dir = root.join("demo");
    std::fs::create_dir_all(dir.join(".scale0")).unwrap();
    std::fs::write(dir.join("scale0.toml"), toml).unwrap();
    std::fs::write(dir.join(MANIFEST), json).unwrap();
    dir
}

#[test]
fn tpl001_a_manifest_is_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = template(tmp.path(), TOML, &manifest(""));
    assert_eq!(Template::load(&dir).unwrap().manifest.slug, "demo");

    for (json, why) in [
        (manifest(r#","surprise":1"#), "unknown field"),
        (
            manifest("").replace("\"schema\":1", "\"schema\":2"),
            "newer",
        ),
        (manifest("").replace("\"MIT\"", "\"\""), "licence"),
        (manifest("").replace("\"GATE\"", "\"TITLE\""), "unique"),
    ] {
        template(tmp.path(), TOML, &json);
        let err = Template::load(&dir).unwrap_err().to_string();
        assert!(err.contains(why), "{why}: {err}");
    }
    template(tmp.path(), TOML, &manifest(""));
    std::fs::write(dir.join(".env"), "KEY=x").unwrap();
    assert!(
        Template::load(&dir)
            .unwrap_err()
            .to_string()
            .contains("no secrets")
    );
}

#[test]
fn tpl002_secrets_are_generated_in_their_format() {
    let secret = |format| Secret {
        name: "S".into(),
        bytes: 32,
        format,
        show: false,
    };
    let hex = generate(&secret(Format::Hex)).unwrap();
    assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(generate(&secret(Format::Base64)).unwrap().len(), 44);
    let word = generate(&secret(Format::Alnum)).unwrap();
    assert!(word.len() == 32 && word.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_ne!(word, generate(&secret(Format::Alnum)).unwrap());
}

#[test]
fn tpl003_inputs_are_taken_or_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let t = Template::load(&template(tmp.path(), TOML, &manifest(""))).unwrap();
    assert!(matches!(
        t.manifest.take_inputs(&BTreeMap::new()),
        Err(TemplateError::Missing(n)) if n == "API_KEY"
    ));
    let mut given = BTreeMap::from([("API_KEY".to_string(), "sk-1".to_string())]);
    let taken = t.manifest.take_inputs(&given).unwrap();
    assert_eq!(taken["TITLE"], "Hello");
    // A quote stays inside its string, and a secret is never written.
    given.insert("TITLE".into(), r#"a "b" \ c"#.into());
    let config = t
        .render("mine", &t.manifest.take_inputs(&given).unwrap())
        .unwrap();
    assert!(config.contains("name = \"mine\""), "{config}");
    assert!(!config.contains("sk-1"), "{config}");
    let parsed = scale0_spec::parse_config(&config).unwrap();
    let scale0_spec::EnvEntry::Plain(title) = &parsed.services["web"].env["TITLE"] else {
        panic!("not plain");
    };
    assert_eq!(title, r#"a "b" \ c"#);
    given.insert("OTHER".into(), "x".into());
    assert!(t.manifest.take_inputs(&given).is_err());
    assert_eq!(t.secret_names(), ["GATE", "API_KEY"]);
}

#[test]
fn tpl005_an_unmet_need_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let json = manifest("").replace("[\"password\"]", "[\"password\",\"udp\",\"smtp\"]");
    let t = Template::load(&template(tmp.path(), TOML, &json)).unwrap();
    let err = t.manifest.check_needs(&MANAGED).unwrap_err().to_string();
    assert!(err.contains("udp") && err.contains("smtp"), "{err}");
    assert!(!err.contains("password"), "{err}");
    assert!(
        t.manifest
            .check_needs(&[Need::Password, Need::Udp, Need::Smtp])
            .is_ok()
    );
}

#[test]
fn tpl008_an_upgrade_keeps_what_the_user_changed() {
    let user = "name = \"mine\" # my app\nprovider = \"aws\"\n\n[services.web]\nimage = \"nginx:1.28\" # pinned\nport = 80\nsize = \"xlarge\"\n";
    let newer = TOML.replace("{{TITLE}}", "x");
    let (text, changed) = upgrade_config(user, &newer).unwrap();
    assert_eq!(
        text,
        user.replace("nginx:1.28", "nginx:1.29"),
        "only the image"
    );
    assert_eq!(changed, ["web: nginx:1.29"]);
    assert!(upgrade_config(&text, &newer).unwrap().1.is_empty());
}

#[test]
fn tpl007_nothing_is_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let t = Template::load(&template(tmp.path(), TOML, &manifest(""))).unwrap();
    let target = tmp.path().join("project");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("scale0.toml"), "mine").unwrap();
    assert!(matches!(
        t.write(&target, "proj", &BTreeMap::new(), false),
        Err(TemplateError::Exists(_))
    ));
    assert_eq!(
        std::fs::read_to_string(target.join("scale0.toml")).unwrap(),
        "mine"
    );
    assert!(!target.join(MANIFEST).exists(), "nothing was written");
    t.write(&target, "proj", &BTreeMap::new(), true).unwrap();
    assert!(target.join(MANIFEST).exists());
}

/// Every template of the repository keeps the rules. Set `SCALE0_TEMPLATES` to its directory;
/// the repository's own check does.
#[test]
fn tpl010_every_official_template_keeps_the_rules() {
    let tmp = tempfile::tempdir().unwrap();
    // A public service with no password, on a template that says it relies on one.
    let open = TOML.replace("password = { secret_ref = \"scale0://GATE\" }\n", "");
    let t = Template::load(&template(tmp.path(), &open, &manifest(""))).unwrap();
    assert!(t.check_official().unwrap_err().to_string().contains("open"));
    let loose = TOML.replace("nginx:1.29", "nginx:latest");
    let t = Template::load(&template(tmp.path(), &loose, &manifest(""))).unwrap();
    assert!(
        t.check_official()
            .unwrap_err()
            .to_string()
            .contains("pinned")
    );

    let Ok(root) = std::env::var("SCALE0_TEMPLATES") else {
        return;
    };
    let mut found = 0;
    for entry in std::fs::read_dir(root).unwrap() {
        let dir = entry.unwrap().path();
        if dir.join("scale0.toml").exists() {
            Template::load(&dir)
                .and_then(|t| t.check_official())
                .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
            found += 1;
        }
    }
    assert!(found >= 9, "only {found} templates");
}

#[test]
fn tpl003_an_empty_optional_input_leaves_its_variable_out() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().join("demo");
    std::fs::create_dir_all(at.join(".scale0")).unwrap();
    std::fs::write(
        at.join(".scale0/template.json"),
        r#"{"schema":1,"slug":"demo","name":"Demo","description":"d","version":"1",
            "license":{"spdx":"MIT","source":"https://example.test/LICENSE"},
            "inputs":[{"name":"URL","description":"Address"},
                      {"name":"API_KEY","description":"Key","secret":true}],
            "first_sign_in":"closed"}"#,
    )
    .unwrap();
    std::fs::write(
        at.join("scale0.toml"),
        "name = \"demo\"\nprovider = \"scale0\"\n\n[services.web]\nimage = \"nginx:1.29\"\nport = 80\n\n[services.web.env]\nKEEP = \"1\"\nPUBLIC_URL = \"{{URL}}\"\nAPI_KEY = { secret_ref = \"scale0://API_KEY\" }\n",
    )
    .unwrap();
    let template = scale0_template::Template::load(&at).unwrap();
    let none = template
        .render("proj", &std::collections::BTreeMap::new())
        .unwrap();
    assert!(none.contains("KEEP"), "{none}");
    assert!(
        !none.contains("PUBLIC_URL") && !none.contains("API_KEY"),
        "{none}"
    );
    let given = std::collections::BTreeMap::from([
        ("URL".to_string(), "https://a.test".to_string()),
        ("API_KEY".to_string(), "k".to_string()),
    ]);
    let both = template.render("proj", &given).unwrap();
    assert!(
        both.contains("https://a.test") && both.contains("API_KEY"),
        "{both}"
    );
}
