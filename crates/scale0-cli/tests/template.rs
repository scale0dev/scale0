// SPDX-License-Identifier: Apache-2.0
//! ENG-17: `init --template` and `template upgrade`.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{scale0, temp_project, write};

fn template(root: &std::path::Path, image: &str) {
    write(
        root,
        "scale0.toml",
        &format!(
            "name = \"demo\"\nprovider = \"aws\"\n\n[services.web]\nimage = \"{image}\"\nport = 80\nenv = {{ TITLE = \"{{{{TITLE}}}}\" }}\n"
        ),
    );
    std::fs::create_dir_all(root.join(".scale0")).unwrap();
    write(
        root,
        ".scale0/template.json",
        r#"{"schema":1,"slug":"demo","name":"Demo","description":"d","version":"1",
        "license":{"spdx":"MIT","source":"https://example.com/LICENSE"},
        "inputs":[{"name":"TITLE","description":"t","required":true},
                  {"name":"API_KEY","description":"k","required":true,"secret":true}],
        "first_sign_in":"none"}"#,
    );
}

#[test]
fn tpl007_init_writes_a_template_and_overwrites_nothing() {
    let (_t, source) = temp_project();
    template(&source, "nginx:1.28");
    let (_p, dir) = temp_project();
    let from = source.to_str().unwrap();

    let missing = scale0(&dir, &["init", "--template", from, "--name", "mine"]);
    assert_eq!(missing.code, 2, "{}", missing.stderr);
    assert!(missing.stderr.contains("TITLE"), "{}", missing.stderr);

    let args = [
        "init",
        "--template",
        from,
        "--name",
        "mine",
        "--input",
        "TITLE=Hi",
        "--input",
        "API_KEY=sk-never-written",
    ];
    let made = scale0(&dir, &args);
    assert_eq!(made.code, 0, "{}", made.stderr);
    assert!(made.stdout.contains("API_KEY"), "{}", made.stdout);
    let config = std::fs::read_to_string(dir.join("scale0.toml")).unwrap();
    assert!(
        config.contains("name = \"mine\"") && config.contains("TITLE = \"Hi\""),
        "{config}"
    );
    assert!(!config.contains("sk-never-written"), "{config}");
    assert!(dir.join(".scale0/template.json").is_file());

    let again = scale0(&dir, &args);
    assert_eq!(again.code, 2, "{}", again.stderr);

    // An upgrade takes the newer image and leaves the user's size.
    write(
        &dir,
        "scale0.toml",
        &config.replace("port = 80", "port = 80\nsize = \"xlarge\""),
    );
    template(&source, "nginx:1.29");
    let up = scale0(&dir, &["template", "upgrade", from]);
    assert_eq!(up.code, 0, "{}", up.stderr);
    let config = std::fs::read_to_string(dir.join("scale0.toml")).unwrap();
    assert!(
        config.contains("nginx:1.29") && config.contains("xlarge") && config.contains("Hi"),
        "{config}"
    );

    // Nothing git would read as an option, and nothing outside what was fetched.
    for bad in [
        "--upload-pack=x",
        "file:///tmp/x",
        "https://example.com/r#../..",
    ] {
        let template = format!("--template={bad}");
        let refused = scale0(&dir, &["init", &template, "--force"]);
        assert_eq!(refused.code, 2, "{bad}: {}", refused.stderr);
    }
}

#[test]
fn tpl014_init_creates_the_folder_it_is_given() {
    let (_t, source) = temp_project();
    template(&source, "nginx:1.28");
    let (_p, dir) = temp_project();
    let from = source.to_str().unwrap();

    // A failed init leaves no empty folder.
    let refused = scale0(&dir, &["init", "my-app", "--template", from]);
    assert_eq!(refused.code, 2, "{}", refused.stderr);
    assert!(!dir.join("my-app").exists());

    let made = scale0(
        &dir,
        &["init", "my-app", "--template", from, "--input", "TITLE=Hi"],
    );
    assert_eq!(made.code, 0, "{}", made.stderr);
    let config = std::fs::read_to_string(dir.join("my-app/scale0.toml")).unwrap();
    assert!(config.contains("name = \"my-app\""), "{config}");
    assert!(!dir.join("scale0.toml").exists());

    // Without a template, too.
    let plain = scale0(&dir, &["init", "site"]);
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    assert!(dir.join("site/scale0.toml").is_file());
}
