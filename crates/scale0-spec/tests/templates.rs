//! ENG-17: what templates ask of the config format.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scale0_spec::{EnvEntry, parse_config};

const TOML: &str = r#"name = "demo"
provider = "aws"

[services.web]
image = "nginx:1.29"
port = 80
public = true
password = { secret_ref = "scale0://GATE" }

[services.web.env]
DATABASE_URL = { from = "POSTGRES_URL" }
"#;

#[test]
fn tpl004_a_variable_is_taken_from_another() {
    let cfg = parse_config(TOML).unwrap();
    let web = &cfg.services["web"];
    assert!(matches!(&web.env["DATABASE_URL"], EnvEntry::From(f) if f.from == "POSTGRES_URL"));
    assert_eq!(web.password.as_ref().unwrap().secret_ref, "scale0://GATE");
    for bad in ["{ from = \"DATABASE_URL\" }", "{ from = \"no spaces\" }"] {
        let toml = TOML.replace("{ from = \"POSTGRES_URL\" }", bad);
        assert!(parse_config(&toml).is_err(), "{bad}");
    }
    let reserved = TOML.replace("DATABASE_URL = {", "SCALE0_PASSWORD = {");
    assert!(parse_config(&reserved).is_err(), "a reserved name");
}
