// SPDX-License-Identifier: BUSL-1.1
//! AWS-002: ambient configuration (`aws_config`, process environment, profiles) may be read in
//! exactly one module, `connect.rs`; every other module receives clients that are already bound
//! to a session's credentials.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

const FORBIDDEN: [&str; 5] = [
    "aws_config::",
    "std::env::var",
    "env::var",
    "load_defaults",
    "from_env",
];

fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_connect_touches_ambient_configuration() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 5);
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        if name == "connect.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap();
        for bad in FORBIDDEN {
            // Comments may mention the names.
            let hit = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .any(|l| l.contains(bad));
            assert!(!hit, "{} uses `{bad}`; only connect.rs may", f.display());
        }
    }
}

#[test]
fn the_agent_binary_gets_its_configuration_from_connect() {
    let bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/scale0-host-agent.rs");
    let text = std::fs::read_to_string(bin).unwrap();
    assert!(text.contains("connect::ambient_for_agent"));
    assert!(!text.contains("aws_config::"));
}
