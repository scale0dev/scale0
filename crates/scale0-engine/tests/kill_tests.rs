// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
//! ENG-S-007: killing the process during `LocalFileBackend::save` never leaves a corrupt file.
//!
//! The test re-executes itself as a child that saves state in a tight loop, kills it at varying
//! moments (hard kill, no cleanup runs), and checks the state file after every kill.

use scale0_engine::{LocalFileBackend, StackState, StateBackend, StateId};
use scale0_provider_sdk::{OrgId, ProviderId, StackId};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const ENV_DIR: &str = "SCALE0_KILL_TEST_DIR";

fn big_state(n: u64) -> StackState {
    let mut s = StackState::empty(
        StackId::new("s"),
        OrgId::new("o"),
        format!("env-{}", "x".repeat(200_000)),
        ProviderId::new("fake"),
        "r1",
    );
    s.serial = n;
    s
}

/// Runs only inside the spawned child.
#[tokio::test]
async fn child_writer_loop() {
    let Ok(dir) = std::env::var(ENV_DIR) else {
        return; // normal test runs skip this
    };
    let backend = LocalFileBackend::new(&dir);
    let id = StateId::new("kill");
    loop {
        let serial = backend.load(&id).await.unwrap().map_or(0, |s| s.serial);
        backend.save(&id, &big_state(serial), serial).await.unwrap();
    }
}

fn check(dir: &Path, last: &mut u64) {
    let backend = LocalFileBackend::new(dir);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let loaded = rt
        .block_on(backend.load(&StateId::new("kill")))
        .expect("state file must always parse after a kill");
    if let Some(s) = loaded {
        assert!(
            s.serial >= *last,
            "serial went backwards: {} < {last}",
            s.serial
        );
        assert!(s.env.starts_with("env-"));
        *last = s.serial;
    }
}

#[test]
fn killing_the_writer_never_corrupts_state() {
    if std::env::var(ENV_DIR).is_ok() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut last = 0u64;
    for round in 0..25u64 {
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "child_writer_loop",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ENV_DIR, dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(150 + (round * 37) % 120));
        child.kill().unwrap();
        child.wait().unwrap();
        check(dir.path(), &mut last);
    }
    assert!(
        last > 0,
        "the child never completed a save; the test proves nothing"
    );
}
