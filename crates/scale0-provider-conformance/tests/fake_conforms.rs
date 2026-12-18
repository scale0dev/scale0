// SPDX-License-Identifier: Apache-2.0
//! The fake must pass the whole suite, and the suite must catch every deliberate defect.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use scale0_provider_conformance::{Defect, FakeCloud, FakeHarness, Outcome, run_all};

#[tokio::test(start_paused = true)]
async fn fake_cloud_passes_every_requirement() {
    let h = FakeHarness::new(FakeCloud::new());
    let report = run_all(&h).await;
    for r in &report.results {
        eprintln!("{} {:?}", r.id, r.outcome);
    }
    assert!(
        report.skipped().is_empty(),
        "skipped: {:?}",
        report.skipped()
    );
    let report = report.into_result().unwrap();
    assert_eq!(report.results.len(), 18);
    assert!(report.results.iter().all(|r| r.outcome == Outcome::Pass));
}

/// For each defect, the listed requirements must fail (and the suite must not pass overall).
#[tokio::test(start_paused = true)]
async fn suite_catches_every_defect() {
    let cases: &[(Defect, &[&str])] = &[
        (Defect::NoMarker, &["PRV-004", "PRV-005"]),
        (Defect::DuplicateOnReapply, &["PRV-001", "PRV-002"]),
        (Defect::DeleteLeaks, &["PRV-006", "PRV-007"]),
        (Defect::CrossTenantDiscover, &["PRV-018"]),
        (Defect::SecretLeak, &["PRV-014"]),
        (Defect::BlocksUntilReady, &["PRV-017"]),
        (Defect::IgnoresCancel, &["PRV-009", "PRV-010"]),
        (Defect::AmbientInHosted, &["PRV-008"]),
        (Defect::MutatesAdopted, &["PRV-012"]),
        (Defect::NoSharedRefcount, &["PRV-013"]),
        (Defect::UnclassifiedErrors, &["PRV-011"]),
        (Defect::ClaimsUnsupported, &["PRV-016"]),
    ];
    for (defect, expected) in cases {
        let h = FakeHarness::new(FakeCloud::with_defects([*defect]));
        let report = run_all(&h).await;
        for id in *expected {
            assert!(
                matches!(report.outcome(id), Some(Outcome::Fail(_))),
                "{defect:?} should make {id} fail, got {:?}",
                report.outcome(id)
            );
        }
        assert!(
            report.clone().into_result().is_err(),
            "{defect:?} slipped through"
        );
    }
}
