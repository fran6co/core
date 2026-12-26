//! A node whose saved identity cannot be opened.
#![cfg(feature = "managed")]

use tunnet::{Error, TunnetNode};

/// Enrolling again would make it another device, and replace the identity that
/// a backup of the other file could still open.
#[tokio::test]
async fn a_node_whose_identity_cannot_be_opened_does_not_enroll_as_another() {
    let dir = tempfile::tempdir().unwrap();
    // The `state.enc.meta` of v0.10.5 is missing.
    std::fs::write(dir.path().join("state.enc"), [7; 64]).unwrap();

    let started = TunnetNode::builder()
        .state_dir(dir.path().to_str().unwrap())
        .api_key("key")
        .organization_id("org")
        .network_id("6b8c5cfa-0000-4000-8000-000000000105")
        // Nobody answers there.
        .management_url("http://127.0.0.1:1")
        .control_url("http://127.0.0.1:1")
        .standalone(true)
        .start()
        .await;

    let Err(error) = started else {
        panic!("it started");
    };
    assert!(!matches!(error, Error::EnrollmentFailed(_)), "{error}");
    assert!(error.to_string().contains("state.enc"), "{error}");
}
