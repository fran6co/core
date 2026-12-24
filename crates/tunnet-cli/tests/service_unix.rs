//! What `tunnet service` tells a person who forgot `sudo`.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;

/// `service start` leaves an earlier version running.
#[test]
fn a_restart_without_root_names_the_restart() {
    if tunnet_service::is_root() {
        eprintln!("nothing was tested: this runs as root");
        return;
    }
    let nothing = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tunnet"))
        .args(["service", "restart"])
        // It must not reach the service manager.
        .env("PATH", nothing.path())
        .env("TUNNET_STATE_DIR", nothing.path())
        .output()
        .unwrap();

    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("sudo tunnet service restart"), "{said}");
    assert!(!said.contains("service start"), "{said}");
}
