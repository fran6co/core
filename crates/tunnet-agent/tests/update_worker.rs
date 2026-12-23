//! The update worker exists only on Windows, where a running program cannot be
//! replaced by itself.
#![cfg(not(windows))]

use std::process::Command;

#[test]
fn tunnetd_has_no_update_worker_mode() {
    let state = tempfile::tempdir().unwrap();
    for mode in ["--activate-core-update", "--rollback-core-update"] {
        let output = Command::new(env!("CARGO_BIN_EXE_tunnetd"))
            .arg(mode)
            .arg(state.path())
            .output()
            .unwrap();

        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(error.contains("unexpected argument"), "{mode}: {error}");
    }
}
