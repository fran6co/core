//! Updates the released v0.10.5 to the programs built here, with the real service
//! and the real directories. See `tunnet_common::windows_test::EarlierRelease`.
//!
//! v0.10.5 itself only starts an update that GitHub built for a release. So these
//! tests start where its daemon starts the update worker, and leave out the check
//! of where the archive comes from.

use std::io::Write;

use tunnet_common::local_api::API_VERSION;
use tunnet_common::windows_test::{EarlierRelease, OrdinaryAccount};

use super::*;

/// Stages an update as the daemon does, with these contents of the programs.
pub(super) fn stage(stage: &Path, api_version: u32, program: impl Fn(&str) -> Vec<u8>) {
    std::fs::create_dir_all(stage).unwrap();
    let archive = std::fs::File::create(stage.join("core.zip")).unwrap();
    let mut zip = zip::ZipWriter::new(archive);
    for name in PROGRAMS {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file(format!("release/{name}"), options).unwrap();
        zip.write_all(&program(name)).unwrap();
    }
    zip.finish().unwrap();
    let arch = std::env::consts::ARCH;
    // The new daemon compares it with its own.
    let version = env!("CARGO_PKG_VERSION");
    let manifest = CoreManifest {
        schema_version: 1,
        version: version.into(),
        api_version,
        artifacts: vec![CoreArtifact {
            platform: "windows".into(),
            arch: arch.into(),
            environment: Some("msvc".into()),
            url: format!(
                "https://github.com/tunnetio/core/releases/download/v{version}/tunnet-headless-{version}-{arch}-pc-windows-msvc.zip"
            ),
            sha256: "0".repeat(64),
        }],
    };
    let manifest = serde_json::to_vec(&manifest).unwrap();
    std::fs::write(stage.join("core-manifest.json"), manifest).unwrap();
}

/// Does what the worker does that the daemon of v0.10.5 starts.
async fn update(
    earlier: &EarlierRelease,
    api_version: u32,
    program: impl Fn(&str) -> Vec<u8>,
) -> anyhow::Result<()> {
    let old_dir = &earlier.installation.old_dir;
    let host = UpdateHost::current(StatePaths::resolve(old_dir.to_str())).unwrap();
    let staged = StatePaths::from_dir(old_dir.clone()).update_staging_dir();
    stage(&staged, api_version, program);
    let unchecked = async |_: &Path, _: &_, _: &_| Ok(());
    run_worker(&host, WorkerTask::Activate, &staged, unchecked).await
}

#[tokio::test]
#[ignore = "replaces the Tunnet of this machine"]
async fn an_update_keeps_the_networks_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();

    let built = |name: &str| std::fs::read(earlier.built.join(name)).unwrap();
    update(&earlier, API_VERSION, built).await.unwrap();

    earlier.assert_replaced();
    assert_eq!(earlier.left(), ["inbox"]);
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_restart_by_the_old_desktop_app_keeps_this_version_on_a_disposable_machine() {
    let machine = EarlierRelease::replaced();

    let said = machine.restart_with_desktop_app();

    eprintln!("the client of the desktop app: {said}");
    machine.assert_replaced();
    assert_eq!(machine.left(), ["inbox"]);
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn windows_starts_the_service_again_after_a_crash_on_a_disposable_machine() {
    EarlierRelease::replaced().assert_survives_a_crash();
}

/// The old directory is open to all accounts if the app made it before this version
/// was installed.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn nothing_planted_is_used_after_a_restart_by_the_app_on_a_disposable_machine() {
    let user = OrdinaryAccount::create().unwrap();
    let machine = EarlierRelease::replaced();
    let Installation { old_dir, .. } = &machine.installation;
    let reset = std::process::Command::new("icacls")
        .arg(old_dir)
        .arg("/reset")
        .output()
        .unwrap();
    assert!(reset.status.success(), "{reset:?}");
    std::fs::create_dir(old_dir.join("bin")).unwrap();
    user.act(|| {
        // A program that loads one of these does not start.
        for library in ["version.dll", "userenv.dll", "bcrypt.dll", "iphlpapi.dll"] {
            std::fs::write(old_dir.join("bin").join(library), "planted").unwrap();
        }
        for name in ["state.json", "tunnet.toml"] {
            std::fs::write(old_dir.join(name), "planted").unwrap();
        }
    });

    let said = machine.restart_with_desktop_app();

    eprintln!("the client of the desktop app: {said}");
    machine.assert_replaced();
    assert_eq!(machine.left(), ["inbox", "state.json", "tunnet.toml"]);
    let config = std::fs::read_to_string(machine.installation.state_dir().join("tunnet.toml"));
    assert!(!config.is_ok_and(|config| config.contains("planted")));
    let added = user.act(|| std::fs::write(old_dir.join("added"), ""));
    assert!(added.is_err(), "the old directory is open");
}

/// Its daemon ends at once, as with a library that is missing.
#[tokio::test]
#[ignore = "replaces the Tunnet of this machine"]
async fn a_version_that_does_not_start_is_taken_back_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    let other = tunnet_common::windows_security::system_program("hostname.exe");

    let updated = update(&earlier, API_VERSION, |_| std::fs::read(&other).unwrap()).await;

    assert!(updated.is_err());
    earlier.assert_still_installed();
}

/// Its daemon starts, and takes itself back because it is not what was announced.
#[tokio::test]
#[ignore = "replaces the Tunnet of this machine"]
async fn a_version_that_takes_itself_back_does_so_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();

    let built = |name: &str| std::fs::read(earlier.built.join(name)).unwrap();
    // This worker goes back, and so does the one that the daemon starts.
    let updated = update(&earlier, API_VERSION + 1, built).await;

    assert!(updated.is_err());
    earlier.assert_still_installed();
}
