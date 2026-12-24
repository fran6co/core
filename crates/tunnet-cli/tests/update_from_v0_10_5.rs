//! Updates the released v0.10.5 to the programs built here, with the real service
//! and the real Keychain. This replaces the Tunnet of this Mac, so the tests are
//! ignored by default. They run as root, one after the other, and need:
//!
//! - `TUNNET_TEST_DISPOSABLE_MACHINE`: `yes`, if nobody needs this machine later.
//! - `TUNNET_TEST_EARLIER_RELEASE`: a directory with the programs of v0.10.5.
//! - `TUNNET_TEST_BUILT`: one with the programs built here.
#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const BIN: &str = "/usr/local/bin";
const STATE: &str = "/var/lib/tunnet";
const PROGRAMS: [&str; 2] = ["tunnet", "tunnetd"];

/// The released v0.10.5 with a network, whose service is stopped.
struct EarlierRelease {
    released: PathBuf,
    built: PathBuf,
    /// The node and its networks.
    node: Vec<String>,
}

impl EarlierRelease {
    fn install() -> Self {
        let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("no {name}"));
        assert_eq!(variable("TUNNET_TEST_DISPOSABLE_MACHINE"), "yes");
        let released = PathBuf::from(variable("TUNNET_TEST_EARLIER_RELEASE"));
        let built = PathBuf::from(variable("TUNNET_TEST_BUILT"));
        assert!(!Path::new(STATE).exists(), "Tunnet is in use here");
        // From here on, dropping it cleans up.
        let mut earlier = Self {
            released: released.clone(),
            built,
            node: Vec::new(),
        };
        std::fs::create_dir_all(BIN).unwrap();
        for program in PROGRAMS {
            put(&released.join(program), &Path::new(BIN).join(program));
        }
        tunnet(&["service", "install"]);
        tunnet(&["service", "start"]);
        tunnet(&["create", "--name", "before-the-update"]);
        earlier.node = wait_for("a network", || {
            node().and_then(|node| (node.len() == 2).then_some(node).ok_or("none".into()))
        });
        tunnet(&["service", "stop"]);
        let meta = std::fs::read_to_string(state("state.enc.meta")).unwrap();
        assert!(meta.contains("keychain"), "{meta}");
        earlier
    }

    /// Fails unless the new version runs with the same networks, and nothing is
    /// left of what it needed for that.
    fn assert_replaced(&self) {
        wait_for("the same networks", || {
            let now = node()?;
            let differ = || format!("before: {:?}, now: {now:?}", self.node);
            (now == self.node).then_some(()).ok_or_else(differ)
        });
        wait_for("the end of the update", || {
            let left = [
                state("state.enc.meta"),
                state("update/pending.json"),
                state("update/previous"),
                state("v0.10.5-key"),
                Path::new(BIN).join("tunnetd.v0.10.5"),
            ];
            let left: Vec<_> = left.iter().filter(|path| path.exists()).collect();
            left.is_empty().then_some(()).ok_or(format!("{left:?}"))
        });
        // Without any help this time.
        tunnet(&["service", "stop"]);
        tunnet(&["service", "start"]);
        wait_for("the same networks after a restart", || {
            (node()? == self.node).then_some(()).ok_or("others".into())
        });
    }
}

impl Drop for EarlierRelease {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for name in PROGRAMS {
                let path = Path::new(BIN).join(name);
                let _ = Command::new("codesign").arg("-dvvv").arg(path).status();
            }
            // Why it does not start.
            let daemon = Command::new("perl")
                .args(["-e", "alarm 20; exec @ARGV"])
                .arg(Path::new(BIN).join("tunnetd"))
                .output();
            eprintln!("{daemon:#?}");
        }
        for args in [["service", "stop"], ["service", "uninstall"]] {
            let _ = client(&args).output();
        }
        let _ = Command::new("security")
            .args(["delete-generic-password", "-s", "com.tunnet.agent"])
            .arg("/Library/Keychains/System.keychain")
            .output();
        let _ = std::fs::remove_dir_all(STATE);
        for program in ["tunnet", "tunnetd", "tunnetd.v0.10.5"] {
            let _ = std::fs::remove_file(Path::new(BIN).join(program));
        }
    }
}

fn state(name: &str) -> PathBuf {
    Path::new(STATE).join(name)
}

/// macOS remembers the signature of a file that it has run, so it is made anew.
fn put(from: &Path, to: &Path) {
    let _ = std::fs::remove_file(to);
    std::fs::copy(from, to).unwrap();
}

fn client(args: &[&str]) -> Command {
    let mut command = Command::new(Path::new(BIN).join("tunnet"));
    command.args(args);
    command
}

fn tunnet(args: &[&str]) {
    let output = client(args).output().unwrap();
    assert!(output.status.success(), "{args:?}: {output:#?}");
}

/// The identity of the node, followed by those of its networks, or what the client
/// says instead.
fn node() -> Result<Vec<String>, String> {
    let output = client(&["status", "--json"]).output().unwrap();
    let ids = || -> Option<Vec<String>> {
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let mut ids = vec![status["endpoint_id"].as_str()?.to_string()];
        for network in status["networks"].as_array()? {
            ids.push(network["network_id"].as_str()?.to_string());
        }
        Some(ids)
    };
    ids().ok_or_else(|| format!("{output:?}"))
}

/// Fails with the last answer if `look` finds nothing in time.
fn wait_for<T>(what: &str, mut look: impl FnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match look() {
            Ok(found) => return found,
            Err(answer) => assert!(
                Instant::now() < deadline,
                "waited in vain for {what}. The last answer was:\n{answer}"
            ),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// v0.10.5 itself only starts an update that GitHub built for a release, so this
/// does what it does after it has checked one.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_update_keeps_the_networks_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();

    std::fs::create_dir_all(state("update/previous")).unwrap();
    for program in PROGRAMS {
        let installed = Path::new(BIN).join(program);
        std::fs::copy(&installed, state("update/previous").join(program)).unwrap();
        put(&earlier.built.join(program), &installed);
    }
    let record = serde_json::json!({
        "installed_at_unix": 1_800_000_000,
        "from_version": "0.10.5",
        "to_version": env!("CARGO_PKG_VERSION"),
        "api_version": tunnet_common::local_api::API_VERSION,
        "health_window_secs": 30,
        "boots": 0,
    });
    std::fs::write(state("update/pending.json"), record.to_string()).unwrap();
    tunnet(&["service", "start"]);

    earlier.assert_replaced();
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_by_hand_keeps_the_networks_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();
    run_install_script(&earlier);
    tunnet(&["service", "start"]);

    earlier.assert_replaced();
}

/// The README does not say to stop the service first.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_while_the_service_runs_keeps_the_networks_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();
    tunnet(&["service", "start"]);
    run_install_script(&earlier);
    tunnet(&["service", "restart"]);

    earlier.assert_replaced();
}

/// The daemon of v0.10.5 then stores a new key, and macOS gives it to the program
/// that is at its path by then: this version.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_key_stored_after_the_installation_is_taken_too_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();
    tunnet(&["service", "start"]);
    run_install_script(&earlier);
    let before = std::fs::read(state("state.enc")).unwrap();
    let logout = Command::new(earlier.released.join("tunnet"))
        .arg("logout")
        .output();
    let after = std::fs::read(state("state.enc")).unwrap();
    assert_ne!(after, before, "it did not save: {logout:#?}");
    tunnet(&["service", "restart"]);

    earlier.assert_replaced();
}

/// Has `scripts/install.sh` download the programs built here.
fn run_install_script(earlier: &EarlierRelease) {
    let dir = tempfile::tempdir().unwrap();
    // The script takes this for another version than the installed one.
    let name = format!(
        "tunnet-headless-99.0.0-{}-apple-darwin",
        std::env::consts::ARCH
    );
    let downloads = dir.path().join("tunnetio/core/releases/download/v99.0.0");
    std::fs::create_dir_all(dir.path().join(&name)).unwrap();
    std::fs::create_dir_all(&downloads).unwrap();
    for program in PROGRAMS {
        put(
            &earlier.built.join(program),
            &dir.path().join(&name).join(program),
        );
    }
    let packed = Command::new("tar")
        .arg("czf")
        .arg(downloads.join(format!("{name}.tar.gz")))
        .arg("-C")
        .arg(dir.path())
        .arg(&name)
        .status();
    assert!(packed.unwrap().success());

    let output = Command::new("sh")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.sh"))
        .args(["--version", "99.0.0", "--no-verify"])
        .env(
            "GITHUB_DOWNLOAD",
            format!("file://{}", dir.path().display()),
        )
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:#?}");
}
