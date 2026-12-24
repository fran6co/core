//! Updates the released v0.10.5 to the programs built here, with the real service
//! and, on a Mac, the real Keychain. This replaces the Tunnet of this machine, so the
//! tests are ignored by default. They run as root, one after the other, and need:
//!
//! - `TUNNET_TEST_DISPOSABLE_MACHINE`: `yes`, if nobody needs this machine later.
//! - `TUNNET_TEST_EARLIER_RELEASE`: a directory with the programs of v0.10.5.
//! - `TUNNET_TEST_BUILT`: one with the programs built here.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const BIN: &str = "/usr/local/bin";
/// The default state directory.
const STATE: &str = "/var/lib/tunnet";
const PROGRAMS: [&str; 2] = ["tunnet", "tunnetd"];

/// The released v0.10.5 with a network, whose service is stopped.
struct EarlierRelease {
    released: PathBuf,
    built: PathBuf,
    state_dir: PathBuf,
    /// The node and its networks.
    node: Vec<String>,
}

impl EarlierRelease {
    fn install() -> Self {
        Self::install_in(STATE)
    }

    fn install_in(state_dir: &str) -> Self {
        let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("no {name}"));
        assert_eq!(variable("TUNNET_TEST_DISPOSABLE_MACHINE"), "yes");
        let released = PathBuf::from(variable("TUNNET_TEST_EARLIER_RELEASE"));
        let built = PathBuf::from(variable("TUNNET_TEST_BUILT"));
        for dir in [STATE, state_dir] {
            assert!(!Path::new(dir).exists(), "Tunnet is in use here: {dir}");
        }
        // From here on, dropping it cleans up.
        let mut earlier = Self {
            released: released.clone(),
            built,
            state_dir: state_dir.into(),
            node: Vec::new(),
        };
        std::fs::create_dir_all(BIN).unwrap();
        for program in PROGRAMS {
            put(&released.join(program), &Path::new(BIN).join(program));
        }
        earlier.run_old(&["service", "install"]);
        earlier.run_old(&["service", "start"]);
        earlier.run_old(&["create", "--name", "before-the-update"]);
        earlier.node = wait_for("a network", || {
            earlier
                .now()
                .and_then(|node| (node.len() == 2).then_some(node).ok_or("none".into()))
        });
        earlier.run_old(&["service", "stop"]);
        if cfg!(target_os = "macos") {
            let meta = std::fs::read_to_string(earlier.state("state.enc.meta")).unwrap();
            assert!(meta.contains("keychain"), "{meta}");
        }
        earlier
    }

    fn state(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    /// Runs the client of v0.10.5, which writes the default state directory to the
    /// plist if it is not told another one.
    fn run_old(&self, args: &[&str]) {
        succeed(client(args).env("TUNNET_STATE_DIR", &self.state_dir));
    }

    /// The identity of the node, followed by those of its networks, or what the
    /// client says instead.
    fn now(&self) -> Result<Vec<String>, String> {
        let output = client(&["status", "--json"])
            .env("TUNNET_STATE_DIR", &self.state_dir)
            .output()
            .unwrap();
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

    fn wait_for_networks(&self) {
        wait_for("the same networks", || {
            let now = self.now()?;
            let differ = || format!("before: {:?}, now: {now:?}", self.node);
            (now == self.node).then_some(()).ok_or_else(differ)
        });
    }

    /// Does what v0.10.5 does once it has checked an update, and starts that. It
    /// checks that GitHub built it for a release, so it cannot do this itself.
    fn update(&self) {
        std::fs::create_dir_all(self.state("update/previous")).unwrap();
        for program in PROGRAMS {
            let installed = Path::new(BIN).join(program);
            std::fs::copy(&installed, self.state("update/previous").join(program)).unwrap();
            put(&self.built.join(program), &installed);
        }
        let record = serde_json::json!({
            "installed_at_unix": 1_800_000_000,
            "from_version": "0.10.5",
            "to_version": env!("CARGO_PKG_VERSION"),
            "api_version": tunnet_common::local_api::API_VERSION,
            "health_window_secs": 30,
            "boots": 0,
        });
        std::fs::write(self.state("update/pending.json"), record.to_string()).unwrap();
        tunnet(&["service", "start"]);
    }

    /// Fails unless the new version runs with the same networks, and nothing is
    /// left of what it needed for that.
    fn assert_replaced(&self) {
        self.wait_for_networks();
        #[cfg(target_os = "linux")]
        {
            // Of a program that was replaced since, it ends with ` (deleted)`.
            let running = std::fs::read_link(format!("/proc/{}/exe", daemon())).unwrap();
            assert_eq!(running, Path::new(BIN).join("tunnetd"));
        }
        wait_for("the end of the update", || {
            let mut left = vec![
                self.state("update/pending.json"),
                self.state("update/previous"),
            ];
            // Elsewhere the first change to the secrets writes the present format.
            #[cfg(target_os = "macos")]
            left.extend([
                self.state("state.enc.meta"),
                self.state("v0.10.5-key"),
                Path::new(BIN).join("tunnetd.v0.10.5"),
            ]);
            left.retain(|path| path.exists());
            left.is_empty().then_some(()).ok_or(format!("{left:?}"))
        });
        // Without any help this time.
        tunnet(&["service", "stop"]);
        tunnet(&["service", "start"]);
        self.wait_for_networks();
    }
}

impl Drop for EarlierRelease {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if std::thread::panicking() {
            for args in [["status", "tunnet"], ["cat", "tunnet"]] {
                let _ = Command::new("systemctl").args(args).status();
            }
            let _ = Command::new("journalctl")
                .args(["--no-pager", "-u", "tunnet", "-n", "150"])
                .status();
        }
        #[cfg(target_os = "macos")]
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
        #[cfg(target_os = "macos")]
        let _ = Command::new("security")
            .args(["delete-generic-password", "-s", "com.tunnet.agent"])
            .arg("/Library/Keychains/System.keychain")
            .output();
        for dir in [Path::new(STATE), &self.state_dir] {
            let _ = std::fs::remove_dir_all(dir);
        }
        for program in ["tunnet", "tunnetd", "tunnetd.v0.10.5"] {
            let _ = std::fs::remove_file(Path::new(BIN).join(program));
        }
    }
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

/// Runs the installed client as a person does.
fn tunnet(args: &[&str]) {
    succeed(&mut client(args));
}

fn succeed(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:#?}");
}

/// The process of the running daemon.
fn daemon() -> u32 {
    let output = Command::new("pgrep").args(["-x", "tunnetd"]).output();
    let found = String::from_utf8(output.unwrap().stdout).unwrap();
    found.trim().parse().unwrap_or_else(|_| panic!("{found:?}"))
}

/// Runs `tunnet service restart` in a shell that ends with the daemon, as one over
/// Tunnet's SSH does. Returns once both have ended.
fn restart_from_a_shell_of_the_daemon() {
    let before = daemon();
    #[cfg(target_os = "linux")]
    let script = r#"set -e
        group=$(systemctl show -p ControlGroup --value tunnet)
        echo $$ >"/sys/fs/cgroup$group/cgroup.procs"
        exec /usr/local/bin/tunnet service restart"#
        .to_string();
    // launchd leaves the shells alone. They lose their terminal.
    #[cfg(target_os = "macos")]
    let script = format!(
        "/usr/local/bin/tunnet service restart & client=$!
        while kill -0 {before} 2>/dev/null; do sleep 0.05; done
        kill -9 $client; wait $client"
    );
    let output = Command::new("sh").args(["-c", &script]).output().unwrap();
    // Otherwise this shows nothing.
    assert!(!output.status.success(), "it did not end: {output:#?}");
    let still_runs = Command::new("kill")
        .args(["-0", &before.to_string()])
        .output()
        .unwrap()
        .status
        .success();
    assert!(!still_runs, "{output:#?}");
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

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_update_keeps_the_networks_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();

    earlier.update();

    earlier.assert_replaced();
}

/// The service manager starts the daemon again, which then goes back.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_version_that_crashes_on_trial_is_taken_back_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    earlier.update();
    wait_for("the trial", || {
        let record = std::fs::read_to_string(earlier.state("update/pending.json"));
        let record = record.map_err(|error| error.to_string())?;
        let is_counted = serde_json::from_str::<serde_json::Value>(&record)
            .is_ok_and(|record| record["boots"] == 1);
        // On a Mac it has saved the state in its own format by then.
        let has_saved = cfg!(target_os = "linux")
            || earlier.state("update/previous/state.enc.meta").exists()
                && !earlier.state("state.enc.meta").exists();
        (is_counted && has_saved).then_some(()).ok_or(record)
    });

    succeed(Command::new("pkill").args(["-9", "-x", "tunnetd"]));

    wait_for("the way back", || {
        let is_old = PROGRAMS.map(|program| {
            let installed = std::fs::read(Path::new(BIN).join(program)).unwrap_or_default();
            installed == std::fs::read(earlier.released.join(program)).unwrap()
        });
        let is_done = is_old == [true; 2] && !earlier.state("update/pending.json").exists();
        is_done.then_some(()).ok_or(format!("{is_old:?}"))
    });
    earlier.wait_for_networks();
    // It goes on, and starts again without any help.
    std::thread::sleep(Duration::from_secs(5));
    earlier.wait_for_networks();
    earlier.run_old(&["service", "stop"]);
    earlier.run_old(&["service", "start"]);
    earlier.wait_for_networks();
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_by_hand_keeps_the_networks_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    run_install_script(&earlier);
    tunnet(&["service", "start"]);

    earlier.assert_replaced();
}

/// As `install.sh` says at its end.
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_while_the_service_runs_keeps_the_networks_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    earlier.run_old(&["service", "start"]);
    run_install_script(&earlier);
    tunnet(&["service", "restart"]);

    earlier.assert_replaced();
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_restart_over_the_ssh_of_tunnet_starts_the_service_on_a_disposable_machine() {
    let earlier = EarlierRelease::install();
    earlier.run_old(&["service", "start"]);
    run_install_script(&earlier);
    restart_from_a_shell_of_the_daemon();

    earlier.assert_replaced();
}

#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn an_installation_by_hand_keeps_a_chosen_state_directory_on_a_disposable_machine() {
    let earlier = EarlierRelease::install_in("/var/lib/tunnet-chosen");
    earlier.run_old(&["service", "start"]);
    run_install_script(&earlier);
    tunnet(&["service", "install", "--operator", "root"]);
    let config = std::fs::read_to_string(earlier.state("tunnet.toml")).unwrap();
    assert!(config.contains("\"root\""), "{config}");
    tunnet(&["service", "restart"]);

    earlier.assert_replaced();

    // Nobody names the directory here either.
    let asked = client(&["reset"]).output().unwrap();
    let asked = String::from_utf8_lossy(&asked.stderr).into_owned();
    assert!(asked.contains("/var/lib/tunnet-chosen"), "{asked}");
    assert!(asked.contains("Tunnet's own SSH"), "{asked}");
    tunnet(&["reset", "--yes"]);
    let network = &earlier.node[1];
    let state = std::fs::read_to_string(earlier.state("state.json")).unwrap_or_default();
    assert!(!state.contains(network), "{state}");
}

/// No daemon starts that could delete it.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_reset_without_a_service_deletes_the_kept_program_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();
    run_install_script(&earlier);
    let kept = Path::new(BIN).join("tunnetd.v0.10.5");
    assert!(kept.exists());
    tunnet(&["service", "uninstall"]);
    // The networks still need it, should the service be installed again.
    assert!(kept.exists());

    tunnet(&["reset", "--yes"]);

    assert!(!kept.exists());
    assert!(!earlier.state("state.json").exists());
}

/// The daemon of v0.10.5 then stores a new key, and macOS gives it to the program
/// that is at its path by then: this version.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "replaces the Tunnet of this machine"]
fn a_key_stored_after_the_installation_is_taken_too_on_a_disposable_mac() {
    let earlier = EarlierRelease::install();
    earlier.run_old(&["service", "start"]);
    run_install_script(&earlier);
    let before = std::fs::read(earlier.state("state.enc")).unwrap();
    let logout = Command::new(earlier.released.join("tunnet"))
        .arg("logout")
        .output();
    let after = std::fs::read(earlier.state("state.enc")).unwrap();
    assert_ne!(after, before, "it did not save: {logout:#?}");
    tunnet(&["service", "restart"]);

    earlier.assert_replaced();
}

/// Has `scripts/install.sh` download the programs built here.
fn run_install_script(earlier: &EarlierRelease) {
    let dir = tempfile::tempdir().unwrap();
    // The script takes this for another version than the installed one.
    let system = if cfg!(target_os = "macos") {
        "apple-darwin"
    } else {
        "unknown-linux-gnu"
    };
    let name = format!("tunnet-headless-99.0.0-{}-{system}", std::env::consts::ARCH);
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
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("sudo tunnet service restart"), "{said}");
}
