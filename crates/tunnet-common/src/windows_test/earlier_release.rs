//! A machine on which the released v0.10.5 is installed.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::types::ToRegValue;

use super::one_daemon_at_a_time;
use crate::installation::Installation;
use crate::windows_security::system_program;

const ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// v0.10.5 with a network, installed as its install script does. This changes the
/// service, the search path and the directories of the machine, so the tests that
/// use it are ignored by default, and need these variables:
///
/// - `TUNNET_TEST_DISPOSABLE_MACHINE`: `yes`, if nobody needs this machine later.
/// - `TUNNET_TEST_EARLIER_RELEASE`: a directory with the programs of v0.10.5.
/// - `TUNNET_TEST_BUILT`: one with the programs built here.
pub struct EarlierRelease {
    pub installation: Installation,
    pub built: PathBuf,
    /// The node and its networks.
    node: Vec<String>,
    path_before: String,
    _turn: File,
}

impl EarlierRelease {
    pub fn install() -> Self {
        let is_disposable = std::env::var_os("TUNNET_TEST_DISPOSABLE_MACHINE");
        assert!(
            is_disposable.is_some_and(|value| value == "yes"),
            "this replaces the Tunnet of this machine"
        );
        let dir =
            |name| PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("no {name}")));
        let released = dir("TUNNET_TEST_EARLIER_RELEASE");
        let built = dir("TUNNET_TEST_BUILT");
        let turn = one_daemon_at_a_time();
        let installation = Installation::system();
        for used in [&installation.dir, &installation.old_dir] {
            assert!(!used.exists(), "Tunnet is in use here: {}", used.display());
        }
        assert!(service_command().is_none(), "Tunnet is in use here");

        // From here on, dropping it cleans up.
        let mut earlier = Self {
            installation,
            built,
            node: Vec::new(),
            path_before: machine_variable("Path").unwrap(),
            _turn: turn,
        };
        let bin = earlier.old_bin();
        std::fs::create_dir_all(&bin).unwrap();
        for program in ["tunnet.exe", "tunnetd.exe"] {
            std::fs::copy(released.join(program), bin.join(program)).unwrap();
        }
        let path = format!("{};{}", earlier.path_before, bin.display());
        set_path(&path).unwrap();
        let client = bin.join("tunnet.exe");
        run(&client, &["service", "install"]);
        run(&client, &["service", "start"]);
        run(&client, &["create", "--name", "before-the-update"]);
        let photo = earlier.photo();
        std::fs::create_dir_all(photo.parent().unwrap()).unwrap();
        std::fs::write(photo, "received").unwrap();
        earlier.node = wait_for("a network", || node(&client).filter(|node| node.len() == 2));
        earlier
    }

    fn old_bin(&self) -> PathBuf {
        self.installation.old_dir.join("bin")
    }

    fn photo(&self) -> PathBuf {
        self.installation.old_dir.join("inbox").join("photo.jpg")
    }

    /// Fails unless the new version runs with the same networks, and has cleaned
    /// up after the time in which it could have been taken back.
    pub fn assert_replaced(&self) {
        let state_dir = self.installation.state_dir();
        wait_for("the end of the move", || {
            let ended = ["moved-from", "left-behind"].map(|name| !state_dir.join(name).exists());
            (state_dir.exists() && ended == [true; 2]).then_some(())
        });
        let client = self.installation.programs().join("tunnet.exe");
        wait_for("the same networks", || {
            node(&client).filter(|node| *node == self.node)
        });
        let command = service_command().unwrap();
        let daemon = self.installation.daemon().display().to_string();
        assert!(command.contains(&daemon), "{command}");
        let path = machine_variable("Path").unwrap();
        let [new, old] = [self.installation.programs(), self.old_bin()]
            .map(|dir| path.split(';').any(|entry| Path::new(entry) == dir));
        assert!(new && !old, "{path}");
        assert_eq!(machine_variable("TUNNET_STATE_DIR"), None);
        let left: Vec<_> = std::fs::read_dir(&self.installation.old_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["inbox"]);
        assert_eq!(std::fs::read_to_string(self.photo()).unwrap(), "received");
    }

    /// Fails unless v0.10.5 runs with the same networks, and goes on to.
    pub fn assert_still_installed(&self) {
        let client = self.old_bin().join("tunnet.exe");
        // A service that ended is started again after two seconds.
        for _ in 0..2 {
            wait_for("the same networks", || {
                node(&client).filter(|node| *node == self.node)
            });
            let command = service_command().unwrap();
            let old_dir = self.installation.old_dir.display().to_string();
            assert!(command.contains(&old_dir), "{command}");
            std::thread::sleep(Duration::from_secs(5));
        }
        assert!(!self.installation.state_dir().exists());
        assert!(self.photo().exists());
    }
}

impl Drop for EarlierRelease {
    fn drop(&mut self) {
        let Installation { dir, old_dir } = &self.installation;
        if std::thread::panicking() {
            for dir in [old_dir, &self.installation.state_dir()] {
                let log = std::fs::read_to_string(dir.join("service.log")).unwrap_or_default();
                let lines: Vec<_> = log.lines().collect();
                let last = lines[lines.len().saturating_sub(80)..].join("\n");
                eprintln!("--- {}\\service.log\n{last}", dir.display());
            }
            eprintln!("--- the service runs {:?}", service_command());
        }
        let quietly = |program: &str, args: &[&str]| {
            let _ = Command::new(system_program(program)).args(args).output();
        };
        quietly(
            "sc.exe",
            &["failure", "tunnet", "reset=", "0", "actions=", ""],
        );
        quietly("sc.exe", &["stop", "tunnet"]);
        std::thread::sleep(Duration::from_secs(5));
        quietly("taskkill.exe", &["/f", "/im", "tunnetd.exe"]);
        quietly("sc.exe", &["delete", "tunnet"]);
        let _ = set_path(&self.path_before);
        let _ = environment().delete_value("TUNNET_STATE_DIR");
        let deadline = Instant::now() + Duration::from_secs(30);
        for dir in [dir, old_dir] {
            while dir.exists() && Instant::now() < deadline {
                let _ = std::fs::remove_dir_all(dir);
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn environment() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(ENVIRONMENT, KEY_READ | KEY_WRITE)
        .unwrap()
}

fn set_path(path: &str) -> std::io::Result<()> {
    let mut value = path.to_reg_value();
    // It can name other variables, which only one type of value allows.
    value.vtype = environment().get_raw_value("Path")?.vtype;
    environment().set_raw_value("Path", &value)
}

fn machine_variable(name: &str) -> Option<String> {
    environment().get_value(name).ok()
}

/// What the registered service runs.
fn service_command() -> Option<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\tunnet")
        .and_then(|service| service.get_value("ImagePath"))
        .ok()
}

fn run(client: &Path, args: &[&str]) {
    let output = Command::new(client).args(args).output().unwrap();
    assert!(output.status.success(), "{args:?}: {output:#?}");
}

/// The identity of the node, followed by those of its networks.
fn node(client: &Path) -> Option<Vec<String>> {
    let status = Command::new(client).args(["status", "--json"]).output();
    let status: serde_json::Value = serde_json::from_slice(&status.ok()?.stdout).ok()?;
    let mut ids = vec![status["endpoint_id"].as_str()?.to_string()];
    for network in status["networks"].as_array()? {
        ids.push(network["network_id"].as_str()?.to_string());
    }
    Some(ids)
}

fn wait_for<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        std::thread::sleep(Duration::from_secs(1));
    }
}
