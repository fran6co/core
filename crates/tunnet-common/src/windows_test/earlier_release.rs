//! A machine on which the released v0.10.5 is installed, or was before this version.

use std::ffi::OsString;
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

/// v0.10.5 with a network, whose client installed the service. This changes the
/// service, the search path and the directories of the machine, so the tests that
/// use it are ignored by default, and need these variables:
///
/// - `TUNNET_TEST_DISPOSABLE_MACHINE`: `yes`, if nobody needs this machine later.
/// - `TUNNET_TEST_EARLIER_RELEASE`: a directory with the programs of v0.10.5.
/// - `TUNNET_TEST_BUILT`: one with the programs built here.
pub struct EarlierRelease {
    pub installation: Installation,
    pub built: PathBuf,
    /// The programs of v0.10.5.
    released: PathBuf,
    /// The node and its networks.
    node: Vec<String>,
    path_before: String,
    _turn: File,
}

impl EarlierRelease {
    pub fn install() -> Self {
        let machine = Self::unused_machine();
        let bin = machine.old_bin();
        // It copies itself to the search path, and cannot do that from there.
        let client = machine.released.join("tunnet.exe");
        machine.with_network(&client, &bin)
    }

    /// A machine with this version, a network, and what an earlier version leaves.
    pub fn replaced() -> Self {
        let machine = Self::unused_machine();
        let bin = machine.installation.programs();
        let client = machine.built.join("tunnet.exe");
        machine.with_network(&client, &bin)
    }

    fn unused_machine() -> Self {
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
        Self {
            installation,
            built,
            released,
            node: Vec::new(),
            path_before: machine_variable("Path").unwrap(),
            _turn: turn,
        }
    }

    /// Installs the service with `client`, whose programs go to `bin`, and creates a
    /// network.
    fn with_network(mut self, client: &Path, bin: &Path) -> Self {
        set_path(&format!("{};{}", self.path_before, bin.display())).unwrap();
        run(client, &["service", "install"]);
        run(client, &["service", "start"]);
        run(client, &["create", "--name", "before-the-update"]);
        let photo = self.photo();
        std::fs::create_dir_all(photo.parent().unwrap()).unwrap();
        std::fs::write(photo, "received").unwrap();
        self.node = wait_for("a network", || {
            node(client).and_then(|node| (node.len() == 2).then_some(node).ok_or("none".into()))
        });
        self
    }

    fn old_bin(&self) -> PathBuf {
        self.installation.old_dir.join("bin")
    }

    fn photo(&self) -> PathBuf {
        self.installation.old_dir.join("inbox").join("photo.jpg")
    }

    fn wait_for_networks(&self, client: &Path) {
        wait_for("the same networks", || {
            let now = node(client)?;
            let is_same = now == self.node;
            let differ = || format!("before: {:?}, now: {now:?}", self.node);
            is_same.then_some(()).ok_or_else(differ)
        });
    }

    /// Restarts the service as the desktop app 0.2.1 does. That is built with
    /// `tunnet-service` v0.10.0, which is the same as in this release. Like the app,
    /// the client has no daemon next to it, and finds the installed one through the
    /// search path. Returns what it said: it may see the service end.
    pub fn restart_with_desktop_app(&self) -> String {
        let dir = std::env::temp_dir().join(format!("tunnet-app-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let app = dir.join("tunnet.exe");
        std::fs::copy(self.released.join("tunnet.exe"), &app).unwrap();
        let mut path = self.installation.programs().into_os_string();
        path.push(";");
        path.push(std::env::var_os("PATH").unwrap());
        let output = Command::new(&app)
            .args(["service", "restart"])
            .env("PATH", path)
            .env_remove("TUNNET_STATE_DIR")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
        format!("{output:#?}")
    }

    /// Fails unless the new version runs with the same networks, and has cleaned
    /// up after the time in which it could have been taken back.
    pub fn assert_replaced(&self) {
        let state_dir = self.installation.state_dir();
        wait_for("the end of the move", || {
            let ended = ["moved-from", "left-behind"].map(|name| !state_dir.join(name).exists());
            let has_ended = state_dir.exists() && ended == [true; 2];
            has_ended.then_some(()).ok_or(format!("{ended:?}"))
        });
        let client = self.installation.programs().join("tunnet.exe");
        self.wait_for_networks(&client);
        let command = service_command().unwrap();
        let daemon = self.installation.daemon().display().to_string();
        assert!(command.contains(&daemon), "{command}");
        let path = machine_variable("Path").unwrap();
        let [new, old] = [self.installation.programs(), self.old_bin()]
            .map(|dir| path.split(';').any(|entry| Path::new(entry) == dir));
        assert!(new && !old, "{path}");
        assert_eq!(machine_variable("TUNNET_STATE_DIR"), None);
        assert_eq!(std::fs::read_to_string(self.photo()).unwrap(), "received");
    }

    /// Fails unless Windows starts the service again after its process was killed.
    pub fn assert_survives_a_crash(&self) {
        let before = service_process().expect("a running service");
        let id = before.to_string();
        let killed = system("taskkill.exe", &["/f", "/pid", &id]);
        wait_for("another process of the service", || {
            let now = service_process();
            let is_new = now.is_some_and(|now| now != before);
            is_new.then_some(()).ok_or_else(|| killed.clone())
        });
        self.wait_for_networks(&self.installation.programs().join("tunnet.exe"));
    }

    /// What is still in the directory of the earlier version.
    pub fn left(&self) -> Vec<OsString> {
        let entries = std::fs::read_dir(&self.installation.old_dir).unwrap();
        let mut left: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        left.sort();
        left
    }

    /// Fails unless v0.10.5 runs with the same networks, and goes on to.
    pub fn assert_still_installed(&self) {
        let client = self.old_bin().join("tunnet.exe");
        // A service that ended is started again after two seconds.
        for _ in 0..2 {
            self.wait_for_networks(&client);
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
            let of_the_manager = "*[System[Provider[@Name='Service Control Manager']]]";
            for (program, args) in [
                ("sc.exe", &["qc", "tunnet"][..]),
                ("sc.exe", &["qfailure", "tunnet"]),
                ("sc.exe", &["queryex", "tunnet"]),
                ("tasklist.exe", &["/v", "/fi", "imagename eq tunnetd.exe"]),
                (
                    "wevtutil.exe",
                    &[
                        "qe",
                        "System",
                        &format!("/q:{of_the_manager}"),
                        "/c:25",
                        "/rd:true",
                        "/f:text",
                    ],
                ),
            ] {
                eprintln!("--- {program} {args:?}\n{}", system(program, args));
            }
            eprintln!("--- events\n{}", events());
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
        // The next test looks for it.
        while service_command().is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(500));
        }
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

/// What a program of Windows says.
fn system(program: &str, args: &[&str]) -> String {
    match Command::new(system_program(program)).args(args).output() {
        Ok(output) => [output.stdout, output.stderr]
            .map(|text| String::from_utf8_lossy(&text).into_owned())
            .concat(),
        Err(error) => error.to_string(),
    }
}

/// The process of the service, if it runs.
fn service_process() -> Option<u32> {
    let status = system("sc.exe", &["queryex", "tunnet"]);
    let line = status.lines().find(|line| line.trim().starts_with("PID"))?;
    let id = line.split(':').nth(1)?.trim().parse().ok()?;
    (id != 0).then_some(id)
}

/// What Windows noted about Tunnet, such as the exception that ended a process.
fn events() -> String {
    const SCRIPT: &str = "Get-WinEvent -FilterHashtable @{ LogName = 'Application', 'System'; \
        StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue | \
        Where-Object Message -Match 'tunnet' | Select-Object -First 20 | \
        Format-List TimeCreated, ProviderName, Id, Message | Out-String -Width 200";
    let output = Command::new(crate::windows_security::powershell())
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env_remove("PSModulePath")
        .output();
    output.map_or_else(
        |error| error.to_string(),
        |output| String::from_utf8_lossy(&output.stdout).into_owned(),
    )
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

/// The identity of the node, followed by those of its networks, or what the client
/// says instead.
fn node(client: &Path) -> Result<Vec<String>, String> {
    let output = Command::new(client).args(["status", "--json"]).output();
    let output = output.map_err(|error| error.to_string())?;
    let ids = || -> Option<Vec<String>> {
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let mut ids = vec![status["endpoint_id"].as_str()?.to_string()];
        for network in status["networks"].as_array()? {
            ids.push(network["network_id"].as_str()?.to_string());
        }
        Some(ids)
    };
    ids().ok_or_else(|| {
        let [said, errors] =
            [&output.stdout, &output.stderr].map(|text| String::from_utf8_lossy(text));
        format!("{said}\n{errors}")
    })
}

/// Fails with the last answer if `look` finds nothing in time.
fn wait_for<T>(what: &str, mut look: impl FnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + Duration::from_secs(180);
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
