//! `tunnetd --service`, started by the service manager as SYSTEM.
//!
//! The service has a name of its own, and an environment in which
//! `%ProgramData%` and `%ProgramFiles%` are temporary directories.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use tunnet_common::windows_security::system_program;
use tunnet_common::windows_test::{
    OrdinaryAccount, daemon_answers, describe, one_daemon_at_a_time, program_data, program_files,
    wait_for_daemon,
};

const PATIENCE: Duration = Duration::from_secs(60);

/// A service that is deleted when this is dropped.
struct TestService {
    name: String,
}

impl TestService {
    fn create(command: &str, [program_data, program_files]: [&Path; 2]) -> Self {
        let service = Self {
            name: format!("tunnet-test-{}", uuid::Uuid::new_v4()),
        };
        let created = service.sc("create", &["binPath=", command, "start=", "demand"]);
        assert!(created.status.success(), "{created:?}");
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service.name);
        // v0.10.5 sets the last one for the whole machine. `reg`
        // reads `\0` as the separator.
        let variables = format!(
            r"PROGRAMDATA={0}\0PROGRAMFILES={1}\0ProgramW6432={1}\0TUNNET_STATE_DIR={0}\tunnet",
            program_data.display(),
            program_files.display()
        );
        let set = Command::new(system_program("reg.exe"))
            .args(["add", &key, "/v", "Environment", "/t", "REG_MULTI_SZ"])
            .args(["/d", &variables, "/f"])
            .output()
            .unwrap();
        assert!(set.status.success(), "{set:?}");
        service
    }

    fn sc(&self, verb: &str, args: &[&str]) -> Output {
        Command::new(system_program("sc.exe"))
            .arg(verb)
            .arg(&self.name)
            .args(args)
            .output()
            .unwrap()
    }

    fn state(&self) -> String {
        String::from_utf8_lossy(&self.sc("query", &[]).stdout).into_owned()
    }

    fn has_stopped(&self) -> bool {
        self.state().contains("STOPPED")
    }

    /// Asks until it has stopped: a service that is starting takes no requests.
    fn stop(&self) -> bool {
        until(PATIENCE, || {
            self.has_stopped() || {
                self.sc("stop", &[]);
                false
            }
        })
    }
}

impl Drop for TestService {
    fn drop(&mut self) {
        if !self.stop() {
            let filter = format!("SERVICES eq {}", self.name);
            let _ = Command::new(system_program("taskkill.exe"))
                .args(["/f", "/fi", &filter])
                .output();
        }
        self.sc("delete", &[]);
    }
}

/// Whether `condition` becomes true in time.
fn until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// Copies the built daemon to `bin` in `dir`. Returns the command of a service that
/// runs it.
fn install_in(dir: &Path) -> String {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let program = bin.join("tunnetd.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_tunnetd"), &program).unwrap();
    format!(
        "\"{}\" --service --no-mdns --metrics-bind 127.0.0.1:0",
        program.display()
    )
}

/// Fails if a service would see other directories than the given ones: the daemon
/// would then use the real ones. No service of ours has run until then.
fn check_environment(dirs: [&Path; 2], dir: &Path) {
    let answer = dir.join("environment.txt");
    // With `!`, so that no variable is expanded before the command runs.
    let command = format!(
        "cmd.exe /d /v:on /s /c \"echo !PROGRAMDATA!;!ProgramW6432!> \"{}\"\"",
        answer.display()
    );
    let probe = TestService::create(&command, dirs);
    // The start fails, because this is no service, but the command runs.
    let started = probe.sc("start", &[]);
    let seen = || std::fs::read_to_string(&answer).unwrap_or_default();

    let answered = until(PATIENCE, || seen().ends_with('\n'));

    assert!(answered, "{started:?} {}", probe.state());
    let expected = dirs.map(|dir| dir.to_str().unwrap()).join(";");
    assert_eq!(seen().trim_end(), expected);
}

#[test]
fn the_service_uses_nothing_that_an_ordinary_account_planted() {
    let Some(user) = OrdinaryAccount::create() else {
        return;
    };
    let _turn = one_daemon_at_a_time();
    assert!(!daemon_answers(), "another daemon runs on this machine");
    let dir = tempfile::tempdir().unwrap();
    let program_data = program_data(dir.path());
    let program_files = program_files(dir.path());
    let dirs = [program_data.as_path(), &program_files];
    check_environment(dirs, dir.path());
    let old_dir = program_data.join("tunnet");
    let state_dir = program_files.join("Tunnet").join("state");
    std::fs::create_dir(&old_dir).unwrap();
    let previous = old_dir.join("update").join("previous");
    user.act(|| {
        std::fs::create_dir_all(&previous).unwrap();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        std::fs::copy(system.join("hostname.exe"), previous.join("tunnetd.exe")).unwrap();
        let record = serde_json::json!({
            "from_version": env!("CARGO_PKG_VERSION"),
            "to_version": "99.0.0",
            "api_version": tunnet_common::local_api::API_VERSION,
            "health_window_secs": 30,
            "boots": 0,
        });
        let update = previous.parent().unwrap();
        std::fs::write(update.join("pending.json"), record.to_string()).unwrap();
    });
    let command = install_in(&program_files.join("Tunnet"));
    let service = TestService::create(&command, dirs);
    let log = |dir: &Path| std::fs::read_to_string(dir.join("service.log")).unwrap_or_default();
    let details = || {
        let logs = [&state_dir, &old_dir].map(|dir| log(dir));
        format!("{}\nlogs: {logs:#?}", service.state())
    };

    let started = service.sc("start", &[]);
    assert!(started.status.success(), "{started:?}");
    let up = wait_for_daemon(|| service.has_stopped(), details);

    let worker = old_dir.join("update").join("tunnet-rollback-worker.exe");
    assert!(!worker.exists(), "the planted program ran: {}", details());
    assert!(up, "the service ended: {}", details());
    // The log is written by another thread.
    let logs = until(PATIENCE, || !log(&state_dir).is_empty());
    assert!(logs, "{}", details());
    let added = user.act(|| std::fs::write(state_dir.join("added"), ""));
    assert!(added.is_err(), "{}", describe(&state_dir));
    assert!(service.stop(), "it does not stop: {}", details());
}

/// The desktop app 0.2.1 copies the installed daemon there. Here it is not the
/// registered service of the machine, so that is not changed.
#[test]
fn a_service_does_not_serve_from_the_directory_of_an_earlier_version() {
    let Some(user) = OrdinaryAccount::create() else {
        return;
    };
    let _turn = one_daemon_at_a_time();
    assert!(!daemon_answers(), "another daemon runs on this machine");
    let dir = tempfile::tempdir().unwrap();
    let program_data = program_data(dir.path());
    let program_files = program_files(dir.path());
    let dirs = [program_data.as_path(), &program_files];
    check_environment(dirs, dir.path());
    install_in(&program_files.join("Tunnet"));
    let old_dir = program_data.join("tunnet");
    let command = install_in(&old_dir);
    user.act(|| std::fs::write(old_dir.join("bin").join("version.dll"), "planted").unwrap());
    let service = TestService::create(&command, dirs);
    let log = || std::fs::read_to_string(old_dir.join("service.log")).unwrap_or_default();
    let details = || format!("{}\nlog: {}", service.state(), log());

    let started = service.sc("start", &[]);
    assert!(started.status.success(), "{started:?}");
    let up = wait_for_daemon(|| service.has_stopped(), details);

    assert!(!up, "it serves from there: {}", details());
    assert!(log().contains("tunnet service install"), "{}", details());
}
