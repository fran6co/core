//! `tunnetd --service`, started by the service manager as SYSTEM.
//!
//! The service has a name of its own, and an environment in which
//! `%ProgramData%` is a temporary directory.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use tunnet_common::windows_security::system_program;
use tunnet_common::windows_test::{
    OrdinaryAccount, daemon_answers, describe, one_daemon_at_a_time, program_data, wait_for_daemon,
};

const PATIENCE: Duration = Duration::from_secs(60);

/// A service that is deleted when this is dropped.
struct TestService {
    name: String,
}

impl TestService {
    fn create(command: &str, program_data: &Path) -> Self {
        let service = Self {
            name: format!("tunnet-test-{}", uuid::Uuid::new_v4()),
        };
        let created = service.sc("create", &["binPath=", command, "start=", "demand"]);
        assert!(created.status.success(), "{created:?}");
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service.name);
        // An installed Tunnet sets the second one for the whole machine. `reg`
        // reads `\0` as the separator.
        let variables = format!(
            r"PROGRAMDATA={0}\0TUNNET_STATE_DIR={0}\tunnet",
            program_data.display()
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

/// Fails if a service would see another `%ProgramData%` than the given one: the
/// daemon would then use the real one. No service of ours has run until then.
fn check_environment(program_data: &Path, dir: &Path) {
    let answer = dir.join("environment.txt");
    // With `!`, so that the variable is not expanded before the command runs.
    let command = format!(
        "cmd.exe /d /v:on /s /c \"echo !PROGRAMDATA!> \"{}\"\"",
        answer.display()
    );
    let probe = TestService::create(&command, program_data);
    // The start fails, because this is no service, but the command runs.
    let started = probe.sc("start", &[]);
    let seen = || std::fs::read_to_string(&answer).unwrap_or_default();

    let answered = until(PATIENCE, || seen().ends_with('\n'));

    assert!(answered, "{started:?} {}", probe.state());
    assert_eq!(Path::new(seen().trim_end()), program_data);
}

#[test]
fn the_service_protects_its_directory_before_it_uses_it() {
    let Some(user) = OrdinaryAccount::create() else {
        return;
    };
    let _turn = one_daemon_at_a_time();
    assert!(!daemon_answers(), "another daemon runs on this machine");
    let dir = tempfile::tempdir().unwrap();
    let program_data = program_data(dir.path());
    check_environment(&program_data, dir.path());
    let state_dir = program_data.join("tunnet");
    std::fs::create_dir(&state_dir).unwrap();
    let previous = state_dir.join("update").join("previous");
    user.act(|| {
        std::fs::write(state_dir.join("service.log"), "planted").unwrap();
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
    let command = format!(
        "\"{}\" --service --no-mdns --metrics-bind 127.0.0.1:0",
        env!("CARGO_BIN_EXE_tunnetd")
    );
    let service = TestService::create(&command, &program_data);
    let log = || std::fs::read_to_string(state_dir.join("service.log")).unwrap_or_default();
    let details = || format!("{}\nlog:\n{}", service.state(), log());

    let started = service.sc("start", &[]);
    assert!(started.status.success(), "{started:?}");
    let up = wait_for_daemon(|| service.has_stopped(), details);

    assert!(up, "the service ended: {}", details());
    let worker = state_dir.join("update").join("tunnet-rollback-worker.exe");
    assert!(!worker.exists(), "the planted program ran: {}", details());
    // The log is written by another thread.
    let logged = "only administrators can change the state directory from now on";
    assert!(until(PATIENCE, || log().contains(logged)), "{}", details());
    assert!(!log().contains("planted"), "{}", details());
    let added = user.act(|| std::fs::write(state_dir.join("added"), ""));
    assert!(added.is_err(), "{}", describe(&state_dir));
    assert!(service.stop(), "it does not stop: {}", details());
    tunnet_common::state_dir::forget(&state_dir).unwrap();
}
