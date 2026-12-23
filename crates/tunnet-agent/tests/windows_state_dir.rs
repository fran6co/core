//! What a daemon that starts as an administrator does with a state directory
//! that ordinary accounts could reach. `%ProgramData%` is a temporary directory.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use tunnet_common::windows_test::{
    CLOSED_STATE_DIR, Forged, OrdinaryAccount, create_dir, daemon_answers, describe,
    one_daemon_at_a_time, program_data, wait_for_daemon,
};

const TUNNETD: &str = env!("CARGO_BIN_EXE_tunnetd");
const DAEMON_ARGS: [&str; 3] = ["--no-mdns", "--metrics-bind", "127.0.0.1:0"];

struct Machine {
    user: OrdinaryAccount,
    program_data: PathBuf,
    dir: tempfile::TempDir,
    _turn: File,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = tunnet_common::state_dir::forget(&self.state_dir());
    }
}

enum Start {
    Up(Daemon),
    /// With what it wrote.
    Ended(String),
}

struct Daemon {
    process: Child,
    output: PathBuf,
}

impl Daemon {
    /// What it has written so far.
    fn output(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Machine {
    fn new() -> Option<Self> {
        let user = OrdinaryAccount::create()?;
        let turn = one_daemon_at_a_time();
        assert!(!daemon_answers(), "another daemon runs on this machine");
        let dir = tempfile::tempdir().unwrap();
        Some(Self {
            user,
            program_data: program_data(dir.path()),
            dir,
            _turn: turn,
        })
    }

    fn state_dir(&self) -> PathBuf {
        self.program_data.join("tunnet")
    }

    /// The state directory as an earlier version made it.
    fn existing_state_dir(&self) -> PathBuf {
        let state_dir = self.state_dir();
        std::fs::create_dir(&state_dir).unwrap();
        state_dir
    }

    /// Starts `tunnetd` as an administrator.
    fn start(&self) -> Start {
        let output = self.dir.path().join("daemon.txt");
        let log = File::create(&output).unwrap();
        let child = Command::new(TUNNETD)
            .args(DAEMON_ARGS)
            .env("PROGRAMDATA", &self.program_data)
            .env_remove("TUNNET_STATE_DIR")
            .env_remove("TUNNET_API_PATH")
            .current_dir(self.dir.path())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut daemon = Daemon {
            process: child,
            output,
        };
        let mut exit = None;
        let ended = || {
            exit = daemon.process.try_wait().unwrap();
            exit.is_some()
        };
        let written = || std::fs::read_to_string(self.dir.path().join("daemon.txt")).unwrap();
        if wait_for_daemon(ended, written) {
            Start::Up(daemon)
        } else {
            Start::Ended(format!("{exit:?}\n{}", daemon.output()))
        }
    }

    fn start_up(&self) -> Daemon {
        match self.start() {
            Start::Up(daemon) => daemon,
            Start::Ended(output) => panic!("the daemon ended:\n{output}"),
        }
    }

    /// Starts `tunnetd` as the ordinary account with a state directory of its
    /// own, and stops it once it answers.
    fn start_as_user(&self) {
        let home = self.dir.path().join("home");
        create_dir(
            &home,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
        );
        let program = home.join("tunnetd.exe");
        std::fs::copy(TUNNETD, &program).unwrap();
        let state_dir = home.join("state");
        let mut args: Vec<&OsStr> = DAEMON_ARGS.iter().map(OsStr::new).collect();
        args.extend([OsStr::new("--state-dir"), state_dir.as_os_str()]);
        let env = [
            ("PROGRAMDATA", self.program_data.as_os_str()),
            ("TEMP", home.as_os_str()),
            ("TMP", home.as_os_str()),
        ];

        let daemon = self.user.start(&program, &args, &env, &home);

        let up = wait_for_daemon(
            || daemon.exit_code(Duration::ZERO).is_some(),
            || daemon.output(),
        );
        let exit = daemon.exit_code(Duration::ZERO);
        assert!(up, "the daemon ended: {exit:?}\n{}", daemon.output());
        let stopped = daemon.stop();
        // The next test starts another one.
        let deadline = Instant::now() + Duration::from_secs(30);
        while daemon_answers() {
            assert!(Instant::now() < deadline, "it still answers. {stopped}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Fails if the ordinary account can add something to `dir`.
    fn assert_closed(&self, dir: &Path, daemon: &Daemon) {
        let (file, subdirectory) = self.user.act(|| {
            (
                std::fs::write(dir.join("added-by-user"), ""),
                std::fs::create_dir(dir.join("added-by-user-dir")),
            )
        });
        assert!(
            file.is_err() && subdirectory.is_err(),
            "an ordinary account added a file ({file:?}) or a directory ({subdirectory:?}) to {}\n\
             daemon:\n{}",
            describe(dir),
            daemon.output()
        );
    }
}

/// The content of every file named `name` below `dir`.
fn files_named(dir: &Path, name: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_named(&path, name));
        } else if path.ends_with(name) {
            found.push(std::fs::read_to_string(path).unwrap());
        }
    }
    found
}

#[test]
fn a_rollback_that_an_ordinary_account_planted_is_not_done() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let update = machine.existing_state_dir().join("update");
    machine.user.act(|| {
        let previous = update.join("previous");
        std::fs::create_dir_all(&previous).unwrap();
        // Any program that ends by itself.
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        std::fs::copy(system.join("hostname.exe"), previous.join("tunnetd.exe")).unwrap();
        let record = serde_json::json!({
            "from_version": env!("CARGO_PKG_VERSION"),
            "to_version": "99.0.0",
            "api_version": tunnet_common::local_api::API_VERSION,
            "health_window_secs": 30,
            "boots": 0,
        });
        std::fs::write(update.join("pending.json"), record.to_string()).unwrap();
    });

    let start = machine.start();

    // The daemon starts a copy of the saved program under this name.
    let ran = update.join("tunnet-rollback-worker.exe").exists();
    match start {
        Start::Up(daemon) => {
            let output = daemon.output();
            assert!(!ran, "the daemon started the planted program:\n{output}");
        }
        Start::Ended(output) if ran => {
            panic!("the daemon started the planted program and ended:\n{output}")
        }
        Start::Ended(output) => panic!("the daemon ended:\n{output}"),
    }
}

#[test]
fn an_ordinary_account_cannot_add_to_the_state_directory_after_a_start() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let daemon = machine.start_up();
    let state_dir = machine.state_dir();

    machine.assert_closed(&state_dir, &daemon);
    machine.assert_closed(&state_dir.join("ipc"), &daemon);
}

#[test]
fn a_first_start_does_not_use_a_forged_state_directory() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let state_dir = machine.state_dir();
    let from = machine.dir.path().join("forged");
    let forged = Forged::dir(&machine.user, &from, &state_dir, CLOSED_STATE_DIR, |_| {});

    let daemon = machine.start_up();

    forged.open_up(&machine.user);
    machine.assert_closed(&state_dir, &daemon);
}

#[test]
fn a_first_start_does_not_use_the_state_directory_of_an_ordinary_account() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let state_dir = machine.state_dir();
    machine.user.act(|| {
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::write(state_dir.join("tunnet.toml"), "# planted").unwrap();
    });

    let daemon = machine.start_up();

    let output = daemon.output();
    assert!(!state_dir.join("tunnet.toml").exists(), "{output}");
    assert_eq!(files_named(&state_dir, "tunnet.toml"), ["# planted"]);
    machine.assert_closed(&state_dir, &daemon);
}

#[test]
fn entries_of_an_ordinary_account_are_set_aside_at_a_start() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let state_dir = machine.existing_state_dir();
    let kicks = state_dir.join("direct_pending_kick");
    std::fs::create_dir(&kicks).unwrap();
    let planted = [
        state_dir.join("tunnet.toml"),
        kicks.join("6b8c5cfa-6a4c-4f0b-8b8f-0f8f3a1c0000.json"),
    ];
    machine.user.act(|| {
        for path in &planted {
            std::fs::write(path, "# planted").unwrap();
        }
    });

    let daemon = machine.start_up();

    for path in &planted {
        let output = daemon.output();
        assert!(
            !path.exists(),
            "still used: {}\ndaemon:\n{output}",
            describe(path)
        );
        // Nothing is deleted.
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(files_named(&state_dir, name), ["# planted"], "{output}");
    }
}

/// The access list that the state directory of a service has.
const CLOSED: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a0;;;BU)";

#[test]
fn a_daemon_of_an_ordinary_account_starts_next_to_an_installed_service() {
    let Some(machine) = Machine::new() else {
        return;
    };
    create_dir(&machine.state_dir(), CLOSED);
    std::fs::create_dir(machine.state_dir().join("ipc")).unwrap();

    machine.start_as_user();
}

#[test]
fn a_daemon_of_an_ordinary_account_does_not_take_the_directory_of_the_service() {
    let Some(machine) = Machine::new() else {
        return;
    };

    machine.start_as_user();

    let state_dir = machine.state_dir();
    assert!(
        !state_dir.exists(),
        "a service could not be installed any more: {}",
        describe(&state_dir)
    );
}

/// Another library with the same name may be next to the program: the update
/// worker runs where an earlier version let every account add files.
#[test]
fn the_built_program_loads_its_libraries_from_the_system_only() {
    let flags = tunnet_common::windows_test::dependent_load_flags(Path::new(TUNNETD));
    assert_eq!(flags, 0x800, "LOAD_LIBRARY_SEARCH_SYSTEM32");
}

/// Without one, Windows also looks at files next to the program that say where
/// its libraries are.
#[test]
fn the_built_program_has_a_manifest_inside() {
    let program = std::fs::read(TUNNETD).unwrap();
    let element = b"requestedExecutionLevel";
    let found = program.windows(element.len()).any(|part| part == element);
    assert!(found, "no manifest in {TUNNETD}");
}
