//! Where a daemon that starts as an administrator keeps its state, and what it
//! does with a directory that ordinary accounts could reach. `%ProgramData%` and
//! `%ProgramFiles%` are temporary directories.
#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use tunnet_common::windows_test::{
    CLOSED_STATE_DIR, Forged, OrdinaryAccount, create_dir, daemon_answers, describe,
    one_daemon_at_a_time, program_data, program_files, wait_for_daemon,
};

const TUNNETD: &str = env!("CARGO_BIN_EXE_tunnetd");
const DAEMON_ARGS: [&str; 3] = ["--no-mdns", "--metrics-bind", "127.0.0.1:0"];

struct Machine {
    user: OrdinaryAccount,
    program_data: PathBuf,
    program_files: PathBuf,
    dir: tempfile::TempDir,
    _turn: File,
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
            program_files: program_files(dir.path()),
            dir,
            _turn: turn,
        })
    }

    /// Where an earlier version kept its state.
    fn old_dir(&self) -> PathBuf {
        self.program_data.join("tunnet")
    }

    /// Where this version keeps it.
    fn state_dir(&self) -> PathBuf {
        self.program_files.join("Tunnet").join("state")
    }

    /// Starts `tunnetd` as an administrator.
    fn start(&self, args: &[&OsStr]) -> Start {
        let output = self.dir.path().join("daemon.txt");
        let log = File::create(&output).unwrap();
        let child = Command::new(TUNNETD)
            .args(DAEMON_ARGS)
            .args(args)
            .env("PROGRAMDATA", &self.program_data)
            .env("PROGRAMFILES", &self.program_files)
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
        match self.start(&[]) {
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
            ("PROGRAMFILES", self.program_files.as_os_str()),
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

    /// Fails if the ordinary account can add something to the state directory.
    fn assert_state_is_closed(&self, daemon: &Daemon) {
        let dir = if self.state_dir().exists() {
            self.state_dir()
        } else {
            self.old_dir()
        };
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
            describe(&dir),
            daemon.output()
        );
    }
}

#[test]
fn a_rollback_that_an_ordinary_account_planted_is_not_done() {
    let Some(machine) = Machine::new() else {
        return;
    };
    std::fs::create_dir(machine.old_dir()).unwrap();
    let update = machine.old_dir().join("update");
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

    let start = machine.start(&[]);

    // The daemon starts a copy of the saved program under this name.
    let ran = update.join("tunnet-rollback-worker.exe").exists();
    let output = match &start {
        Start::Up(daemon) => daemon.output(),
        Start::Ended(output) => output.clone(),
    };
    assert!(!ran, "the daemon started the planted program:\n{output}");
    assert!(matches!(start, Start::Up(_)), "the daemon ended:\n{output}");
}

#[test]
fn an_ordinary_account_cannot_add_to_the_state_directory_after_a_start() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let daemon = machine.start_up();

    machine.assert_state_is_closed(&daemon);
}

#[test]
fn a_first_start_does_not_use_a_forged_state_directory() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let from = machine.dir.path().join("forged");
    let plant = |dir: &Path| std::fs::write(dir.join("tunnet.toml"), "# planted").unwrap();
    let old_dir = machine.old_dir();
    let forged = Forged::dir(&machine.user, &from, &old_dir, CLOSED_STATE_DIR, plant);

    let daemon = machine.start_up();

    forged.open_up(&machine.user);
    machine.assert_state_is_closed(&daemon);
    let config = machine.state_dir().join("tunnet.toml");
    assert!(!config.exists(), "copied: {}", daemon.output());
}

/// Runs the commands that the refusal suggests.
#[test]
fn a_chosen_state_directory_that_others_can_use_is_refused_until_it_is_closed() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let chosen = machine.program_data.join("chosen");
    machine.user.act(|| {
        std::fs::create_dir(&chosen).unwrap();
        std::fs::write(chosen.join("tunnet.toml"), "").unwrap();
    });
    let start = || machine.start(&[OsStr::new("--state-dir"), chosen.as_os_str()]);

    let refusal = match start() {
        Start::Ended(output) => output,
        Start::Up(daemon) => panic!("the daemon uses {}\n{}", describe(&chosen), daemon.output()),
    };
    let commands: Vec<_> = refusal
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("icacls "))
        .collect();
    assert!(!commands.is_empty(), "{refusal}");
    for command in commands {
        let output = Command::new("cmd")
            .raw_arg(format!("/d /s /c \"{command}\""))
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
    }

    let daemon = match start() {
        Start::Up(daemon) => daemon,
        Start::Ended(output) => panic!("{}\n{output}", describe(&chosen)),
    };
    let changed = machine
        .user
        .act(|| ["tunnet.toml", "added"].map(|name| std::fs::write(chosen.join(name), "").is_ok()));
    assert_eq!(changed, [false; 2], "{}", daemon.output());
}

#[test]
fn a_daemon_of_an_ordinary_account_leaves_the_directories_of_the_service_alone() {
    let Some(machine) = Machine::new() else {
        return;
    };

    machine.start_as_user();

    for dir in [machine.old_dir(), machine.state_dir()] {
        assert!(!dir.exists(), "{}", describe(&dir));
    }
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
