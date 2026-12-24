//! `tunnet status` for an account that cannot read the daemon's state.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tunnet_common::local_api::{API_VERSION, NetworkSummary, NodeModeApi, NodeSummary};

const TUNNET: &str = env!("CARGO_BIN_EXE_tunnet");

/// Answers one request as a daemon that belongs to a network.
async fn answer(mut client: impl AsyncRead + AsyncWrite + Unpin) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        match client.read_u8().await {
            Ok(byte) => request.push(byte),
            // Only looked whether someone listens.
            Err(_) => return,
        }
    }
    let node = NodeSummary {
        endpoint_id: "aa".repeat(32),
        hostname: "laptop".into(),
        mode: NodeModeApi::Direct,
        daemon_version: "1.2.3".into(),
        api_version: API_VERSION,
        data_plane_up: true,
        uptime_secs: 1,
        snapshot_version: 1,
        networks: Vec::<NetworkSummary>::new(),
        on_demand: None,
        lookup: None,
        control: None,
        relay: None,
    };
    let body = serde_json::to_string(&node).unwrap();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(response.as_bytes()).await.unwrap();
    client.flush().await.unwrap();
}

fn assert_connected(output: &str) {
    let status: serde_json::Value =
        serde_json::from_str(output).unwrap_or_else(|_| panic!("not a status: {output}"));
    assert_eq!(status["connected"], true, "{output}");
    assert_eq!(status["daemon_running"], true, "{output}");
    assert_eq!(status["hostname"], "laptop", "{output}");
    assert_eq!(status["mode"], "Direct", "{output}");
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Output;

    use super::*;

    /// A state directory whose state this user may not read.
    /// `None` for a user, such as root, whom permissions do not stop.
    fn unreadable_state() -> Option<tempfile::TempDir> {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        std::fs::write(&state, "{}").unwrap();
        std::fs::set_permissions(&state, PermissionsExt::from_mode(0o000)).unwrap();
        std::fs::read(&state).is_err().then_some(dir)
    }

    async fn status(dir: &Path) -> Output {
        tokio::process::Command::new(TUNNET)
            .args(["status", "--json", "--state-dir"])
            .arg(dir)
            .env("TUNNET_API_PATH", dir.join("api.sock"))
            .env("TUNNET_RUNTIME_DIR", dir)
            // Finds no service manager to ask.
            .env("PATH", dir)
            .current_dir(dir)
            .output()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_daemon_is_asked_when_the_state_is_unreadable() {
        let Some(dir) = unreadable_state() else {
            return;
        };
        let daemon = tokio::net::UnixListener::bind(dir.path().join("api.sock")).unwrap();
        tokio::spawn(async move {
            loop {
                answer(daemon.accept().await.unwrap().0).await;
            }
        });

        let output = status(dir.path()).await;

        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{error}");
        assert_connected(&String::from_utf8_lossy(&output.stdout));
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tokio::net::windows::named_pipe::ServerOptions;
    use tunnet_common::windows_test::{
        OrdinaryAccount, create_dir, one_daemon_at_a_time, program_data, program_files,
    };

    use super::*;

    const ADMINISTRATORS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// A daemon on a pipe of its own, and a person who asks for the status.
    struct Machine {
        user: OrdinaryAccount,
        pipe: String,
        /// Where the account may write.
        home: PathBuf,
        dir: tempfile::TempDir,
        /// The client also tries the usual name.
        _turn: std::fs::File,
    }

    impl Machine {
        fn new() -> Option<Self> {
            let user = OrdinaryAccount::create()?;
            let turn = one_daemon_at_a_time();
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            create_dir(&home, &format!("{ADMINISTRATORS}(A;OICI;FA;;;BU)"));
            std::fs::copy(TUNNET, home.join("tunnet.exe")).unwrap();
            Some(Self {
                user,
                pipe: format!(r"\\.\pipe\tunnet-test-{}", uuid::Uuid::new_v4()),
                home,
                dir,
                _turn: turn,
            })
        }

        /// What `tunnet status` says while the daemon answers on the pipe.
        fn status(&self, env: &[(&str, &OsStr)]) -> String {
            // Only the account that creates a pipe may write to it.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let mut daemon = {
                let _runtime = runtime.enter();
                self.user
                    .act(|| ServerOptions::new().create(&self.pipe))
                    .unwrap()
            };
            let client = self.user.start(
                &self.home.join("tunnet.exe"),
                &[OsStr::new("status"), OsStr::new("--json")],
                env,
                &self.home,
            );
            let serve = async {
                loop {
                    let connected =
                        tokio::time::timeout(Duration::from_millis(100), daemon.connect()).await;
                    if let Ok(connected) = connected {
                        let next = ServerOptions::new().create(&self.pipe).unwrap();
                        let connection = std::mem::replace(&mut daemon, next);
                        // An error means that the client has already left. It
                        // first looks whether someone listens.
                        if connected.is_ok() {
                            answer(connection).await;
                        }
                    }
                    if let Some(code) = client.exit_code(Duration::ZERO) {
                        return code;
                    }
                }
            };
            let code = self.user.act(|| runtime.block_on(serve));
            let output = client.output();
            assert_eq!(code, 0, "{output}");
            output
        }
    }

    /// The state directory is as the service leaves it: Users may pass through
    /// it, but not read the state.
    #[test]
    fn an_ordinary_account_sees_the_status_of_the_service() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let state_dir = machine.dir.path().join("state");
        create_dir(&state_dir, &format!("{ADMINISTRATORS}(A;;0x1200a0;;;BU)"));
        std::fs::write(state_dir.join("state.json"), "{}").unwrap();
        let hidden = machine
            .user
            .act(|| std::fs::read(state_dir.join("state.json")));
        assert!(hidden.is_err(), "the state is readable");
        let name = machine.home.join("name-of-the-pipe");
        std::fs::write(&name, &machine.pipe).unwrap();

        let output = machine.status(&[
            ("TUNNET_STATE_DIR", state_dir.as_os_str()),
            ("TUNNET_API_PATH", name.as_os_str()),
        ]);

        assert_connected(&output);
    }

    /// Every account can write the name of its own pipe where an earlier version
    /// kept that of the daemon.
    #[test]
    fn a_planted_name_does_not_lead_to_another_pipe() {
        // The client asks at the usual pipe, where a developer may have a daemon.
        if std::env::var_os("CI").is_none() {
            return;
        }
        let Some(machine) = Machine::new() else {
            return;
        };
        let program_data = program_data(machine.dir.path());
        let program_files: &Path = &program_files(machine.dir.path());
        let ipc = program_data.join("tunnet").join("ipc");
        machine.user.act(|| {
            std::fs::create_dir_all(&ipc).unwrap();
            std::fs::write(ipc.join("tunnetd.pipe"), &machine.pipe).unwrap();
        });

        let output = machine.status(&[
            ("PROGRAMDATA", program_data.as_os_str()),
            ("PROGRAMFILES", program_files.as_os_str()),
            ("ProgramW6432", program_files.as_os_str()),
        ]);

        let status: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(status["daemon_running"], false, "{output}");
    }

    /// Nobody knows whose it is, so it is not taken over, but the person is told.
    #[test]
    fn state_of_an_earlier_version_that_was_not_taken_over_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let old_dir = dir.path().join("ProgramData").join("tunnet");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::write(old_dir.join("state.json"), "{}").unwrap();

        let output = std::process::Command::new(TUNNET)
            .arg("status")
            .env("PROGRAMDATA", dir.path().join("ProgramData"))
            .env("PROGRAMFILES", dir.path().join("Program Files"))
            .env("ProgramW6432", dir.path().join("Program Files"))
            .env_remove("TUNNET_STATE_DIR")
            // No daemon has written the name of its pipe there.
            .env("TUNNET_API_PATH", dir.path().join("name-of-the-pipe"))
            .output()
            .unwrap();

        let written = String::from_utf8_lossy(&output.stdout);
        assert!(written.contains("install --take-over"), "{written}");
        assert!(written.contains(old_dir.to_str().unwrap()), "{written}");
    }
}
