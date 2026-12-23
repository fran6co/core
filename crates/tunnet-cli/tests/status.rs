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
    use std::time::Duration;

    use tokio::net::windows::named_pipe::ServerOptions;
    use tunnet_common::windows_test::{OrdinaryAccount, create_dir, one_daemon_at_a_time};

    use super::*;

    const ADMINISTRATORS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// The state directory is as the service leaves it: Users may pass through
    /// it, and read the name of the pipe but not the state.
    #[test]
    fn an_ordinary_account_sees_the_status_of_the_service() {
        let Some(user) = OrdinaryAccount::create() else {
            return;
        };
        // While the pipe below is busy, the client also tries the usual name.
        let _turn = one_daemon_at_a_time();
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("tunnet");
        create_dir(&state_dir, &format!("{ADMINISTRATORS}(A;;0x1200a0;;;BU)"));
        std::fs::write(state_dir.join("state.json"), "{}").unwrap();
        for readable in ["ipc", "bin"] {
            create_dir(
                &state_dir.join(readable),
                &format!("{ADMINISTRATORS}(A;OICI;FRFX;;;BU)"),
            );
        }
        let program = state_dir.join("bin").join("tunnet.exe");
        std::fs::copy(TUNNET, &program).unwrap();
        let pipe = format!(r"\\.\pipe\tunnet-test-{}", uuid::Uuid::new_v4());
        std::fs::write(state_dir.join("ipc").join("tunnetd.pipe"), &pipe).unwrap();
        let home = dir.path().join("home");
        create_dir(&home, &format!("{ADMINISTRATORS}(A;OICI;FA;;;BU)"));
        let hidden = user.act(|| std::fs::read(state_dir.join("state.json")));
        assert!(hidden.is_err(), "the state is readable");

        // Only the account that creates a pipe may write to it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut daemon = {
            let _runtime = runtime.enter();
            user.act(|| ServerOptions::new().create(&pipe)).unwrap()
        };
        let client = user.start(
            &program,
            &[OsStr::new("status"), OsStr::new("--json")],
            &[("PROGRAMDATA", dir.path().as_os_str())],
            &home,
        );
        let serve = async {
            loop {
                let connected =
                    tokio::time::timeout(Duration::from_millis(100), daemon.connect()).await;
                if let Ok(connected) = connected {
                    let next = ServerOptions::new().create(&pipe).unwrap();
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
        let code = user.act(|| runtime.block_on(serve));
        let output = client.output();

        assert_eq!(code, 0, "{output}");
        assert_connected(&output);
    }
}
