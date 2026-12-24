//! A client of daemons that other accounts pretend to be. Everything here runs
//! as one account, so a client is told that it runs as another.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use rstest::rstest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tunnet_common::local_api::{MetaInfo, NetworkJoinRequest, NodeModeApi};

use crate::TunnetClient;
use crate::daemon::Daemon;
use crate::listener::{ADMINISTRATORS, Caller, SYSTEM, may_serve};

const SECRET: &str = "the plans";

/// A daemon that takes everything, and writes down what it gets.
struct Listener {
    dir: tempfile::TempDir,
    got: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl Listener {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let task = serve(dir.path().join("tunnetd"), got.clone());
        Self { dir, got, task }
    }

    fn place(&self) -> PathBuf {
        self.dir.path().join("tunnetd")
    }

    fn got(&self) -> String {
        String::from_utf8_lossy(&self.got.lock()).into_owned()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(unix)]
fn serve(place: PathBuf, got: Arc<Mutex<Vec<u8>>>) -> JoinHandle<()> {
    let socket = tokio::net::UnixListener::bind(place).unwrap();
    tokio::spawn(async move {
        loop {
            let (connection, _) = socket.accept().await.unwrap();
            tokio::spawn(answer(connection, got.clone()));
        }
    })
}

/// The pipe belongs to the account of this process, not to the administrators,
/// also if it is one of them.
#[cfg(windows)]
fn serve(place: PathBuf, got: Arc<Mutex<Vec<u8>>>) -> JoinHandle<()> {
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES};
    use windows::core::{HSTRING, PWSTR};

    fn create(name: &str) -> NamedPipeServer {
        let mut account = Caller::current().unwrap().account;
        let mut shown = PWSTR::null();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the SID and the attributes outlive the calls that get them, and
        // what Windows allocates is freed after its last use.
        unsafe {
            ConvertSidToStringSidW(PSID(account.as_mut_ptr().cast()), &mut shown).unwrap();
            let rules = format!("O:{}D:(A;;GA;;;WD)", shown.to_string().unwrap());
            LocalFree(Some(HLOCAL(shown.0.cast())));
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(rules),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .unwrap();
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            let pipe = ServerOptions::new()
                .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
                .unwrap();
            LocalFree(Some(HLOCAL(descriptor.0)));
            pipe
        }
    }

    let dir = place.parent().unwrap().file_name().unwrap();
    let name = format!(r"\\.\pipe\tunnet-test-{}", dir.to_str().unwrap());
    std::fs::write(&place, &name).unwrap();
    let mut pipe = create(&name);
    tokio::spawn(async move {
        loop {
            let connected = pipe.connect().await;
            let connection = std::mem::replace(&mut pipe, create(&name));
            if connected.is_ok() {
                tokio::spawn(answer(connection, got.clone()));
            }
        }
    })
}

/// A place in `dir` where nobody listens.
fn silent_place(dir: &tempfile::TempDir) -> PathBuf {
    let place = dir.path().join("silent");
    #[cfg(windows)]
    std::fs::write(&place, r"\\.\pipe\tunnet-test-silent").unwrap();
    place
}

/// Reads one request, which need not have arrived whole, and accepts it.
async fn answer(mut connection: impl AsyncRead + AsyncWrite + Unpin, got: Arc<Mutex<Vec<u8>>>) {
    let mut request = Vec::new();
    let mut chunk = vec![0; 1 << 16];
    while let Ok(read) = connection.read(&mut chunk).await
        && read > 0
    {
        got.lock().extend(&chunk[..read]);
        request.extend(&chunk[..read]);
        let is_get = request.starts_with(b"GET ") && request.ends_with(b"\r\n\r\n");
        if is_get || request.ends_with(b"}") || request.ends_with(b"0\r\n\r\n") {
            break;
        }
    }
    let answer = if request.starts_with(b"GET /v1/meta ") {
        let meta = MetaInfo {
            api_version: 99,
            daemon_version: "99.0.0".into(),
            mode: NodeModeApi::Direct,
            features: vec![],
            permissions: vec![],
        };
        serde_json::to_string(&meta).unwrap()
    } else {
        r#"{"message":"done","transfers":[]}"#.into()
    };
    let len = answer.len();
    let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n{answer}");
    // A client that only looks whether anyone listens does not wait for it.
    connection.write_all(answer.as_bytes()).await.ok();
}

fn client_as(caller: fn() -> io::Result<Caller>, places: Vec<PathBuf>) -> TunnetClient {
    TunnetClient::of(Daemon {
        named: None,
        places,
        caller,
    })
}

/// An ordinary account that is not the one of this process.
fn someone_else() -> io::Result<Caller> {
    let mut caller = Caller::current()?;
    #[cfg(unix)]
    {
        caller.uid = 4242;
    }
    #[cfg(windows)]
    {
        caller.account = b"someone else".to_vec();
    }
    Ok(caller)
}

/// Root's listeners are trusted by everyone, and so are SYSTEM's.
fn runs_as_ordinary_account() -> bool {
    #[cfg(unix)]
    let is_ordinary = Caller::current().unwrap().uid != 0;
    #[cfg(windows)]
    let is_ordinary = Caller::current().unwrap().account != SYSTEM;
    is_ordinary
}

#[derive(Debug, Clone, Copy)]
enum Asked {
    Send,
    Join,
    Events,
    IsRunning,
}

impl Asked {
    async fn of(self, client: &TunnetClient) -> anyhow::Result<()> {
        match self {
            Self::Send => {
                let dir = tempfile::tempdir()?;
                let file = dir.path().join("plans.txt");
                std::fs::write(&file, SECRET)?;
                client.transfers_send(&file, "db", None).await?;
            }
            Self::Join => {
                let request = NetworkJoinRequest {
                    invite_code: SECRET.into(),
                    hostname: None,
                    auto_accept_firewall: false,
                    no_encrypt_state: false,
                };
                client.network_join(&request).await?;
            }
            Self::Events => client.events(|_| Ok(())).await?,
            Self::IsRunning => anyhow::ensure!(client.is_daemon_running().await?),
        }
        Ok(())
    }
}

#[rstest]
#[tokio::test]
async fn an_account_that_poses_as_the_daemon_gets_nothing(
    #[values(Asked::Send, Asked::Join, Asked::Events, Asked::IsRunning)] asked: Asked,
) {
    if !runs_as_ordinary_account() {
        return;
    }
    let impostor = Listener::start();
    let client = client_as(someone_else, vec![impostor.place()]);

    let answered = asked.of(&client).await;

    assert_eq!(impostor.got(), "", "what the other account got");
    let refusal = answered.expect_err("the client trusted it").to_string();
    let place = impostor.place().display().to_string();
    assert!(refusal.contains(&place), "{refusal}");
    assert!(!refusal.contains("not running"), "{refusal}");
}

#[cfg(unix)]
#[tokio::test]
async fn root_gives_nothing_to_the_socket_of_an_ordinary_account() {
    if !runs_as_ordinary_account() {
        return;
    }
    let socket = Listener::start();
    let client = client_as(|| Ok(Caller { uid: 0 }), vec![socket.place()]);

    let answered = Asked::Send.of(&client).await;

    assert_eq!(socket.got(), "", "what the ordinary account got");
    let refusal = answered.expect_err("root trusted it").to_string();
    assert!(refusal.contains("not root"), "{refusal}");
}

#[tokio::test]
async fn a_refusal_says_where_no_daemon_answers_and_who_listens_instead() {
    if !runs_as_ordinary_account() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let silent = silent_place(&dir);
    let impostor = Listener::start();
    let client = client_as(someone_else, vec![silent.clone(), impostor.place()]);

    let refusal = client.meta().await.expect_err("the client trusted it");

    let refusal = refusal.to_string();
    for place in [&silent, &impostor.place()] {
        assert!(refusal.contains(place.to_str().unwrap()), "{refusal}");
    }
    for way_around in ["TUNNET_", "sudo", "start"] {
        assert!(!refusal.contains(way_around), "{refusal}");
    }
}

#[tokio::test]
async fn a_daemon_of_the_same_account_is_used() {
    let daemon = Listener::start();
    let dir = tempfile::tempdir().unwrap();
    let places = vec![silent_place(&dir), daemon.place()];
    let client = client_as(Caller::current, places);

    for asked in [Asked::IsRunning, Asked::Join, Asked::Send] {
        asked.of(&client).await.unwrap();
    }

    assert!(daemon.got().contains(SECRET));
}

/// Whoever named the path chose who listens there.
#[tokio::test]
async fn a_daemon_on_a_named_path_is_used_whoever_runs_it() {
    let daemon = Listener::start();
    let client = TunnetClient::of(Daemon {
        named: Some(daemon.place()),
        places: vec![],
        caller: someone_else,
    });

    for asked in [Asked::IsRunning, Asked::Join, Asked::Send] {
        asked.of(&client).await.unwrap();
    }

    assert!(daemon.got().contains(SECRET));
}

#[tokio::test]
async fn a_named_path_where_nobody_listens_does_not_lead_to_another_daemon() {
    let other = Listener::start();
    let dir = tempfile::tempdir().unwrap();
    let client = TunnetClient::of(Daemon {
        named: Some(silent_place(&dir)),
        places: vec![other.place()],
        caller: Caller::current,
    });

    assert!(!client.is_daemon_running().await.unwrap());
    let refusal = Asked::Join.of(&client).await.unwrap_err().to_string();
    assert!(refusal.contains("not running"), "{refusal}");
    assert_eq!(other.got(), "", "what the other daemon got");
}

#[cfg(unix)]
#[rstest]
#[case::root_to_anyone(0, 1000, true)]
#[case::root_to_root(0, 0, true)]
#[case::the_caller_itself(1000, 1000, true)]
#[case::someone_else(1001, 1000, false)]
#[case::an_ordinary_account_to_root(1000, 0, false)]
fn only_root_and_the_caller_may_listen(
    #[case] listener: u32,
    #[case] caller: u32,
    #[case] trusted: bool,
) {
    let judged = crate::listener::may_listen(listener, caller);
    assert_eq!(judged.is_ok(), trusted, "{judged:?}");
}

/// In a container, every account that has no number there looks the same.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn an_account_unknown_in_this_container_may_not_listen() {
    for caller in [0, 1000, 65534] {
        assert!(crate::listener::may_listen(65534, caller).is_err());
    }
}

/// Windows shows who made a pipe, and in which logon session an end of it was
/// opened. The daemon's pipe lets everyone who is logged on open further ends.
#[rstest]
#[case::the_service(&SYSTEM, 0, true)]
#[case::an_elevated_daemon(&ADMINISTRATORS, 1, true)]
#[case::the_caller_itself(b"alice", 1, true)]
#[case::someone_else(b"mallory", 1, false)]
#[case::someone_else_without_a_session(b"mallory", 0, false)]
#[case::an_end_added_by_someone_else(&SYSTEM, 2, false)]
fn only_administrators_and_the_caller_may_serve_a_pipe(
    #[case] owner: &[u8],
    #[case] logon_session: u32,
    #[case] trusted: bool,
) {
    let judged = may_serve((owner, logon_session), (b"alice", 1));
    assert_eq!(judged.is_ok(), trusted, "{judged:?}");
}
