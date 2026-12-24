//! Stopping the embedded SSH server, and starting it again on one address.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::Duration;

use kameo::actor::{ActorRef, Spawn};
use rstest::rstest;
use russh::client::{AuthResult, Handle, Msg};
use russh::{Channel, ChannelMsg, ChannelWriteHalf};
use russh_sftp::client::SftpSession;
#[cfg(target_os = "linux")]
use russh_sftp::protocol::ReadLink;
use russh_sftp::protocol::{FileAttributes, Init, Open, OpenFlags, Packet, Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tunnet_common::policy::PolicyBundle;
use tunnet_common::ws::ClientMsg;
use tunnet_common::{DnsConfig, PeerEntry};
use tunnet_core::agent_config::DirectSshSection;
use tunnet_core::direct::AuthCache;
use tunnet_core::handle_shortage::{Shortage, run_alone};
use tunnet_core::stream::TUNNEL_STREAM_ALPN;
use tunnet_core::{AclEngine, ConnPool, RoutingTable, SelfIdentity, StatePaths};
use uuid::Uuid;

use super::authorize::BindingPolicy;
use super::{SshBinding, SshIntercept, SshServeDeps, SshServer, start_ssh_server};
use crate::actors::ssh_registry::{KillSession, SshRegistryActor};

/// Longer than anything below should take, so that only a hang ends it.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);
pub(super) const NETWORK: Uuid = Uuid::from_u128(1);
/// Every system has it. Nothing runs as this user in a test.
pub(crate) const USER: &str = "root";

pub(crate) struct Mesh {
    pub(super) dir: tempfile::TempDir,
    paths: StatePaths,
    endpoint: iroh::Endpoint,
    address: SocketAddrV4,
}

pub(super) fn member(ip: Ipv4Addr, hostname: &str) -> PeerEntry {
    PeerEntry {
        ip,
        endpoint_id: iroh::SecretKey::generate().public().to_string(),
        hostname: hostname.into(),
        tags: vec![],
        ssh_host_key: None,
    }
}

impl Mesh {
    pub(crate) async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal);
        Self {
            paths: StatePaths::from_dir(dir.path().to_path_buf()),
            endpoint: endpoint.bind().await.unwrap(),
            address: address_of_its_own(),
            dir,
        }
    }

    /// `is_member` is whether the routes know who connects from this machine.
    pub(crate) async fn start(
        &self,
        is_member: bool,
        allowed_user: &str,
    ) -> anyhow::Result<Started> {
        let peer = member(Ipv4Addr::LOCALHOST, "peer");
        let peers = if is_member { vec![peer] } else { vec![] };
        self.start_with(&peers, &[allowed_user], |_, _| {}).await
    }

    /// The server is one of a Direct network, unless `change` makes it another.
    pub(super) async fn start_with(
        &self,
        members: &[PeerEntry],
        users: &[&str],
        change: impl FnOnce(&mut SshServeDeps, &mut SshBinding),
    ) -> anyhow::Result<Started> {
        let routes = RoutingTable::new();
        let own_id = self.endpoint.id().to_string();
        let own = SelfIdentity {
            endpoint_hex: own_id,
            ip: *self.address.ip(),
            tags: vec![],
            network: "home".into(),
        };
        let settings = watch::Sender::new(ssh_settings(users));
        let mut binding = SshBinding {
            address: self.address,
            network_id: NETWORK,
            network_name: "home".into(),
            policy: BindingPolicy::Direct {
                settings: settings.subscribe(),
            },
        };
        let auth = AuthCache::new();
        let sessions = SshRegistryActor::spawn(());
        let (reporter, reports) = mpsc::channel(64);
        let mut deps = SshServeDeps {
            acl: AclEngine::new(own, routes.clone(), PolicyBundle::default()),
            routes,
            direct_auth: Some(auth.clone()),
            sessions: sessions.clone(),
            cp_tx: Some(reporter),
            pool: ConnPool::new(self.endpoint.clone(), TUNNEL_STREAM_ALPN),
            store: None,
            signed: None,
            hostname: "node".into(),
            idle_limit: super::IDLE_LIMIT,
            network_name: "home".into(),
        };
        change(&mut deps, &mut binding);
        let (routes, acl) = (deps.routes.clone(), deps.acl.clone());
        let intercept = SshIntercept::new();
        let server = start_ssh_server(vec![binding], intercept, &self.paths, deps).await?;
        let started = Started {
            server,
            sessions,
            reports,
            routes,
            acl,
            auth,
            settings,
        };
        started.set_members(members);
        Ok(started)
    }

    /// Does nothing for a while.
    pub(super) fn pause() -> String {
        format!("{} 0.1", program("sleep"))
    }

    /// A command that ignores that its terminal is gone, and does `what` again
    /// and again until this test ends.
    pub(super) fn stubborn(&self, what: &str) -> String {
        let dir = self.dir.path().display();
        format!("trap '' HUP; echo $$; while [ -d '{dir}' ]; do {what}; done")
    }

    /// A command that ends when its terminal is gone, or else with this test.
    pub(super) fn idle(&self) -> String {
        let dir = self.dir.path().display();
        let pause = Self::pause();
        format!("echo $$; while [ -t 0 ] && [ -d '{dir}' ]; do {pause}; done")
    }

    /// Also whether the server let the client in.
    pub(crate) async fn log_in(&self) -> (Handle<Client>, bool) {
        self.log_in_as(USER, Ipv4Addr::LOCALHOST).await
    }

    pub(super) async fn log_in_as(&self, user: &str, from: Ipv4Addr) -> (Handle<Client>, bool) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddrV4::new(from, 0).into()).unwrap();
        let socket = socket.connect(self.address.into()).await.unwrap();
        let mut client = russh::client::connect_stream(Arc::default(), socket, Client)
            .await
            .unwrap();
        let answer = client.authenticate_none(user).await;
        (client, matches!(answer, Ok(AuthResult::Success)))
    }
}

pub(super) fn ssh_settings(users: &[&str]) -> DirectSshSection {
    DirectSshSection {
        enabled: true,
        users: users.iter().map(|user| user.to_string()).collect(),
    }
}

/// A server can start on it again and again. The system gives none of these
/// ports to a connection, and tests that run at once have other process ids.
fn address_of_its_own() -> SocketAddrV4 {
    static TRIED: AtomicU32 = AtomicU32::new(0);
    loop {
        let offset = std::process::id().wrapping_add(TRIED.fetch_add(1, SeqCst)) % 10_000;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20_000 + offset as u16);
        if std::net::TcpListener::bind(address).is_ok() {
            return address;
        }
    }
}

/// A shell of the server looks in fewer places than this test.
pub(super) fn program(name: &str) -> String {
    let path = std::env::var_os("PATH").unwrap();
    let mut places = std::env::split_paths(&path).map(|dir| dir.join(name));
    let program = places.find(|program| program.exists()).unwrap();
    format!("'{}'", program.display())
}

pub(crate) struct Started {
    pub(crate) server: SshServer,
    sessions: ActorRef<SshRegistryActor>,
    /// What the control plane learns.
    reports: mpsc::Receiver<ClientMsg>,
    pub(super) routes: RoutingTable,
    pub(super) acl: AclEngine,
    pub(super) auth: AuthCache,
    pub(super) settings: watch::Sender<DirectSshSection>,
}

impl Started {
    /// As a Direct node does with every change of its membership.
    pub(super) fn set_members(&self, members: &[PeerEntry]) {
        for member in members {
            self.auth.insert(member.endpoint_id.clone(), NETWORK);
        }
        for peer in self.routes.peers() {
            if members.iter().all(|m| m.endpoint_id != peer.endpoint_hex) {
                self.auth.remove_network(&peer.endpoint_hex, NETWORK);
            }
        }
        let (dns, own_id) = (DnsConfig::default(), &self.acl.self_id.load().endpoint_hex);
        let version = self.routes.version() + 1;
        self.routes
            .replace_network(NETWORK, members, &dns, "home", own_id, version);
    }

    /// The id of the next session that starts.
    pub(super) async fn next_session(&mut self) -> String {
        match self.next_report().await {
            ClientMsg::SshSessionStarted { session_id, .. } => session_id,
            other => panic!("no session started: {other:?}"),
        }
    }

    /// How the session `id` ended, which has to be the next that does.
    pub(super) async fn next_end(&mut self, id: &str) -> String {
        match self.next_report().await {
            ClientMsg::SshSessionEnded {
                session_id, status, ..
            } if session_id == id => status,
            other => panic!("the session did not end: {other:?}"),
        }
    }

    pub(super) async fn next_report(&mut self) -> ClientMsg {
        let report = tokio::time::timeout(PATIENCE, self.reports.recv()).await;
        report.expect("nothing is reported").unwrap()
    }
}

pub(crate) struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_started_after_another_on_its_address_serves_by_its_own_rules() {
    let mesh = Mesh::new().await;
    for (is_member, allowed_user, let_in) in [
        (true, USER, true),
        (false, USER, false),
        (true, "somebody-else", false),
        (true, USER, true),
    ] {
        let server = mesh.start(is_member, allowed_user).await.unwrap().server;

        let (_client, was_let_in) = mesh.log_in().await;

        assert_eq!(was_let_in, let_in, "{is_member} {allowed_user}");
        server.stop().await;
    }
}

/// A shell that this test runs through the server. It is killed with the test.
pub(super) struct Shell {
    pub(super) pid: libc::pid_t,
    /// What it printed right after its process id.
    output: String,
}

impl Shell {
    /// `command` prints its process id first.
    pub(super) async fn run(client: &Handle<Client>, command: &str) -> (Channel<Msg>, Self) {
        let mut channel = client.channel_open_session().await.unwrap();
        channel.exec(true, command).await.unwrap();
        let mut output = Vec::new();
        while !output.contains(&b'\n') {
            match channel.wait().await.expect("the shell runs") {
                ChannelMsg::Data { data } => output.extend_from_slice(&data),
                _ => continue,
            }
        }
        let output = String::from_utf8(output).unwrap();
        let (pid, output) = output.split_once('\n').unwrap();
        let shell = Self {
            pid: pid.trim().parse().unwrap(),
            output: output.into(),
        };
        assert!(shell.is_there());
        (channel, shell)
    }

    /// A process that the server has started.
    #[cfg(target_os = "linux")]
    pub(super) fn of(pid: libc::pid_t) -> Self {
        let output = String::new();
        Self { pid, output }
    }

    /// Whether it still runs. tokio sometimes only takes note of the end of a
    /// killed process when the next one ends.
    pub(super) fn is_there(&self) -> bool {
        let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: `info` is valid for writes, and the shell keeps its state.
        unsafe {
            let mut info = std::mem::zeroed();
            let is_child =
                libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut info, options) == 0;
            // Only the end of the process sets it.
            is_child && info.si_signo == 0
        }
    }

    pub(super) async fn ends(&self) {
        let ended = async {
            while self.is_there() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let ended = tokio::time::timeout(PATIENCE, ended).await;
        ended.expect("the shell goes on");
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        if self.is_there() {
            // SAFETY: it is still a child of this process, so the id is its own.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    ClientLeaves,
    ServerStops,
}

/// Nobody reads what it prints, so that its output waits for the client when
/// the connection ends. It ignores that its terminal is gone.
#[rstest]
#[case::the_client_leaves(End::ClientLeaves)]
#[case::the_server_stops(End::ServerStops)]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_is_printing_ends_with_its_connection(#[case] end: End) {
    let mesh = Mesh::new().await;
    let server = mesh.start(true, USER).await.unwrap().server;
    let (client, _) = mesh.log_in().await;
    let (unread, shell) = Shell::run(&client, &mesh.stubborn("echo more")).await;

    match end {
        End::ClientLeaves => drop((client, unread)),
        End::ServerStops => server.stop().await,
    }

    shell.ends().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_connected_to_a_server_that_has_stopped() {
    let mesh = Mesh::new().await;
    let server = mesh.start(true, USER).await.unwrap().server;
    let mut silent = tokio::net::TcpStream::connect(mesh.address).await.unwrap();
    let mut greeting = [0; 4];
    silent.read_exact(&mut greeting).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (mut channel, shell) = Shell::run(&client, &mesh.idle()).await;

    server.stop().await;

    shell.ends().await;
    let rest = async {
        while channel.wait().await.is_some() {}
        let mut rest = Vec::new();
        silent.read_to_end(&mut rest).await.ok();
    };
    let closed = tokio::time::timeout(PATIENCE, rest).await;
    closed.expect("a connection outlived the server");
}

/// As with `echo one | ssh host cat` and `ssh host true </dev/null`.
#[rstest]
#[case::a_line("one\n", 2)]
#[case::a_line_that_does_not_end("one", 2)]
#[case::nothing("", 0)]
#[tokio::test(flavor = "multi_thread")]
async fn a_command_runs_to_its_end_after_the_input_of_its_client(
    #[case] typed: &str,
    #[case] printed: usize,
    #[values(true, false)] reads_input: bool,
) {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let work = if reads_input {
        program("cat")
    } else {
        Mesh::pause()
    };
    let command = format!("echo $$; {work}; echo finished");
    let (mut channel, shell) = Shell::run(&client, &command).await;
    let session = ssh.next_session().await;

    channel.data(typed.as_bytes()).await.unwrap();
    channel.eof().await.unwrap();

    let mut output = shell.output.clone();
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::Data { data } = message {
            output += std::str::from_utf8(&data).unwrap();
        }
    }
    assert!(output.contains("finished"), "{output:?}");
    if reads_input {
        // The terminal prints it as well.
        assert_eq!(output.matches("one").count(), printed, "{output:?}");
    }
    assert_eq!(ssh.next_end(&session).await, "ended");
    ssh.server.stop().await;
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_ends_when_its_client_closes_the_channel(
    #[values(false, true)] after_the_end_of_input: bool,
) {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (channel, shell) = Shell::run(&client, &mesh.stubborn(&Mesh::pause())).await;
    let session = ssh.next_session().await;
    if after_the_end_of_input {
        channel.eof().await.unwrap();
        client.send_ping().await.unwrap();
        assert!(shell.is_there(), "it did not need the input");
    }

    channel.close().await.unwrap();

    shell.ends().await;
    assert_eq!(ssh.next_end(&session).await, "ended");
    assert!(!client.is_closed());
    ssh.server.stop().await;
}

/// A client that has asked for SFTP, as the only user who needs no privileges.
pub(super) async fn open_sftp(
    mesh: &Mesh,
    idle_limit: Duration,
) -> (Started, Handle<Client>, Channel<Msg>) {
    let user = whoami::username().unwrap();
    let members = [member(Ipv4Addr::LOCALHOST, "peer")];
    let ssh = mesh
        .start_with(&members, &[&user], |deps, _| deps.idle_limit = idle_limit)
        .await
        .unwrap();
    let (client, is_in) = mesh.log_in_as(&user, Ipv4Addr::LOCALHOST).await;
    assert!(is_in);
    let channel = client.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    (ssh, client, channel)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_sftp_client_gets_back_what_it_wrote() {
    let mesh = Mesh::new().await;
    let (ssh, _client, channel) = open_sftp(&mesh, super::IDLE_LIMIT).await;
    let content = vec![7; 3 * MIB];
    let path = mesh.dir.path().join("file");
    let path = path.to_str().unwrap();

    let session = async {
        let sftp = SftpSession::new(channel.into_stream()).await.unwrap();
        let mut file = sftp.create(path).await.unwrap();
        file.write_all(&content).await.unwrap();
        file.shutdown().await.unwrap();
        let mut read = Vec::new();
        let mut file = sftp.open(path).await.unwrap();
        file.read_to_end(&mut read).await.unwrap();
        read
    };
    let read = tokio::time::timeout(PATIENCE, session).await;

    assert!(read.expect("it answers") == content);
    ssh.server.stop().await;
}

/// It ends its input at once, while most of what it asked for is still to do.
#[tokio::test(flavor = "multi_thread")]
async fn an_sftp_client_that_ends_its_input_gets_everything_done() {
    let mesh = Mesh::new().await;
    let (ssh, _client, mut channel) = open_sftp(&mesh, super::IDLE_LIMIT).await;
    let path = mesh.dir.path().join("file");
    let open = Packet::Open(Open {
        id: 0,
        filename: path.to_str().unwrap().into(),
        pflags: OpenFlags::WRITE | OpenFlags::CREATE,
        attrs: FileAttributes::empty(),
    });
    let mut requests = vec![Packet::Init(Init::new()), open];
    requests.extend((0..1000).map(|id| {
        Packet::Write(Write {
            id,
            handle: "f1".into(),
            offset: u64::from(id) * 1000,
            data: vec![7; 1000],
        })
    }));
    let requests = requests.into_iter().map(bytes::Bytes::try_from);
    let requests: Vec<_> = requests.map(Result::unwrap).collect();

    channel.data(&requests.concat()[..]).await.unwrap();
    channel.eof().await.unwrap();

    let closed = async { while channel.wait().await.is_some() {} };
    let closed = tokio::time::timeout(PATIENCE, closed).await;
    closed.expect("the session goes on");
    assert_eq!(std::fs::metadata(path).unwrap().len(), 1_000_000);
    ssh.server.stop().await;
}

/// Linux tells the client the id of the process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn an_sftp_session_ends_with_its_process() {
    let mesh = Mesh::new().await;
    let (ssh, client, channel) = open_sftp(&mesh, super::IDLE_LIMIT).await;
    let (mut output, input) = channel.split();
    let question = [
        Packet::Init(Init::new()),
        Packet::ReadLink(ReadLink {
            id: 1,
            path: "/proc/self".into(),
        }),
    ];
    for packet in question {
        let packet = bytes::Bytes::try_from(packet).unwrap();
        input.data(&packet[..]).await.unwrap();
    }
    let mut answers = Vec::new();
    let process = async {
        loop {
            match output.wait().await.expect("the channel stays open") {
                ChannelMsg::Data { data } => answers.extend_from_slice(&data),
                _ => continue,
            }
            // Each answer has its length in front.
            let length = |at| Some(u32::from_be_bytes(*answers.get(at..)?.first_chunk()?) as usize);
            let Some(second) = length(0).map(|first| 4 + first) else {
                continue;
            };
            let end = length(second).map(|length| second + 4 + length);
            let Some(mut answer) = end.and_then(|end| answers.get(second..end)) else {
                continue;
            };
            answer = &answer[4..];
            let answer = Packet::try_from(&mut bytes::Bytes::copy_from_slice(answer)).unwrap();
            let Packet::Name(name) = answer else {
                panic!("{answer:?}");
            };
            break name.files[0].filename.parse().unwrap();
        }
    };
    let process = tokio::time::timeout(PATIENCE, process).await;

    drop(Shell::of(process.expect("it answers")));

    let closed = async { while output.wait().await.is_some() {} };
    let closed = tokio::time::timeout(PATIENCE, closed).await;
    closed.expect("the client still waits");
    assert!(!client.is_closed());
    ssh.server.stop().await;
}

/// Each key is a message of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_takes_any_number_of_keys() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let command = "echo $$; while read -r line && [ \"$line\" != done ]; do :; done";
    let (channel, _shell) = Shell::run(&client, command).await;
    let session = ssh.next_session().await;
    let (mut output, input) = channel.split();
    let echo = tokio::spawn(async move { while output.wait().await.is_some() {} });

    for _ in 0..500 {
        input.data(&b"\n"[..]).await.unwrap();
    }
    input.data(&b"done\n"[..]).await.unwrap();

    assert_eq!(ssh.next_end(&session).await, "ended");
    echo.await.unwrap();
    ssh.server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_runs_only_one_shell() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (mut channel, shell) = Shell::run(&client, &mesh.idle()).await;
    let session = ssh.next_session().await;

    channel.exec(true, mesh.idle()).await.unwrap();

    let answer = async {
        loop {
            match channel.wait().await.expect("the channel stays open") {
                ChannelMsg::Data { .. } => continue,
                answer => break answer,
            }
        }
    };
    let answer = tokio::time::timeout(PATIENCE, answer).await.unwrap();
    assert!(matches!(answer, ChannelMsg::Failure), "{answer:?}");
    assert!(shell.is_there());
    channel.close().await.unwrap();
    assert_eq!(ssh.next_end(&session).await, "ended");
    ssh.server.stop().await;
}

const MIB: usize = 1 << 20;

/// Sends `size` bytes, in lines, because a terminal drops what is too long for
/// one. Stops early once the channel is closed.
async fn send_lines(input: ChannelWriteHalf<Msg>, size: usize) {
    let lines = [[b'x'; 63].as_slice(), b"\n"].concat().repeat(512);
    for _ in 0..size / lines.len() {
        if input.data(&lines[..]).await.is_err() {
            return;
        }
    }
    input.eof().await.ok();
}

/// As with `yes | ssh host sleep 600`.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_when_too_much_input_waits_for_its_shell() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (channel, shell) = Shell::run(&client, &mesh.stubborn(&Mesh::pause())).await;
    let session = ssh.next_session().await;
    let (mut output, input) = channel.split();
    let sending = tokio::spawn(send_lines(input, 64 * MIB));
    let reading = tokio::spawn(async move {
        let mut reason = Vec::new();
        while let Some(message) = output.wait().await {
            if let ChannelMsg::ExtendedData { data, ext: 1 } = message {
                reason.extend_from_slice(&data);
            }
        }
        String::from_utf8(reason).unwrap()
    });

    assert_eq!(ssh.next_end(&session).await, "ended");

    shell.ends().await;
    let reason = reading.await.unwrap();
    assert!(reason.contains("does not take its input"), "{reason:?}");
    sending.abort();
    let (_channel, other) = Shell::run(&client, &mesh.idle()).await;
    assert!(other.is_there(), "the connection goes on");
    ssh.server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_reads_gets_a_file_of_some_megabytes() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let command = format!("echo $$; {} -c", program("wc"));
    let (channel, _shell) = Shell::run(&client, &command).await;
    let session = ssh.next_session().await;
    let (mut output, input) = channel.split();
    let sending = tokio::spawn(send_lines(input, 8 * MIB));

    let mut printed = Vec::new();
    while let Some(message) = output.wait().await {
        if let ChannelMsg::Data { data } = message {
            printed.extend_from_slice(&data);
        }
    }

    let end = String::from_utf8_lossy(&printed[printed.len().saturating_sub(64)..]);
    assert!(end.contains(&(8 * MIB).to_string()), "{end:?}");
    assert_eq!(ssh.next_end(&session).await, "ended");
    sending.await.unwrap();
    ssh.server.stop().await;
}

/// The client reads nothing, so what the shell prints is waiting for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_plane_ends_a_session_that_waits_for_its_client() {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (unread, shell) = Shell::run(&client, &mesh.stubborn("echo more")).await;
    let session_id = ssh.next_session().await;
    let kill = KillSession {
        session_id: session_id.clone(),
    };

    assert!(ssh.sessions.ask(kill).await.unwrap());

    shell.ends().await;
    drop((client, unread));
    assert_eq!(ssh.next_end(&session_id).await, "killed");
    ssh.server.stop().await;
}

/// As for a daemon that is not root, whose client made the shell another
/// user's. From now on, no process that starts here can be signalled.
#[cfg(target_os = "linux")]
pub(super) fn forbid_signals() {
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const FORBID: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let skip_unless = |call: libc::c_long| {
        let is_equal = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        // SAFETY: these only build a value.
        unsafe { libc::BPF_JUMP(is_equal, call as u32, 0, 1) }
    };
    let answer =
        |answer: u32| unsafe { libc::BPF_STMT((libc::BPF_RET | libc::BPF_K) as u16, answer) };
    let number_of_call = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let mut filter = [
        unsafe { libc::BPF_STMT(number_of_call, 0) },
        skip_unless(libc::SYS_kill),
        answer(FORBID),
        skip_unless(libc::SYS_pidfd_send_signal),
        answer(FORBID),
        answer(ALLOW),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let every_thread = libc::SECCOMP_FILTER_FLAG_TSYNC;
    // SAFETY: `program` and what it points to outlive the call.
    let failed = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                every_thread,
                &program,
            ) != 0
    };
    assert!(!failed, "{}", std::io::Error::last_os_error());
}

/// It goes on after its session, and is somebody else's to end.
#[cfg(target_os = "linux")]
#[rstest]
#[case::the_client_leaves(End::ClientLeaves)]
#[case::the_server_stops(End::ServerStops)]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_cannot_be_killed_holds_up_nobody(#[case] end: End) {
    let mesh = Mesh::new().await;
    let mut ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let command = mesh.stubborn(&Mesh::pause());
    let (channel, shell) = Shell::run(&client, &command).await;
    let session = ssh.next_session().await;
    forbid_signals();

    if end == End::ServerStops {
        ssh.server.stop().await;
        let report = ssh.reports.try_recv();
        report.expect("the server gave up waiting for the session");
        assert!(shell.is_there());
        return;
    }
    drop((client, channel));

    assert_eq!(ssh.next_end(&session).await, "ended");
    let (client, _) = mesh.log_in().await;
    let (mut channel, _) = Shell::run(&client, &mesh.idle()).await;
    let session_id = ssh.next_session().await;
    let kill = KillSession {
        session_id: session_id.clone(),
    };
    assert!(ssh.sessions.ask(kill).await.unwrap());
    while channel.wait().await.is_some() {}
    assert_eq!(ssh.next_end(&session_id).await, "killed");
    assert!(shell.is_there());
    ssh.server.stop().await;
}

/// The kernel tells it, whoever it belongs to.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_cannot_be_killed_loses_its_terminal() {
    let mesh = Mesh::new().await;
    let ssh = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (channel, shell) = Shell::run(&client, &mesh.idle()).await;
    forbid_signals();

    drop((client, channel));

    shell.ends().await;
    ssh.server.stop().await;
}

#[test]
fn the_ssh_server_waits_when_file_handles_run_out() {
    let test = "ssh::listener_tests::the_ssh_server_waits_when_file_handles_run_out";
    run_alone(test, async {
        let mesh = Mesh::new().await;
        let ssh = mesh.start(true, USER).await.unwrap();
        // The endpoint may give some handles back, but not one for each.
        let clients = [(); 8].map(|()| tokio::net::TcpSocket::new_v4().unwrap());
        let shortage = Shortage::begin();
        let mut connected = Vec::new();
        for client in clients {
            connected.push(client.connect(mesh.address.into()).await.unwrap());
        }

        shortage.expect_patience().await;

        drop(shortage);
        drop(connected);
        let (_, is_in) = mesh.log_in().await;
        assert!(is_in);
        ssh.server.stop().await;
    });
}
