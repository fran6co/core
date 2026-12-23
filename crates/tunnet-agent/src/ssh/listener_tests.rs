//! Stopping the embedded SSH server, and starting it again on one address.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use kameo::actor::Spawn;
use rstest::rstest;
use russh::client::{AuthResult, Handle, Msg};
use russh::{Channel, ChannelMsg};
use tokio::io::AsyncReadExt;
use tunnet_common::policy::PolicyBundle;
use tunnet_common::{DnsConfig, PeerEntry};
use tunnet_core::stream::TUNNEL_STREAM_ALPN;
use tunnet_core::{AclEngine, ConnPool, RoutingTable, SelfIdentity, StatePaths};
use uuid::Uuid;

use super::authorize::BindingPolicy;
use super::{SshBinding, SshIntercept, SshServeDeps, SshServer, start_ssh_server};
use crate::actors::ssh_registry::SshRegistryActor;

/// Longer than anything below should take, so that only a hang ends it.
const PATIENCE: Duration = Duration::from_secs(30);
const NETWORK: Uuid = Uuid::from_u128(1);
/// Every system has it. Nothing runs as this user in a test.
pub(crate) const USER: &str = "root";
/// Waits for input that never comes.
const IDLE: &str = "echo $$; read line";

pub(crate) struct Mesh {
    dir: tempfile::TempDir,
    paths: StatePaths,
    endpoint: iroh::Endpoint,
    address: SocketAddrV4,
}

impl Mesh {
    pub(crate) async fn new() -> Self {
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal);
        Self {
            paths: StatePaths::from_dir(dir.path().to_path_buf()),
            endpoint: endpoint.bind().await.unwrap(),
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            dir,
        }
    }

    /// `is_member` is whether the routes know who connects from this machine.
    pub(crate) async fn start(
        &self,
        is_member: bool,
        allowed_user: &str,
    ) -> anyhow::Result<SshServer> {
        let routes = RoutingTable::new();
        let peer = PeerEntry {
            ip: Ipv4Addr::LOCALHOST,
            endpoint_id: iroh::SecretKey::generate().public().to_string(),
            hostname: "peer".into(),
            tags: vec![],
            ssh_host_key: None,
        };
        let peers = if is_member { vec![peer] } else { vec![] };
        let own_id = self.endpoint.id().to_string();
        routes.replace_network(NETWORK, &peers, &DnsConfig::default(), "home", &own_id, 1);
        let own = SelfIdentity {
            endpoint_hex: own_id,
            ip: *self.address.ip(),
            tags: vec![],
            network: "home".into(),
        };
        let binding = SshBinding {
            address: self.address,
            network_id: NETWORK,
            network_name: "home".into(),
            policy: BindingPolicy::Direct {
                allowed_users: [allowed_user.to_string()].into(),
            },
        };
        let deps = SshServeDeps {
            acl: AclEngine::new(own, routes.clone(), PolicyBundle::default()),
            routes,
            sessions: SshRegistryActor::spawn(()),
            cp_tx: None,
            pool: ConnPool::new(self.endpoint.clone(), TUNNEL_STREAM_ALPN),
            store: None,
            signed: None,
            hostname: "node".into(),
            network_name: "home".into(),
        };
        start_ssh_server(vec![binding], SshIntercept::new(), &self.paths, deps).await
    }

    /// A command that ignores that its terminal is gone, and does `what` again
    /// and again until this test ends.
    fn stubborn(&self, what: &str) -> String {
        let dir = self.dir.path().display();
        format!("trap '' HUP; echo $$; while [ -d '{dir}' ]; do {what}; done")
    }

    /// Also whether the server let the client in.
    pub(crate) async fn log_in(&self) -> (Handle<Client>, bool) {
        let mut client = russh::client::connect(Arc::default(), self.address, Client)
            .await
            .unwrap();
        let answer = client.authenticate_none(USER).await.unwrap();
        (client, matches!(answer, AuthResult::Success))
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
        let server = mesh.start(is_member, allowed_user).await.unwrap();

        let (_client, was_let_in) = mesh.log_in().await;

        assert_eq!(was_let_in, let_in, "{is_member} {allowed_user}");
        server.stop().await;
    }
}

/// A shell that this test runs through the server. It is killed with the test.
struct Shell {
    pid: libc::pid_t,
}

impl Shell {
    /// `command` prints its process id first.
    async fn run(client: &Handle<Client>, command: &str) -> (Channel<Msg>, Self) {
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
        let pid = output.lines().next().unwrap().trim().parse().unwrap();
        let shell = Self { pid };
        assert!(shell.is_there());
        (channel, shell)
    }

    /// Also if it has ended, but nobody waited for it.
    fn is_there(&self) -> bool {
        let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: `info` is valid for writes, and the shell keeps its state.
        unsafe {
            let mut info = std::mem::zeroed();
            libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut info, options) == 0
        }
    }

    async fn ends(&self) {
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
    let server = mesh.start(true, USER).await.unwrap();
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
    let server = mesh.start(true, USER).await.unwrap();
    let mut silent = tokio::net::TcpStream::connect(mesh.address).await.unwrap();
    let mut greeting = [0; 4];
    silent.read_exact(&mut greeting).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (mut channel, shell) = Shell::run(&client, IDLE).await;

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
