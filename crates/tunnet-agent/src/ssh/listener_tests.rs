//! Stopping the embedded SSH server, and starting it again on one address.

use std::net::Ipv4Addr;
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
use super::intercept::SSH_INTERNAL_PORT;
use super::{SshBinding, SshIntercept, SshServeDeps, SshServer, start_ssh_server};
use crate::actors::ssh_registry::SshRegistryActor;

/// Longer than anything below should take, so that only a hang ends it.
const PATIENCE: Duration = Duration::from_secs(30);
const NETWORK: Uuid = Uuid::from_u128(1);
/// Every system has it. Nothing runs as this user in a test.
pub(crate) const USER: &str = "root";

pub(crate) struct Mesh {
    _dir: tempfile::TempDir,
    paths: StatePaths,
    endpoint: iroh::Endpoint,
    /// The port is always the same, so tests that run at once need their own.
    address: Ipv4Addr,
}

impl Mesh {
    pub(crate) async fn on(address: Ipv4Addr) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal);
        Self {
            paths: StatePaths::from_dir(dir.path().to_path_buf()),
            endpoint: endpoint.bind().await.unwrap(),
            address,
            _dir: dir,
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
            ip: self.address,
            tags: vec![],
            network: "home".into(),
        };
        let binding = SshBinding {
            mesh_ip: self.address,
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

    /// Also whether the server let the client in.
    pub(crate) async fn log_in(&self) -> (Handle<Client>, bool) {
        let server = (self.address, SSH_INTERNAL_PORT);
        let mut client = russh::client::connect(Arc::default(), server, Client)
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

/// A process that has ended but was not waited for counts as well.
fn is_there(pid: &str) -> bool {
    std::path::Path::new("/proc").join(pid).exists()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_started_after_another_on_its_address_serves_by_its_own_rules() {
    let mesh = Mesh::on(Ipv4Addr::LOCALHOST).await;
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

/// Runs `command`, which prints its process id first. Returns that id.
async fn run(client: &Handle<Client>, command: &str) -> (Channel<Msg>, String) {
    let mut shell = client.channel_open_session().await.unwrap();
    shell.exec(true, command).await.unwrap();
    let mut output = Vec::new();
    while !output.contains(&b'\n') {
        match shell.wait().await.expect("the shell runs") {
            ChannelMsg::Data { data } => output.extend_from_slice(&data),
            _ => continue,
        }
    }
    let output = String::from_utf8(output).unwrap();
    let pid = output.lines().next().unwrap().trim().to_string();
    assert!(is_there(&pid), "{pid:?}");
    (shell, pid)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    ClientLeaves,
    ServerStops,
}

/// Nobody reads what it prints, so that its output waits for the client when
/// the connection ends. It ignores that its terminal is gone, but ends with
/// this test in case the server leaves it behind.
#[rstest]
#[case::the_client_leaves(Ipv4Addr::new(127, 0, 0, 4), End::ClientLeaves)]
#[case::the_server_stops(Ipv4Addr::new(127, 0, 0, 5), End::ServerStops)]
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_that_is_printing_ends_with_its_connection(
    #[case] address: Ipv4Addr,
    #[case] end: End,
) {
    let mesh = Mesh::on(address).await;
    let server = mesh.start(true, USER).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let command = "trap '' HUP; echo $$; while kill -0 $PPID; do echo more; done";
    let (_unread, pid) = run(&client, command).await;

    if end == End::ClientLeaves {
        drop((client, _unread));
        let ended = async {
            while is_there(&pid) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let ended = tokio::time::timeout(PATIENCE, ended).await;
        ended.expect("the shell outlived its connection");
        server.stop().await;
    } else {
        server.stop().await;
        assert!(!is_there(&pid), "the shell outlived the server");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_connected_to_a_server_that_has_stopped() {
    let mesh = Mesh::on(Ipv4Addr::new(127, 0, 0, 2)).await;
    let server = mesh.start(true, USER).await.unwrap();
    let mut silent = tokio::net::TcpStream::connect((mesh.address, SSH_INTERNAL_PORT))
        .await
        .unwrap();
    let mut greeting = [0; 4];
    silent.read_exact(&mut greeting).await.unwrap();
    let (client, _) = mesh.log_in().await;
    let (mut shell, pid) = run(&client, "echo $$; read line").await;

    server.stop().await;

    assert!(!is_there(&pid), "the shell outlived the server");
    let rest = async {
        while shell.wait().await.is_some() {}
        let mut rest = Vec::new();
        silent.read_to_end(&mut rest).await.ok();
    };
    let closed = tokio::time::timeout(PATIENCE, rest).await;
    closed.expect("a connection outlived the server");
}
