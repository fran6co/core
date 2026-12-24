//! Joining a network this node already has, through the commands of the
//! running daemon. Every node is a whole runtime without a data plane.

use std::convert::Infallible;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use futures_util::{poll, stream};
use iroh::EndpointId;
use iroh::endpoint::ConnectionError;
#[cfg(unix)]
use iroh_relay::server::{Access, AccessControl, ClientRequest};
use jiff::{SignedDuration, Span, Timestamp};
use parking_lot::Mutex;
use rstest::rstest;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::task::AbortOnDropHandle;
use tunnet_common::ConnectivityRelayConfig;
use tunnet_common::local_api::{ApiError, NetworkJoinRequest};
use tunnet_common::send::SendConsentMode;
use tunnet_common::upload::{SendContent, SendFileRequest, UploadEntry, encode_upload_header};
use tunnet_core::direct::{
    DirectAuthority, DocsMembership, EffectiveRelayPolicy, Genesis, InviteAdmission, InviteCode,
    JOIN_ALPN, NetworkGrant, SignedMemberRecord, SignedRelayConfig, contact_id_from_endpoint,
    encode_invite, generate_coordinator_keypair, sign_genesis, sign_grant, sign_member_record,
    sign_relay_config, signing_key_from_hex, stamp_coordinator_addr,
};
use tunnet_core::local_api::bootstrap::BootstrapOps;
use tunnet_core::stream::TUNNEL_STREAM_ALPN;
use tunnet_core::transport_auth::CLOSE_NOT_MEMBER;
use tunnet_core::{
    AgentIdentity, DirectState, PersistedState, ProcessRights, SealPolicy, SendConfigChange,
    StatePaths, TunnetConfig, leave_direct_network, load_agent, persist_agent,
};

#[cfg(feature = "updater")]
mod v0_10_5;

use super::handle::Phase;
use super::mesh::MeshSession;
use super::{AgentConfig, AgentLifecycle, AgentRuntime, DataPlaneMode};
use crate::actors::test_support::real_state_dir_modified;
use crate::api_bootstrap::AgentBootstrapOps;
use crate::cmds_direct::{
    CreateArgs, JoinArgs, LeaveArgs, persist_direct_create, persist_direct_join,
};

/// Longer than anything below should take, so that only a hang ends it.
const PATIENCE: Duration = Duration::from_secs(90);

async fn eventually<F: Future<Output = bool>>(what: &str, mut condition: impl FnMut() -> F) {
    tokio::time::timeout(PATIENCE, async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

/// The state directory of a node that may be running or not.
struct StateDir(tempfile::TempDir);

impl StateDir {
    fn new() -> Self {
        let dir = Self(tempfile::tempdir().unwrap());
        dir.stay_offline();
        dir
    }

    fn paths(&self) -> StatePaths {
        StatePaths::from_dir(self.0.path().to_path_buf())
    }

    fn as_str(&self) -> &str {
        self.0.path().to_str().unwrap()
    }

    /// Nothing looks a peer up outside of this process.
    fn stay_offline(&self) {
        let paths = self.paths();
        let mut config = TunnetConfig::try_load(&paths).unwrap().unwrap_or_default();
        config.network.dht = Some(false);
        config.network.mdns = Some(false);
        config.save(&paths).unwrap();
    }

    async fn create_network(&self, name: &str) {
        persist_direct_create(
            CreateArgs {
                hostname: Some("coordinator".into()),
                open: false,
                network_name: Some(name.into()),
                secret: None,
                cidr: None,
                no_encrypt_state: true,
            },
            Some(self.as_str()),
        )
        .await
        .unwrap();
        self.stay_offline();
    }

    /// Joins as a daemon whose mesh is not running does.
    async fn join(&self, hostname: Option<&str>, invite: &InviteCode) -> anyhow::Result<()> {
        let joined = persist_direct_join(
            JoinArgs {
                invite_code: encode_invite(invite).unwrap(),
                hostname: hostname.map(Into::into),
                default_hostname: Some("of-the-machine".into()),
                auto_accept_firewall: false,
                no_encrypt_state: true,
                on_pending: None,
                cancel: None,
                relay_mode: Some("disabled".into()),
                relay_urls: None,
                allow_relay_divergence: false,
            },
            Some(self.as_str()),
        )
        .await;
        self.stay_offline();
        joined.map(|_| ())
    }

    fn load(&self) -> (AgentIdentity, PersistedState) {
        let policy = SealPolicy::from_env_and_flag(true);
        let (identity, state, _) = load_agent(&self.paths(), policy).unwrap();
        (identity, state)
    }

    fn network(&self, name: &str) -> DirectState {
        self.load().1.direct_by_name(name).unwrap().clone()
    }

    fn id(&self) -> String {
        self.load().0.endpoint_id_hex()
    }

    /// Every file that says what this node belongs to, and how it gets there.
    fn files(&self, network: &str) -> Vec<Option<Vec<u8>>> {
        let paths = self.paths();
        let relays = paths.relay_config_file(self.network(network).network_id);
        [
            paths.state_file(),
            paths.secrets_file(),
            paths.config_toml_file(),
            relays,
        ]
        .map(|file| std::fs::read(file).ok())
        .into()
    }

    fn saved_relays(&self, network: &str) -> Option<EffectiveRelayPolicy> {
        let relays = self.files(network).pop().unwrap()?;
        let relays: SignedRelayConfig = serde_json::from_slice(&relays).unwrap();
        Some(relays.policy)
    }

    async fn start(self) -> Node {
        self.start_on_relays(Some("disabled")).await
    }

    /// `None` follows the network.
    async fn start_on_relays(self, relay_mode: Option<&str>) -> Node {
        let relay_mode = relay_mode.map(Into::into);
        self.start_with(|config| config.relay_mode = relay_mode)
            .await
    }

    async fn start_with(self, change: impl FnOnce(&mut AgentConfig)) -> Node {
        let mut config = AgentConfig {
            metrics_bind: "127.0.0.1:0".into(),
            no_mdns: true,
            no_encrypt_state: true,
            // On Windows, an elevated daemon takes no inbox but the default one.
            rights: ProcessRights::Ordinary,
            send: tunnet_core::SendConfig {
                inbox: Some(self.0.path().join("inbox")),
                ..Default::default()
            },
            ..AgentConfig::new(self.0.path())
                .with_hostname("of-the-machine")
                .with_data_plane(DataPlaneMode::Disabled)
        };
        change(&mut config);
        let runtime = AgentRuntime::start(config, None).await.unwrap();
        Node { dir: self, runtime }
    }
}

/// A running daemon, without its socket.
struct Node {
    dir: StateDir,
    runtime: AgentRuntime,
}

impl Node {
    async fn mesh<T>(&self, read: impl FnOnce(&MeshSession) -> T) -> T {
        match &*self.runtime.handle().inner.phase.read().await {
            Phase::Mesh(mesh) => read(mesh),
            _ => panic!("the mesh is not running"),
        }
    }

    async fn docs(&self, network: &str) -> DocsMembership {
        let id = self.dir.network(network).network_id;
        self.mesh(|mesh| mesh.node.docs_for(id).unwrap().clone())
            .await
    }

    async fn authority(&self, network: &str) -> Arc<DirectAuthority> {
        let id = self.dir.network(network).network_id;
        self.mesh(|mesh| mesh.node.direct[&id].authority.clone().unwrap())
            .await
    }

    /// `tunnet invite`.
    async fn invite(&self, network: &str, kind: Invite) -> InviteCode {
        let reusable = kind == Invite::Reusable;
        let authority = self.authority(network).await;
        let mut invite = authority
            .issue_invite("", reusable, reusable, Span::new().hours(1))
            .await
            .unwrap();
        self.mesh(|mesh| stamp_coordinator_addr(&mut invite, &mesh.node.endpoint))
            .await;
        invite.relay_config = self.docs(network).await.relay_config();
        invite
    }

    /// `tunnet join`, as the Local API hands it to the daemon.
    async fn join_command(&self, invite: &InviteCode) -> Result<(), ApiError> {
        self.start_join_command(invite).await.unwrap()
    }

    fn start_join_command(&self, invite: &InviteCode) -> JoinHandle<Result<(), ApiError>> {
        let (events, _) = tokio::sync::broadcast::channel(16);
        let daemon =
            AgentBootstrapOps::new(self.dir.paths(), events).with_handle(self.runtime.handle());
        let request = NetworkJoinRequest {
            invite_code: encode_invite(invite).unwrap(),
            hostname: None,
            auto_accept_firewall: false,
            no_encrypt_state: false,
        };
        tokio::spawn(async move { daemon.network_join(request).await.map(|_| ()) })
    }

    /// Asks `coordinator` to join, and returns once a person has to decide.
    async fn ask_for_approval(
        &self,
        coordinator: &Node,
        invite: &InviteCode,
    ) -> JoinHandle<Result<(), ApiError>> {
        let authority = coordinator.authority("home").await;
        let id = self.dir.id();
        let mut join = self.start_join_command(invite);
        tokio::select! {
            ended = &mut join => panic!("the join did not wait: {ended:?}"),
            () = eventually("the coordinator lists the join", || async {
                authority.pending().await.iter().any(|p| p.endpoint_id == id)
            }) => join,
        }
    }

    /// The endpoint of the mesh, which every start makes anew.
    async fn endpoint(&self) -> iroh::Endpoint {
        self.mesh(|mesh| mesh.node.endpoint.clone()).await
    }

    async fn assert_still_running_on(&self, endpoint: &iroh::Endpoint) {
        let snapshot = self.runtime.handle().snapshot().await;
        assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
        assert!(!endpoint.is_closed(), "the mesh was restarted");
    }

    async fn address_of(&self, network: &str, endpoint_id: &str) -> Option<Ipv4Addr> {
        let members = self.docs(network).await.snapshot_members();
        members
            .into_iter()
            .find(|member| member.endpoint_id == endpoint_id)
            .map(|member| member.ipv4)
    }

    /// Files a record signed by this coordinator for someone who holds the
    /// address of `member`, and joined earlier. v0.10.5 let that happen.
    async fn give_address_away(&self, network: &str, member: &SignedMemberRecord) -> String {
        let state = self.dir.network(network);
        let key = signing_key_from_hex(state.coordinator_signing_key.as_deref().unwrap()).unwrap();
        let winner = iroh::SecretKey::generate().public().to_string();
        let grant = NetworkGrant {
            endpoint_id: winner.clone(),
            ..member.grant.clone()
        };
        let record = SignedMemberRecord {
            endpoint_id: winner.clone(),
            hostname: "winner".into(),
            joined_at: member.joined_at - SignedDuration::from_hours(1),
            grant: sign_grant(&key, grant).unwrap(),
            ..member.clone()
        };
        let record = sign_member_record(&key, record).unwrap();
        let membership = self.docs(network).await;
        let engine = self
            .mesh(|mesh| mesh.node.docs_engine.clone().unwrap())
            .await;
        let document = engine
            .open(membership.namespace_id())
            .await
            .unwrap()
            .unwrap();
        document
            .set_bytes(
                engine.author_default().await.unwrap(),
                format!("peers/{winner}/record"),
                serde_json::to_vec(&record).unwrap(),
            )
            .await
            .unwrap();
        membership.rebuild_from_doc().await.unwrap();
        winner
    }

    async fn stop(self) -> StateDir {
        self.runtime.shutdown().await;
        self.dir
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Invite {
    OneTime,
    Reusable,
}

/// A coordinator of the network `home`, and a member of it.
async fn network_of_two() -> (Node, Node) {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let member = StateDir::new();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    (coordinator, member.start().await)
}

/// A reusable invite lets the member in only once a person approves, as it
/// would a newcomer. Both know that someone else has the member's address.
async fn network_with_someone_left_out() -> (Node, Node) {
    let (coordinator, member) = network_of_two().await;
    let id = member.dir.id();
    let record = member.dir.network("home").self_record;
    let winner = coordinator.give_address_away("home", &record).await;
    assert_eq!(coordinator.address_of("home", &id).await, None);
    eventually("the member learns that it is left out", || async {
        member.address_of("home", &winner).await == Some(record.ipv4)
            && member.address_of("home", &id).await.is_none()
    })
    .await;
    (coordinator, member)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_left_out_by_a_clash_joins_again_and_gets_a_free_address() {
    let real_state_dir = real_state_dir_modified();
    let (coordinator, member) = network_with_someone_left_out().await;
    let id = member.dir.id();
    let lost = member.dir.network("home").self_record.ipv4;
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    let saved = member.dir.network("home").self_record;
    assert_ne!(saved.ipv4, lost);
    assert_eq!(member.dir.id(), id, "the node kept its identity");
    assert_eq!(coordinator.address_of("home", &id).await, Some(saved.ipv4));
    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
    assert_eq!(snapshot.networks.len(), 1);
    assert_eq!(snapshot.networks[0].ip, saved.ipv4.to_string());
    eventually("the member sees itself at the new address", || async {
        member.address_of("home", &id).await == Some(saved.ipv4)
    })
    .await;

    member.stop().await;
    coordinator.stop().await;
    assert_eq!(real_state_dir_modified(), real_state_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_mesh_runs_on_while_a_person_decides() {
    let (coordinator, member) = network_with_someone_left_out().await;
    let endpoint = member.endpoint().await;
    let saved = member.dir.files("home");
    let invite = coordinator.invite("home", Invite::Reusable).await;

    let join = member.ask_for_approval(&coordinator, &invite).await;

    member.assert_still_running_on(&endpoint).await;
    let handle = member.runtime.handle();
    let coordinator_id = coordinator.dir.id();
    eventually("the coordinator answers a ping", || async {
        handle.ping_peer(&coordinator_id).await.is_ok()
    })
    .await;
    assert_eq!(member.dir.files("home"), saved);

    let authority = coordinator.authority("home").await;
    authority.approve(&member.dir.id()).await.unwrap();
    join.await.unwrap().unwrap();
    assert!(endpoint.is_closed(), "the old mesh is still there");
    member.stop().await;
    coordinator.stop().await;
}

/// A relay config that the coordinator signed but this network does not have.
async fn newer_relays(coordinator: &Node, policy: EffectiveRelayPolicy) -> SignedRelayConfig {
    let state = coordinator.dir.network("home");
    let key = signing_key_from_hex(state.coordinator_signing_key.as_deref().unwrap()).unwrap();
    let sequence = u64::try_from(Timestamp::now().as_second()).unwrap() + 60;
    sign_relay_config(&key, state.network_id, sequence, policy).unwrap()
}

fn relay(url: &str, token: Option<&str>) -> EffectiveRelayPolicy {
    EffectiveRelayPolicy::Custom(vec![ConnectivityRelayConfig {
        url: url.into(),
        region: None,
        auth_token: token.map(Into::into),
        metering: false,
    }])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Denied,
    Unreachable,
}

#[rstest]
#[case::denied(Failure::Denied, "join denied: rejected")]
#[case::unreachable(Failure::Unreachable, "connect to coordinator")]
#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_fails_leaves_the_mesh_on_what_it_had(
    #[case] failure: Failure,
    #[case] answer: &str,
) {
    let (coordinator, member) = network_with_someone_left_out().await;
    let old = relay("https://old.example.com", None);
    let docs = coordinator.docs("home").await;
    docs.publish_relay_config(old.clone()).await.unwrap();
    eventually("the member saves the relays", || async {
        member.dir.saved_relays("home") == Some(old.clone())
    })
    .await;
    let mut invite = coordinator.invite("home", Invite::Reusable).await;
    let new = relay("https://new.example.com", None);
    invite.relay_config = Some(newer_relays(&coordinator, new).await);
    let endpoint = member.endpoint().await;
    let saved = member.dir.files("home");

    let error = if failure == Failure::Denied {
        let join = member.ask_for_approval(&coordinator, &invite).await;
        let authority = coordinator.authority("home").await;
        authority.deny(&member.dir.id()).await.unwrap();
        let error = join.await.unwrap().unwrap_err();
        coordinator.stop().await;
        error
    } else {
        coordinator.stop().await;
        member.join_command(&invite).await.unwrap_err()
    };

    assert!(error.message.contains(answer), "{}", error.message);
    member.assert_still_running_on(&endpoint).await;
    assert_eq!(member.dir.files("home"), saved);
    member.stop().await;
}

/// Someone removed is told so, and keeps running on what they had.
#[tokio::test(flavor = "multi_thread")]
async fn someone_removed_is_refused_and_keeps_running() {
    let (coordinator, member) = network_of_two().await;
    let id = member.dir.id();
    let endpoint = member.endpoint().await;
    let saved = member.dir.files("home");
    let invite = coordinator.invite("home", Invite::OneTime).await;
    let docs = coordinator.docs("home").await;
    docs.kick_peer(&id).await.unwrap();

    let error = member.join_command(&invite).await.unwrap_err();

    assert!(error.message.contains("revoked"), "{}", error.message);
    member.assert_still_running_on(&endpoint).await;
    assert_eq!(member.dir.files("home"), saved);
    member.stop().await;
    coordinator.stop().await;
}

/// An endpoint that answers whoever connects, so that it knows who did.
struct Impostor {
    endpoint: iroh::Endpoint,
    asked_by: Arc<Mutex<Vec<EndpointId>>>,
    _answering: AbortOnDropHandle<()>,
}

impl Impostor {
    async fn new(identity: &AgentIdentity) -> Self {
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::from_bytes(&identity.secret_bytes))
            .alpns(vec![JOIN_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let asked_by = Arc::<Mutex<Vec<_>>>::default();
        let answering = answer_everyone(endpoint.clone(), asked_by.clone());
        Self {
            endpoint,
            asked_by,
            _answering: AbortOnDropHandle::new(tokio::spawn(answering)),
        }
    }

    fn invite(&self, genesis: Genesis) -> InviteCode {
        InviteCode {
            genesis,
            invite_secret: hex::encode([7; 32]),
            expires_at: Timestamp::now() + SignedDuration::from_hours(1),
            coordinator_addr: Some(self.endpoint.addr()),
            admission: InviteAdmission::Immediate,
            relay_config: None,
        }
    }

    fn asked_by(&self) -> Vec<EndpointId> {
        self.asked_by.lock().clone()
    }
}

/// Counts someone before they learn that they are turned away. A dial meant for
/// an endpoint that had this port before ends in its handshake, uncounted.
async fn answer_everyone(endpoint: iroh::Endpoint, asked_by: Arc<Mutex<Vec<EndpointId>>>) {
    let mut handshakes = JoinSet::new();
    while let Some(incoming) = endpoint.accept().await {
        let asked_by = asked_by.clone();
        handshakes.spawn(async move {
            if let Ok(connection) = incoming.await {
                asked_by.lock().push(connection.remote_id());
                connection.close(0u32.into(), b"turned away");
            }
        });
    }
}

/// What the tests below rely on when they say that nobody was asked.
#[tokio::test(flavor = "multi_thread")]
async fn an_impostor_counts_only_those_who_mean_to_reach_it() {
    let impostor = Impostor::new(&AgentIdentity::generate()).await;
    let bind = || iroh::Endpoint::builder(iroh::endpoint::presets::Minimal).bind();
    let (stray, caller) = (bind().await.unwrap(), bind().await.unwrap());
    let mut had_its_port = impostor.endpoint.addr();
    had_its_port.id = iroh::SecretKey::generate().public();

    stray.connect(had_its_port, JOIN_ALPN).await.unwrap_err();
    let address = impostor.endpoint.addr();
    let connection = caller.connect(address, JOIN_ALPN).await.unwrap();
    connection.closed().await;

    assert_eq!(impostor.asked_by(), [caller.id()]);
}

/// Neither moves this node to another coordinator, nor asks it anything.
#[tokio::test(flavor = "multi_thread")]
async fn an_invite_for_another_network_or_from_another_coordinator_is_refused() {
    let (coordinator, member) = network_of_two().await;
    let endpoint = member.endpoint().await;
    let saved = member.dir.files("home");

    let elsewhere = StateDir::new();
    elsewhere.create_network("home").await;
    let same_name = Impostor::new(&elsewhere.load().0).await;
    let same_name_invite = same_name.invite(elsewhere.network("home").genesis);

    let (key, verifying_key) = generate_coordinator_keypair();
    let identity = AgentIdentity::generate();
    let same_id = Impostor::new(&identity).await;
    let genesis = Genesis {
        coordinator_endpoint_id: identity.endpoint_id_hex(),
        coordinator_verifying_key: hex::encode(verifying_key.to_bytes()),
        ..member.dir.network("home").genesis
    };
    let same_id_invite = same_id.invite(sign_genesis(&key, genesis).unwrap());

    let stopped = StateDir::new();
    let genuine = coordinator.invite("home", Invite::OneTime).await;
    stopped.join(Some("bob"), &genuine).await.unwrap();
    let saved_by_stopped = stopped.files("home");

    for (impostor, invite, refusal) in [
        (
            same_name,
            same_name_invite,
            "already joined another Direct network named 'home'",
        ),
        (
            same_id,
            same_id_invite,
            "the invite is not from the coordinator of 'home'",
        ),
    ] {
        let from_running = member.join_command(&invite).await.unwrap_err();
        let from_stopped = stopped.join(None, &invite).await.unwrap_err();

        assert_eq!(impostor.asked_by(), []);
        assert_eq!(from_running.message, refusal);
        assert_eq!(from_stopped.to_string(), refusal);
        member.assert_still_running_on(&endpoint).await;
        assert_eq!(member.dir.files("home"), saved);
        assert_eq!(stopped.files("home"), saved_by_stopped);
    }
    member.stop().await;
    coordinator.stop().await;
}

/// The mesh would have to stop for a network that this node does not have.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_node_does_not_join_another_network() {
    let node = StateDir::new();
    node.create_network("home").await;
    let node = node.start().await;
    let elsewhere = StateDir::new();
    elsewhere.create_network("elsewhere").await;
    let coordinator = Impostor::new(&elsewhere.load().0).await;
    let invite = coordinator.invite(elsewhere.network("elsewhere").genesis);

    let error = node.join_command(&invite).await.unwrap_err();

    assert_eq!(error.message, "already joined to a network");
    assert_eq!(coordinator.asked_by(), []);
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_coordinator_cannot_join_its_own_network() {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let endpoint = coordinator.endpoint().await;
    let saved = coordinator.dir.files("home");
    let invite = coordinator.invite("home", Invite::OneTime).await;

    let error = coordinator.join_command(&invite).await.unwrap_err();

    let refusal = "this node is the coordinator of 'home'";
    assert!(error.message.contains(refusal), "{}", error.message);
    coordinator.assert_still_running_on(&endpoint).await;
    assert_eq!(coordinator.dir.files("home"), saved);
    let stopped = coordinator.stop().await;
    let error = stopped.join(None, &invite).await.unwrap_err();
    assert!(error.to_string().contains(refusal), "{error:#}");
    assert_eq!(stopped.files("home"), saved);
}

/// All there is to a network, secrets included.
fn all_of(state: &DirectState) -> String {
    format!("{state:?}")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_other_networks_stay_as_they_are_when_the_join_is_approved() {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let member = StateDir::new();
    member.create_network("left-meanwhile").await;
    member.create_network("mine").await;
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    let member = member.start().await;
    let record = member.dir.network("home").self_record;
    coordinator.give_address_away("home", &record).await;
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let join = member.ask_for_approval(&coordinator, &invite).await;

    let paths = member.dir.paths();
    let (identity, mut state) = member.dir.load();
    let networks = state.direct_networks_mut().unwrap();
    let mine = networks.iter_mut().find(|n| n.network_name == "mine");
    mine.unwrap().auto_accept_firewall = true;
    let policy = SealPolicy::from_env_and_flag(true);
    persist_agent(&paths, &identity, state, policy).unwrap();
    leave_direct_network(&paths, policy, Some("left-meanwhile")).unwrap();
    let mut config = TunnetConfig::load(&paths).unwrap();
    let someone = iroh::SecretKey::generate().public();
    config.connect.allow = vec![contact_id_from_endpoint(&someone)];
    config.save(&paths).unwrap();
    let mine = member.dir.network("mine");
    let config = std::fs::read(paths.config_toml_file()).unwrap();

    let authority = coordinator.authority("home").await;
    authority.approve(&member.dir.id()).await.unwrap();
    join.await.unwrap().unwrap();

    let (_, state) = member.dir.load();
    let names: Vec<_> = state
        .direct_networks()
        .iter()
        .map(|network| network.network_name.as_str())
        .collect();
    assert_eq!(names, ["mine", "home"]);
    assert_ne!(member.dir.network("home").self_record.ipv4, record.ipv4);
    assert!(mine.auto_accept_firewall && mine.coordinator_signing_key.is_some());
    assert_eq!(all_of(&member.dir.network("mine")), all_of(&mine));
    assert_eq!(std::fs::read(paths.config_toml_file()).unwrap(), config);
    let running = member.mesh(|mesh| mesh.node.direct.len()).await;
    assert_eq!(running, 2);
    member.stop().await;
    coordinator.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_left_while_a_first_join_waits_does_not_come_back() {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let joiner = StateDir::new();
    joiner.create_network("left-meanwhile").await;
    joiner.create_network("mine").await;
    let mine = joiner.network("mine");
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let authority = coordinator.authority("home").await;

    let leave_then_approve = async {
        eventually("the coordinator lists the join", || async {
            !authority.pending().await.is_empty()
        })
        .await;
        let policy = SealPolicy::from_env_and_flag(true);
        leave_direct_network(&joiner.paths(), policy, Some("left-meanwhile")).unwrap();
        authority.approve(&joiner.id()).await.unwrap();
    };
    let (joined, ()) = tokio::join!(joiner.join(Some("alice"), &invite), leave_then_approve);
    joined.unwrap();

    let (_, state) = joiner.load();
    let names: Vec<_> = state
        .direct_networks()
        .iter()
        .map(|network| network.network_name.as_str())
        .collect();
    assert_eq!(names, ["mine", "home"]);
    assert_eq!(all_of(&joiner.network("mine")), all_of(&mine));
    coordinator.stop().await;
}

/// Only another process can save a network while a daemon joins.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_clashes_once_approved_says_that_the_coordinator_may_list_this_node() {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let joiner = StateDir::new();
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let authority = coordinator.authority("home").await;

    let create_then_approve = async {
        eventually("the coordinator lists the join", || async {
            !authority.pending().await.is_empty()
        })
        .await;
        joiner.create_network("home").await;
        authority.approve(&joiner.id()).await.unwrap();
    };
    let (joined, ()) = tokio::join!(joiner.join(Some("alice"), &invite), create_then_approve);

    let error = format!("{:#}", joined.unwrap_err());
    assert!(error.contains("named 'home'"), "{error}");
    assert!(error.contains("coordinator may already list"), "{error}");
    coordinator.stop().await;
}

/// Lets in whoever has the token.
#[cfg(unix)]
#[derive(Debug)]
struct NeedsToken(&'static str);

#[cfg(unix)]
impl AccessControl for NeedsToken {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if request.auth_token().as_deref() == Some(self.0) {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }
}

#[cfg(unix)]
async fn relay_that_needs(token: &'static str) -> (iroh_relay::server::Server, String) {
    let mut config = iroh_relay::server::RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    config.access = Arc::new(NeedsToken(token));
    let mut server = iroh_relay::server::ServerConfig::default();
    server.relay = Some(config);
    let server = iroh_relay::server::Server::spawn(server).await.unwrap();
    let url = format!("http://{}", server.http_addr().unwrap());
    (server, url)
}

/// They lost sight of each other: the coordinator restarted on another port,
/// and on a relay that the member does not know of. Only the invite says where.
#[cfg(unix)]
#[rstest]
#[case::the_relay_is_open(None)]
#[case::the_relay_needs_a_token(Some("secret"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_only_knows_relays_of_the_past_joins_again(
    #[case] token: Option<&'static str>,
) {
    let (_server, url) = match token {
        Some(token) => relay_that_needs(token).await,
        None => open_relay().await,
    };
    let old = relay("http://127.0.0.1:9", None);
    let new = relay(&url, token);
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let docs = coordinator.docs("home").await;
    docs.publish_relay_config(old.clone()).await.unwrap();
    let member = StateDir::new();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    let member = member.start_on_relays(None).await;
    assert_eq!(member.dir.saved_relays("home"), Some(old.clone()));

    let coordinator = coordinator.stop().await.start_on_relays(None).await;
    let docs = coordinator.docs("home").await;
    docs.publish_relay_config(new.clone()).await.unwrap();
    let mut invite = coordinator.invite("home", Invite::OneTime).await;
    let endpoint = coordinator.endpoint().await;
    eventually("the coordinator is on its new relay", || async {
        endpoint.addr().relay_urls().next().is_some()
    })
    .await;
    stamp_coordinator_addr(&mut invite, &endpoint);
    assert_eq!(member.dir.saved_relays("home"), Some(old));

    member.join_command(&invite).await.unwrap();

    assert_eq!(member.dir.saved_relays("home"), Some(new.clone()));
    let relays = member
        .mesh(|mesh| mesh.node.direct_relay.as_ref().unwrap().status())
        .await;
    assert_eq!(relays.policy, new);
    assert!(!relays.restart_required);
    member.stop().await;
    coordinator.stop().await;
}

#[cfg(unix)]
async fn open_relay() -> (iroh_relay::server::Server, String) {
    let mut server = iroh_relay::server::ServerConfig::default();
    let config = iroh_relay::server::RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    server.relay = Some(config);
    let server = iroh_relay::server::Server::spawn(server).await.unwrap();
    let url = format!("http://{}", server.http_addr().unwrap());
    (server, url)
}

#[tokio::test(flavor = "multi_thread")]
async fn another_join_or_a_stop_while_one_waits_changes_nothing() {
    let (coordinator, member) = network_with_someone_left_out().await;
    let endpoint = member.endpoint().await;
    let saved = member.dir.files("home");
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let first = member.ask_for_approval(&coordinator, &invite).await;

    let error = member.join_command(&invite).await.unwrap_err();
    assert!(error.message.contains("another join"), "{}", error.message);
    assert!(!first.is_finished());

    // As when the client goes away.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let authority = coordinator.authority("home").await;
    authority.deny(&member.dir.id()).await.unwrap();
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let last = member.ask_for_approval(&coordinator, &invite).await;
    member.assert_still_running_on(&endpoint).await;

    let stopped = member.stop().await;
    let error = last.await.unwrap().unwrap_err();
    assert!(error.message.contains("stopped"), "{}", error.message);
    assert_eq!(stopped.files("home"), saved);
    let member = stopped.start().await;
    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
    member.stop().await;
    coordinator.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_that_was_left_meanwhile_does_not_come_back() {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let member = StateDir::new();
    member.create_network("mine").await;
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    let member = member.start().await;
    let record = member.dir.network("home").self_record;
    coordinator.give_address_away("home", &record).await;
    let endpoint = member.endpoint().await;
    let invite = coordinator.invite("home", Invite::Reusable).await;
    let join = member.ask_for_approval(&coordinator, &invite).await;

    let handle = member.runtime.handle();
    let mut leave = std::pin::pin!(handle.leave(LeaveArgs {
        network: Some("home".into()),
        name: None,
    }));
    // As while the mesh is switched from one state to another.
    let switching = handle.inner.phase.write().await;
    assert!(poll!(&mut leave).is_pending());
    drop(switching);
    leave.await.unwrap();
    let left = std::fs::read(member.dir.paths().state_file()).unwrap();
    let authority = coordinator.authority("home").await;
    authority.approve(&member.dir.id()).await.unwrap();
    let error = join.await.unwrap().unwrap_err();

    assert!(error.message.contains("left"), "{}", error.message);
    let state = std::fs::read(member.dir.paths().state_file()).unwrap();
    assert_eq!(state, left);
    member.assert_still_running_on(&endpoint).await;
    member.stop().await;
    coordinator.stop().await;
}

/// A task or a hook that still had the old routes or policy could go on
/// serving by them.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_holds_the_routes_and_the_policy_of_the_mesh_before() {
    let (coordinator, member) = network_of_two().await;
    let coordinator_id = coordinator.dir.id();
    let handle = member.runtime.handle();
    eventually("the coordinator answers a ping", || async {
        handle.ping_peer(&coordinator_id).await.is_ok()
    })
    .await;
    let (policy, mut routes, docs) = member
        .mesh(|mesh| {
            let node = &mesh.node;
            let docs = node.direct.values().next().unwrap().docs.downgrade();
            let policy = Arc::downgrade(&node.acl.bundle);
            (policy, node.routes.subscribe_changes(), docs)
        })
        .await;
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    eventually("the old policy is gone", || async {
        policy.upgrade().is_none()
    })
    .await;
    eventually("the old document is gone", || async {
        docs.upgrade().is_none()
    })
    .await;
    let gone = async { while routes.changed().await.is_ok() {} };
    let gone = tokio::time::timeout(PATIENCE, gone).await;
    gone.expect("something still has the old routes");
    member.stop().await;
    coordinator.stop().await;
}

/// Its streams lead to machines behind the other node.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_closes_the_stream_connection_of_that_member() {
    let (coordinator, member) = network_of_two().await;
    let coordinator_id: EndpointId = coordinator.dir.id().parse().unwrap();
    let handle = member.runtime.handle();
    eventually("the coordinator answers a ping", || async {
        handle.ping_peer(&coordinator_id.to_string()).await.is_ok()
    })
    .await;
    let pool = member.mesh(|mesh| mesh.node.pool.clone()).await;
    let connection = pool.get_alpn(coordinator_id, TUNNEL_STREAM_ALPN).await;
    let connection = connection.unwrap();

    let docs = coordinator.docs("home").await;
    docs.kick_peer(&member.dir.id()).await.unwrap();

    let closed = tokio::time::timeout(PATIENCE, connection.closed()).await;
    let closed = closed.expect("the coordinator keeps the connection");
    assert!(
        matches!(&closed, ConnectionError::ApplicationClosed(close)
            if close.error_code == CLOSE_NOT_MEMBER.into()),
        "{closed:?}"
    );
    member.stop().await;
    coordinator.stop().await;
}

/// The next mesh would not get the address, and whoever is connected would stay
/// by the rules of before.
#[cfg(all(feature = "ssh", unix))]
#[tokio::test(flavor = "multi_thread")]
async fn the_ssh_server_of_the_mesh_before_is_stopped() {
    use crate::ssh::listener_tests::{Mesh, USER};

    let (coordinator, member) = network_of_two().await;
    let ssh = Mesh::new().await;
    let server = ssh.start(true, USER).await.unwrap().server;
    // It has none of its own: this machine has no address in a test network.
    match &mut *member.runtime.handle().inner.phase.write().await {
        Phase::Mesh(mesh) => assert!(mesh.ssh.replace(server).is_none()),
        _ => panic!("the mesh is not running"),
    }
    let (client, _) = ssh.log_in().await;
    let mut session = client.channel_open_session().await.unwrap();
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    let next = ssh.start(true, USER).await.unwrap().server;
    let ended = async { while session.wait().await.is_some() {} };
    let ended = tokio::time::timeout(PATIENCE, ended).await;
    ended.expect("someone is still connected to the old server");
    next.stop().await;
    member.stop().await;
    coordinator.stop().await;
}

/// Nobody has to know that they are a healthy member before they join again.
#[tokio::test(flavor = "multi_thread")]
async fn a_healthy_member_who_joins_again_keeps_everything() {
    let (coordinator, member) = network_of_two().await;
    let paths = member.dir.paths();
    let mut config = TunnetConfig::load(&paths).unwrap();
    config.direct.get_mut("home").unwrap().ssh.users = vec!["alice".into()];
    config.save(&paths).unwrap();
    let config = std::fs::read(paths.config_toml_file()).unwrap();
    let before = member.dir.network("home");
    let document = member.docs("home").await.namespace_id();
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    let after = member.dir.network("home");
    assert_eq!(after.self_record.ipv4, before.self_record.ipv4);
    assert_eq!(after.self_record.hostname, "alice");
    assert_eq!(after.hostname, "alice");
    assert_eq!(after.self_record.joined_at, before.self_record.joined_at);
    assert_eq!(member.docs("home").await.namespace_id(), document);
    assert_eq!(std::fs::read(paths.config_toml_file()).unwrap(), config);
    assert_eq!(
        coordinator.address_of("home", &member.dir.id()).await,
        Some(before.self_record.ipv4)
    );
    member.stop().await;
    coordinator.stop().await;
}

/// The coordinator lost its document and makes a new one.
async fn restart_on_a_new_document(coordinator: Node) -> Node {
    let first = coordinator.docs("home").await.namespace_id();
    let coordinator = coordinator.stop().await;
    let (identity, mut state) = coordinator.load();
    let network = &mut state.direct_networks_mut().unwrap()[0];
    network.doc_ticket = None;
    network.namespace_id = None;
    let policy = SealPolicy::from_env_and_flag(true);
    persist_agent(&coordinator.paths(), &identity, state, policy).unwrap();
    let coordinator = coordinator.start().await;
    assert_ne!(first, coordinator.docs("home").await.namespace_id());
    coordinator
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_of_an_earlier_document_is_left_in_the_network() {
    let (coordinator, member) = network_with_someone_left_out().await;
    let id = member.dir.id();
    let coordinator = restart_on_a_new_document(coordinator).await;
    let second = coordinator.docs("home").await.namespace_id();
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    let members = member.docs("home").await;
    assert_eq!(members.namespace_id(), second);
    let saved = member.dir.network("home").namespace_id;
    assert_eq!(saved, Some(second.to_string()));
    let everyone = || async {
        let members = members.snapshot_members();
        let mut ids: Vec<_> = members.into_iter().map(|m| m.endpoint_id).collect();
        ids.sort();
        ids
    };
    let mut expected = vec![coordinator.dir.id(), id];
    expected.sort();
    eventually("the member sees everyone of the new document", || async {
        everyone().await == expected
    })
    .await;
    member.stop().await;
    coordinator.stop().await;
}

/// The secrets were saved, and then the power went.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_half_saved_its_join_ends_up_in_the_new_document() {
    let (coordinator, member) = network_with_someone_left_out().await;
    let coordinator = restart_on_a_new_document(coordinator).await;
    let document = coordinator.docs("home").await.namespace_id();
    let state_file = member.dir.paths().state_file();
    let old_state = std::fs::read(&state_file).unwrap();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join_command(&invite).await.unwrap();
    let new_address = member.dir.network("home").self_record.ipv4;
    let member = member.stop().await;
    std::fs::write(&state_file, old_state).unwrap();

    let member = member.start().await;

    assert_eq!(member.docs("home").await.namespace_id(), document);
    eventually("the member adopts its new record", || async {
        member.dir.network("home").self_record.ipv4 == new_address
    })
    .await;
    member.stop().await;
    coordinator.stop().await;
}

/// Its mesh may not run because of what is wrong with the network.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_mesh_is_down_joins_again_as_well() {
    let (coordinator, member) = network_with_someone_left_out().await;
    let member = member.stop().await;
    let id = member.id();
    let lost = member.network("home").self_record.ipv4;
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join(None, &invite).await.unwrap();

    let saved = member.network("home").self_record;
    assert_ne!(saved.ipv4, lost);
    assert_eq!(saved.hostname, "alice");
    assert_eq!(member.id(), id);
    assert_eq!(coordinator.address_of("home", &id).await, Some(saved.ipv4));
    let member = member.start().await;
    assert_eq!(member.dir.network("home").self_record.ipv4, saved.ipv4);
    member.stop().await;
    coordinator.stop().await;
}

impl Node {
    fn damage_next_starts(&self, starts: usize) {
        let handle = self.runtime.handle();
        handle.inner.damaged_starts.store(starts, SeqCst);
    }
}

/// With another network the mesh starts, but without the one joined again.
#[rstest]
#[case::the_only_network(false)]
#[case::beside_another_network(true)]
#[tokio::test(flavor = "multi_thread")]
async fn the_mesh_goes_back_to_the_old_state_if_it_does_not_start_on_the_new_one(
    #[case] beside_another: bool,
) {
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let old = relay("https://old.example.com", None);
    let docs = coordinator.docs("home").await;
    docs.publish_relay_config(old.clone()).await.unwrap();
    let member = StateDir::new();
    if beside_another {
        member.create_network("mine").await;
    }
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    let member = member.start().await;
    let before = member.dir.network("home");
    let mut invite = coordinator.invite("home", Invite::OneTime).await;
    let new = relay("https://new.example.com", None);
    invite.relay_config = Some(newer_relays(&coordinator, new).await);
    member.damage_next_starts(1);

    let error = member.join_command(&invite).await.unwrap_err();

    assert!(error.message.contains("what it had"), "{}", error.message);
    let after = member.dir.network("home");
    assert_eq!(after.created_at, before.created_at);
    assert_eq!(after.doc_ticket, before.doc_ticket);
    assert_eq!(member.dir.saved_relays("home"), Some(old));
    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
    let id = before.network_id;
    assert!(member.mesh(|mesh| mesh.node.direct.contains_key(&id)).await);
    member.stop().await;
    coordinator.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mesh_that_starts_on_neither_state_is_down_until_a_join_brings_it_back() {
    let (coordinator, member) = network_of_two().await;
    let before = member.dir.network("home");
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.damage_next_starts(2);

    member.join_command(&invite).await.unwrap_err();

    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Failed);
    let after = member.dir.network("home");
    assert_eq!(after.created_at, before.created_at);
    assert_eq!(after.doc_ticket, before.doc_ticket);

    member.join_command(&invite).await.unwrap();

    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
    member.stop().await;
    coordinator.stop().await;
}

/// As on a disk that fills up while the join is saved.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_can_neither_run_nor_be_undone_says_what_is_left() {
    use std::os::unix::fs::PermissionsExt;

    let (coordinator, member) = network_of_two().await;
    let invite = coordinator.invite("home", Invite::OneTime).await;
    let dir = member.dir.paths().root().to_path_buf();
    let set_mode = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    set_mode(0o555).unwrap();
    let is_blocked = std::fs::write(dir.join("probe"), "").is_err();
    set_mode(0o755).unwrap();
    if !is_blocked {
        return;
    }
    let handle = member.runtime.handle();
    let blocked = dir.clone();
    *handle.inner.on_damaged_start.lock() = Some(Box::new(move || {
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o555)).unwrap();
    }));
    member.damage_next_starts(1);

    let error = member.join_command(&invite).await.unwrap_err().message;

    set_mode(0o755).unwrap();
    assert!(error.contains("on disk are the new record"), "{error}");
    assert!(error.contains("the mesh is running on these"), "{error}");
    let snapshot = member.runtime.handle().snapshot().await;
    assert_eq!(snapshot.lifecycle, AgentLifecycle::Running);
    member.stop().await;
    coordinator.stop().await;
}

/// The network had no relays when the node started, and the coordinator can
/// only be reached through one now.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_node_started_without_relays_is_told_how_to_join() {
    let (_server, url) = open_relay().await;
    let coordinator = StateDir::new();
    coordinator.create_network("home").await;
    let coordinator = coordinator.start().await;
    let docs = coordinator.docs("home").await;
    let disabled = EffectiveRelayPolicy::Disabled;
    docs.publish_relay_config(disabled).await.unwrap();
    let member = StateDir::new();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.join(Some("alice"), &invite).await.unwrap();
    let member = member.start_on_relays(None).await;
    let relay_mode = Some("custom".to_string());
    let relay_urls = Some(url.clone());
    let on_the_relay = move |config: &mut AgentConfig| {
        config.relay_mode = relay_mode;
        config.relay_urls = relay_urls;
        config.allow_relay_divergence = true;
    };
    let coordinator = coordinator
        .stop()
        .await
        .start_with(on_the_relay.clone())
        .await;
    let docs = coordinator.docs("home").await;
    docs.publish_relay_config(relay(&url, None)).await.unwrap();
    let mut invite = coordinator.invite("home", Invite::OneTime).await;
    let endpoint = coordinator.endpoint().await;
    eventually("the coordinator is on its relay", || async {
        endpoint.addr().relay_urls().next().is_some()
    })
    .await;
    stamp_coordinator_addr(&mut invite, &endpoint);
    let address = invite.coordinator_addr.as_mut().unwrap();
    address.addrs.retain(|address| address.is_relay());

    let error = member.join_command(&invite).await.unwrap_err().message;

    assert!(error.contains("started without relays"), "{error}");
    assert!(error.contains(&url), "{error}");
    assert!(error.contains("join again"), "{error}");
    let member = member.stop().await.start_with(on_the_relay).await;
    member.join_command(&invite).await.unwrap();
    member.stop().await;
    coordinator.stop().await;
}

/// The settings are only in memory: an administrator or the control plane chose
/// them after the start.
#[rstest]
#[case::on_the_new_state(0)]
#[case::back_on_the_old_state(1)]
#[case::down_until_the_next_join(2)]
#[tokio::test(flavor = "multi_thread")]
async fn the_send_settings_stay_when_a_member_joins_again(#[case] failed_starts: usize) {
    let (coordinator, member) = network_of_two().await;
    let change = SendConfigChange {
        consent: Some(SendConsentMode::Deny),
        inbox: Some(member.dir.0.path().join("elsewhere")),
        pin_blobs: Some(true),
    };
    let send = member.mesh(|mesh| mesh.node.send.clone()).await;
    send.change_config(change).unwrap();
    let invite = coordinator.invite("home", Invite::OneTime).await;
    member.damage_next_starts(failed_starts);

    let joined = member.join_command(&invite).await;

    assert_eq!(joined.is_ok(), failed_starts == 0, "{joined:?}");
    if failed_starts == 2 {
        member.join_command(&invite).await.unwrap();
    }
    let settings = member.mesh(|mesh| mesh.node.send.config()).await;
    assert_eq!(settings, send.config());
    assert_eq!(settings.consent, SendConsentMode::Deny);
    member.stop().await;
    coordinator.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_the_switch_ends_is_told_to_try_again() {
    let (coordinator, member) = network_of_two().await;
    let api = member.mesh(|mesh| mesh.api_state.clone()).await;
    let target = coordinator.dir.id();
    eventually("the member knows the coordinator", || async {
        api.send.resolve_targets(&target).is_ok()
    })
    .await;
    let request = SendFileRequest {
        target,
        message: None,
        name: "photo.jpg".into(),
        content: SendContent::File { size: 6 },
    };
    let (client, chunks) = tokio::sync::mpsc::unbounded_channel();
    client
        .send(encode_upload_header(&request).unwrap())
        .unwrap();
    client.send("pix".into()).unwrap();
    let upload = tokio::spawn(async move {
        let chunks = stream::unfold(chunks, async |mut chunks| {
            Some((Ok::<_, Infallible>(chunks.recv().await?), chunks))
        });
        let mut chunks = pin!(chunks);
        api.uploads.receive(&api.send, &mut chunks).await
    });
    let uploads = member.dir.paths().uploads_dir();
    eventually("the daemon has the first half", || async {
        let mut begun = std::fs::read_dir(&uploads).into_iter().flatten();
        begun.any(|dir| {
            std::fs::read(dir.unwrap().path().join("0")).is_ok_and(|half| half == b"pix")
        })
    })
    .await;
    let invite = coordinator.invite("home", Invite::OneTime).await;

    member.join_command(&invite).await.unwrap();

    client.send("els".into()).ok();
    client
        .send(encode_upload_header(&UploadEntry::End).unwrap())
        .ok();
    drop(client);
    let refusal = upload.await.unwrap().unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "this node was stopped or restarted meanwhile; try again"
    );
    member.stop().await;
    coordinator.stop().await;
}
