//! Drives the Local API routers as a chosen caller, without a socket.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use axum::Extension;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use iroh::EndpointId;
use jiff::Timestamp;
use tower::ServiceExt;
use tunnet_common::local_api::permissions::LIFECYCLE;
use tunnet_common::local_api::{
    ApiError, ApiErrorCode, CoreUpdateStatus, MetaInfo, NetworkCreateRequest, NetworkJoinRequest,
    NetworkLeaveRequest, OkResponse, ResetRequest, UpdateRequest, ValidateConfigRequest,
};
#[cfg(feature = "managed")]
use tunnet_common::local_api::{
    AuthLoginRequest, DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelPatchRequest,
    DeviceLabelRequest, DeviceTagAddRequest, DeviceTagRemoveRequest, JsonPayload,
    LocalEnrollRequest, NetworkUpgradeRequest, PolicyOpRequest, PostureCheckRequest,
};
use tunnet_common::{DnsConfig, PeerEntry};

use super::auth::PeerIdentity;
use super::bootstrap::BootstrapOps;
#[cfg(feature = "managed")]
use super::bootstrap::ManagedOps;
use super::bootstrap_router::{BootstrapApiState, bootstrap_app};
use super::dataplane::DataPlaneControl;
use super::router;
use super::state::LocalApiState;
use crate::direct::grants::{
    GENESIS_SCHEMA_VERSION, generate_coordinator_keypair, grant_expiry, sign_genesis, sign_grant,
    sign_member_record,
};
use crate::direct::{
    DirectRelayInput, DirectRelayMode, DiscoveryOptions, DocsMembership, Genesis,
    MEMBER_SCHEMA_VERSION, MemberRole, NetworkGrant, SignedMemberRecord, network_id_from_topic,
    select_peer_cidr, signing_key_from_hex, topic_from_name_secret,
};
use crate::identity::AgentIdentity;
use crate::node::{CoreNode, CoreNodeConfig};
use crate::secret_store::{SealPolicy, load_agent, persist_agent};
use crate::send::{ProcessRights, SendConfig, UploadArea};
use crate::state::{DirectState, PersistedState, StatePaths};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiRouter {
    /// Served once the node runs.
    Mesh,
    /// Served while the daemon has no network.
    Bootstrap,
}

/// Both routers, over an offline node that coordinates one Direct network.
/// The node keeps all its files, its inbox included, in a temporary directory.
pub(crate) struct ApiFixture {
    pub(crate) state: Arc<LocalApiState>,
    _dir: tempfile::TempDir,
}

impl ApiFixture {
    pub(crate) async fn new() -> Self {
        Self::with_rights(ProcessRights::Ordinary).await
    }

    pub(crate) async fn with_rights(rights: ProcessRights) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let node = coordinator_node(&dir, rights).await;
        Self::over(node, dir, rights)
    }

    /// Its node was restarted, and waits for `member`, who never answers.
    pub(crate) async fn catching_up(member: EndpointId) -> Self {
        let api = Self::new().await;
        api.admit(member, api.address(1)).await;
        let Self { state, _dir: dir } = api;
        state.node.shutdown().await;
        let paths = StatePaths::from_dir(dir.path().join("state"));
        let policy = SealPolicy {
            allow_encrypt: false,
        };
        let (identity, persisted, _) = load_agent(&paths, policy).unwrap();
        let rights = ProcessRights::Ordinary;
        let node = start_node(&dir, identity, persisted, paths, rights).await;
        Self::over(node, dir, rights)
    }

    fn over(node: CoreNode, dir: tempfile::TempDir, rights: ProcessRights) -> Self {
        assert!(node.paths.root().starts_with(dir.path()));
        assert!(node.send.inbox_path().starts_with(dir.path()));
        let state = Arc::new(LocalApiState {
            hostname: "laptop".into(),
            agent_version: "test".into(),
            started_at: Instant::now(),
            dns_upstream: vec![],
            dnssec: false,
            resolver_endpoint: String::new(),
            peer_dns_active: Default::default(),
            peer_rtt: Default::default(),
            serves: node.serves.clone(),
            tunnels: node.tunnels.clone(),
            send: node.send.clone(),
            uploads: UploadArea::open(&node.paths, rights),
            data_plane: Arc::new(NoDaemon),
            bootstrap: Arc::new(NoDaemon),
            events: tokio::sync::broadcast::channel(16).0,
            mesh_observe: None,
            node,
        });
        Self { state, _dir: dir }
    }

    /// Adds a peer that is offline.
    pub(super) fn add_peer(&self, hostname: &str) {
        self.add_member_of_another_network(iroh::SecretKey::generate().public(), hostname);
    }

    /// Gives the node a route to `endpoint` in a network other than the one it
    /// coordinates.
    pub(crate) fn add_member_of_another_network(&self, endpoint: EndpointId, hostname: &str) {
        let node = &self.state.node;
        node.routes.replace_network(
            uuid::Uuid::nil(),
            &[PeerEntry {
                ip: "10.0.0.2".parse().unwrap(),
                endpoint_id: endpoint.to_string(),
                hostname: hostname.into(),
                tags: vec![],
                ssh_host_key: None,
            }],
            &DnsConfig::default(),
            "test",
            &node.identity.endpoint_id_hex(),
            1,
        );
    }

    pub(crate) fn docs(&self) -> &DocsMembership {
        let node = &self.state.node;
        let network_id = node.persisted.primary_network_id().unwrap();
        node.docs_for(network_id).unwrap()
    }

    /// The network's `host`th address, from zero, which is this node's own.
    pub(crate) fn address(&self, host: usize) -> Ipv4Addr {
        let genesis = self.docs().genesis().unwrap();
        genesis.address_plan.peer_cidr.hosts().nth(host).unwrap()
    }

    /// Files a member record signed by the coordinator, whoever holds `address`.
    pub(crate) async fn admit(&self, endpoint: EndpointId, address: Ipv4Addr) {
        let node = &self.state.node;
        let docs = self.docs();
        let network = node.persisted.require_direct_network(None).unwrap();
        let signing_key =
            signing_key_from_hex(network.coordinator_signing_key.as_deref().unwrap()).unwrap();
        let grant = NetworkGrant {
            endpoint_id: endpoint.to_string(),
            role: MemberRole::Member,
            network_epoch: docs.network_epoch(),
            ..network.self_record.grant.clone()
        };
        let record = SignedMemberRecord {
            endpoint_id: endpoint.to_string(),
            hostname: "member".into(),
            ipv4: address,
            grant: sign_grant(&signing_key, grant).unwrap(),
            coordinator: false,
            ..network.self_record.clone()
        };
        let record = sign_member_record(&signing_key, record).unwrap();
        let engine = docs.docs_protocol();
        let doc = engine.open(docs.namespace_id()).await.unwrap().unwrap();
        let author = engine.author_default().await.unwrap();
        let content = serde_json::to_vec(&record).unwrap();
        doc.set_bytes(author, format!("peers/{endpoint}/record"), content)
            .await
            .unwrap();
        docs.rebuild_from_doc().await.unwrap();
        self.project_membership();
    }

    pub(crate) async fn remove(&self, endpoint: EndpointId) {
        self.docs().kick_peer(&endpoint.to_string()).await.unwrap();
        self.project_membership();
    }

    fn project_membership(&self) {
        let node = &self.state.node;
        let auth = node.direct_auth.as_ref().unwrap();
        self.docs()
            .project_runtime(auth, &node.routes, &node.acl, &Default::default());
    }

    /// Sends `request` to `router` on a connection from `caller`.
    pub(crate) async fn call(
        &self,
        router: ApiRouter,
        caller: PeerIdentity,
        request: Request<Body>,
    ) -> Response {
        let app = match router {
            ApiRouter::Mesh => router::app(self.state.clone()),
            ApiRouter::Bootstrap => bootstrap_app(BootstrapApiState {
                bootstrap: self.state.bootstrap.clone(),
                daemon_version: self.state.agent_version.clone(),
                events: self.state.events.clone(),
            }),
        };
        let response = app.layer(Extension(caller)).oneshot(request).await;
        response.unwrap_or_else(|never| match never {})
    }

    /// The endpoint id of the identity on disk, which the next start uses.
    pub(super) fn stored_endpoint_id(&self) -> String {
        let policy = SealPolicy {
            allow_encrypt: false,
        };
        let (identity, _, _) = load_agent(&self.state.node.paths, policy).unwrap();
        identity.endpoint_id_hex()
    }
}

pub(crate) fn json_request(method: Method, path: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub(crate) async fn body_text(response: Response) -> String {
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// Asserts that the API refused the caller for lacking `permission`, and returns
/// the error it gave. The code alone also covers an operating system's refusal.
pub(crate) async fn expect_denied(response: Response, permission: &str) -> ApiError {
    let status = response.status();
    let body = body_text(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "not refused: {body}");
    let error: ApiError = serde_json::from_str(&body).unwrap();
    assert_eq!(error.code, ApiErrorCode::Denied);
    let reason = format!("required for {permission} ");
    assert!(error.message.contains(&reason), "{}", error.message);
    error
}

async fn coordinator_node(dir: &tempfile::TempDir, rights: ProcessRights) -> CoreNode {
    let paths = StatePaths::from_dir(dir.path().join("state"));
    let identity = AgentIdentity::generate();
    let persisted = PersistedState::Direct {
        networks: vec![coordinated_network(&identity, "home", &[])],
    };
    // Later saves keep this tier, so no test reaches the machine's TPM or keychain.
    let policy = SealPolicy {
        allow_encrypt: false,
    };
    persist_agent(&paths, &identity, persisted.clone(), policy).unwrap();
    start_node(dir, identity, persisted, paths, rights).await
}

async fn start_node(
    dir: &tempfile::TempDir,
    identity: AgentIdentity,
    persisted: PersistedState,
    paths: StatePaths,
    rights: ProcessRights,
) -> CoreNode {
    let config = offline_config(dir, rights);
    let started = CoreNode::bootstrap(identity, persisted, paths, config).await;
    #[cfg(feature = "managed")]
    let started = started.map(|(node, _)| node);
    started.unwrap()
}

pub(crate) fn offline_config(dir: &tempfile::TempDir, rights: ProcessRights) -> CoreNodeConfig {
    CoreNodeConfig {
        hostname: "laptop".into(),
        discovery: DiscoveryOptions {
            enable_dht: false,
            enable_mdns: false,
            enable_lan_discovery: false,
        },
        direct_relay: DirectRelayInput {
            mode: DirectRelayMode::Disabled,
            ..Default::default()
        },
        send: SendConfig {
            inbox: Some(dir.path().join("inbox")),
            ..Default::default()
        },
        rights,
        ..Default::default()
    }
}

/// A network that never ran, on addresses that `others` do not use.
pub(crate) fn coordinated_network(
    identity: &AgentIdentity,
    name: &str,
    others: &[DirectState],
) -> DirectState {
    let endpoint_id = identity.endpoint_id_hex();
    let (signing_key, verifying_key) = generate_coordinator_keypair();
    let verifying_key = hex::encode(verifying_key.to_bytes());
    let content_key = hex::encode([7; 32]);
    let join_secret = hex::encode([8; 32]);
    let topic_hash = topic_from_name_secret(name, &join_secret);
    let network_id = network_id_from_topic(&topic_hash);
    let taken: Vec<_> = others
        .iter()
        .map(|other| (other.network_id, other.genesis.address_plan.peer_cidr))
        .collect();
    let address_plan = select_peer_cidr(&taken, &[]).unwrap();
    let now = Timestamp::now();
    let genesis = Genesis {
        schema_version: GENESIS_SCHEMA_VERSION,
        network_id,
        network_name: name.into(),
        coordinator_endpoint_id: endpoint_id.clone(),
        coordinator_verifying_key: verifying_key.clone(),
        address_plan,
        created_at: now,
        sig: String::new(),
    };
    let grant = NetworkGrant {
        network_id,
        endpoint_id: endpoint_id.clone(),
        role: MemberRole::Coordinator,
        network_epoch: 0,
        issued_at: now,
        expires_at: grant_expiry(now).unwrap(),
        content_key: content_key.clone(),
        sig: String::new(),
    };
    let grant = sign_grant(&signing_key, grant).unwrap();
    let self_record = SignedMemberRecord {
        schema_version: MEMBER_SCHEMA_VERSION,
        network_id,
        endpoint_id: endpoint_id.clone(),
        hostname: "laptop".into(),
        ipv4: address_plan.peer_cidr.hosts().next().unwrap(),
        tags: vec![],
        status: "active".into(),
        sequence: 1,
        joined_at: now,
        grant: grant.clone(),
        endpoint_sig: String::new(),
        coordinator: true,
    };
    DirectState {
        network_name: name.into(),
        join_secret,
        topic_hash,
        network_id,
        coordinator: true,
        open: false,
        hostname: "laptop".into(),
        coordinator_endpoint_id: Some(endpoint_id),
        coordinator_verifying_key: Some(verifying_key),
        network_epoch: 0,
        genesis: sign_genesis(&signing_key, genesis).unwrap(),
        self_record: sign_member_record(&signing_key, self_record).unwrap(),
        doc_ticket: None,
        namespace_id: None,
        coordinator_signing_key: Some(hex::encode(signing_key.to_bytes())),
        network_grant: Some(serde_json::to_string(&grant).unwrap()),
        content_key: Some(content_key),
        auto_accept_firewall: false,
        created_at: now,
    }
}

/// Stands in for what the daemon does outside the routers: every operation
/// fails with an internal error, which a refusal never is.
struct NoDaemon;

#[async_trait]
impl DataPlaneControl for NoDaemon {
    fn is_up(&self) -> bool {
        false
    }

    async fn bring_up(&self) -> Result<(), String> {
        Err("no daemon in this test".into())
    }

    async fn bring_down(&self) -> Result<(), String> {
        Err("no daemon in this test".into())
    }
}

macro_rules! no_daemon {
    ($ops:ident: $($op:ident($($request:ty)?) -> $reply:ty;)*) => {
        #[async_trait]
        impl $ops for NoDaemon {
            $(async fn $op(&self $(, _: $request)?) -> Result<$reply, ApiError> {
                Err(ApiError {
                    code: ApiErrorCode::Internal,
                    message: "no daemon in this test".into(),
                })
            })*
        }
    };
}

no_daemon! { BootstrapOps:
    network_create(NetworkCreateRequest) -> OkResponse;
    network_join(NetworkJoinRequest) -> OkResponse;
    network_leave(NetworkLeaveRequest) -> OkResponse;
    reset(ResetRequest) -> OkResponse;
    validate_config(ValidateConfigRequest) -> OkResponse;
    update_check() -> CoreUpdateStatus;
    update(UpdateRequest) -> CoreUpdateStatus;
}

#[cfg(feature = "managed")]
no_daemon! { ManagedOps:
    enroll(LocalEnrollRequest) -> OkResponse;
    network_upgrade(NetworkUpgradeRequest) -> OkResponse;
    auth_login(AuthLoginRequest) -> OkResponse;
    auth_logout() -> OkResponse;
    device_set_labels(DeviceLabelRequest) -> OkResponse;
    device_patch_labels(DeviceLabelPatchRequest) -> OkResponse;
    device_delete_label(DeviceLabelDeleteRequest) -> OkResponse;
    device_add_tag(DeviceTagAddRequest) -> OkResponse;
    device_remove_tag(DeviceTagRemoveRequest) -> OkResponse;
    device_set_expiry(DeviceExpiryRequest) -> OkResponse;
    posture_status() -> JsonPayload;
    posture_check(PostureCheckRequest) -> JsonPayload;
    policy_op(PolicyOpRequest) -> JsonPayload;
    device_info() -> JsonPayload;
}

#[rstest::rstest]
#[tokio::test]
async fn both_routers_see_the_chosen_caller(
    #[values(ApiRouter::Mesh, ApiRouter::Bootstrap)] router: ApiRouter,
) {
    let api = ApiFixture::new().await;
    let mut lifecycle = Vec::new();

    for caller in [PeerIdentity::Elevated, PeerIdentity::Unverified] {
        let request = json_request(Method::GET, "/v1/meta", serde_json::Value::Null);
        let response = api.call(router, caller, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let meta: MetaInfo = serde_json::from_str(&body_text(response).await).unwrap();
        lifecycle.push(meta.permissions.iter().any(|p| p == LIFECYCLE));
    }

    assert_eq!(lifecycle, [true, false]);
}

#[cfg(unix)]
#[rstest::rstest]
#[case::its_own(ProcessRights::Ordinary, 0o755, false)]
#[case::open_to_others(ProcessRights::Privileged, 0o777, true)]
#[tokio::test]
async fn a_direct_node_removes_half_imported_files_only_from_a_store_of_its_own(
    #[case] rights: ProcessRights,
    #[case] mode: u32,
    #[case] kept: bool,
) {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let blobs = dir.path().join("state/blobs");
    let left = blobs.join("temp/1.temp");
    std::fs::create_dir_all(blobs.join("temp")).unwrap();
    std::fs::write(&left, "half").unwrap();
    std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(mode)).unwrap();

    let _node = coordinator_node(&dir, rights).await;

    assert_eq!(left.exists(), kept);
}
