//! Regression tests for Direct-mode peer kicks: grant re-issuance,
//! surviving-member sync and persistence, batch pending kicks, AUTH, and
//! membership derived from a document that any member can write to.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{StreamExt, poll};
use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh_blobs::BlobsProtocol;
use iroh_blobs::store::fs::FsStore;
use iroh_docs::engine::LiveEvent;
use iroh_docs::protocol::Docs;
use iroh_docs::store::Query;
use iroh_docs::{Author, AuthorId, api::Doc};
use iroh_gossip::net::Gossip;
use jiff::{SignedDuration, Timestamp};
use parking_lot::Mutex;
use tunnet_common::DnsConfig;
use tunnet_common::policy::PolicyBundle;
use tunnet_core::acl::{AclEngine, SelfIdentity};
use tunnet_core::direct::addrplan::select_peer_cidr;
use tunnet_core::direct::grants::{
    GENESIS_SCHEMA_VERSION, generate_coordinator_keypair, sign_epoch, sign_genesis, sign_grant,
    sign_member_record, sign_revocation, verify_grant,
};
use tunnet_core::direct::{
    AUTH_ALPN, AuthCache, CATCH_UP_LIMIT, DOCS_ALPN, DirectAuthHook, DirectAuthority,
    DocsBootstrap, DocsMembership, EffectiveRelayPolicy, EpochRecord, GOSSIP_ALPN, Genesis,
    JOIN_ALPN, JoinAdmission, JoinResponse, JoinStatus, JoinWait, KnownRelayConfig,
    MEMBER_SCHEMA_VERSION, MemberRole, MembershipEntry, NetworkGrant, Removal, Revocation,
    SharedAuthServerContext, SignedMemberRecord, build_auth_server_context, grant_expiry,
    queue_kick, run_auth_client, run_auth_server, run_join_client_notified, run_join_server,
    sign_relay_config, spawn_seed_auth,
};
use tunnet_core::identity::AgentIdentity;
use tunnet_core::routing::RoutingTable;
use tunnet_core::secret_store::{SealPolicy, load_agent, persist_agent};
use tunnet_core::state::{DirectState, PersistedState, StatePaths};
use uuid::Uuid;

#[derive(Clone)]
struct AuthHandler {
    ctx: SharedAuthServerContext,
    auth: AuthCache,
    self_id: String,
}

impl std::fmt::Debug for AuthHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthHandler").finish()
    }
}

impl ProtocolHandler for AuthHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match run_auth_server(&conn, &self.ctx, &self.self_id, &self.auth).await {
            Ok(_) => {}
            Err(_) => conn.close(401u32.into(), b"auth_failed"),
        }
        Ok(())
    }
}

#[derive(Clone)]
struct JoinHandler {
    authority: DirectAuthority,
    docs: DocsMembership,
}

impl std::fmt::Debug for JoinHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinHandler").finish()
    }
}

impl ProtocolHandler for JoinHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        run_join_server(&conn, &self.authority, &self.docs)
            .await
            .ok();
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Transport {
    /// Accepts every connection, and never presents a grant.
    Open,
    /// The same, but answers those who present one.
    OpenWithAuthServer,
    /// As a real node: refuses whoever is not authenticated, and keeps itself
    /// authenticated with its peers.
    Authenticated,
    /// The same, but passes entries on without ever giving their content.
    WithholdingContent,
}

impl Transport {
    fn is_authenticated(self) -> bool {
        matches!(self, Self::Authenticated | Self::WithholdingContent)
    }
}

/// Refuses every request, but closes the store as the real protocol does.
#[derive(Debug, Clone)]
struct NoContent(FsStore);

impl ProtocolHandler for NoContent {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        conn.close(0u32.into(), b"withheld");
        Ok(())
    }

    async fn shutdown(&self) {
        self.0.shutdown().await.ok();
    }
}

/// A limit to how long a coordinator waits for its members that never passes.
const NEVER: Duration = Duration::from_secs(24 * 60 * 60);
/// One that has passed as it starts.
const AT_ONCE: Duration = Duration::ZERO;

/// A node that was stopped, with everything it saved.
struct StoppedNode {
    state_dir: tempfile::TempDir,
    namespace_id: String,
    /// For its next start.
    catch_up_limit: Duration,
}

impl StoppedNode {
    /// Everything it saved, as a backup would hold it.
    fn copy(&self) -> Self {
        fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let to = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_dir(&entry.path(), &to);
                } else if let Err(error) = std::fs::copy(entry.path(), to) {
                    // The node may still be replacing its members cache.
                    assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
                }
            }
        }
        let state_dir = tempfile::tempdir().unwrap();
        copy_dir(self.state_dir.path(), state_dir.path());
        Self {
            state_dir,
            namespace_id: self.namespace_id.clone(),
            catch_up_limit: self.catch_up_limit,
        }
    }

    /// Bootstraps the node from its saved state, after `change`.
    async fn start_on(
        self,
        disco: &MemoryLookup,
        transport: Transport,
        coord_sk: Option<SigningKey>,
        change: impl FnOnce(&mut DirectState),
    ) -> NodeFixture {
        let paths = StatePaths::from_dir(self.state_dir.path().to_path_buf());
        let (identity, persisted, _tier) = load_agent(
            &paths,
            SealPolicy {
                allow_encrypt: false,
            },
        )
        .unwrap();
        let mut direct = persisted.direct_networks().first().unwrap().clone();
        direct.namespace_id = Some(self.namespace_id);
        change(&mut direct);
        let limit = self.catch_up_limit;
        start_node(
            self.state_dir,
            identity,
            disco,
            direct,
            coord_sk,
            transport,
            limit,
        )
        .await
    }
}

struct NodeFixture {
    _tmp: tempfile::TempDir,
    paths: StatePaths,
    endpoint: Endpoint,
    blobs: FsStore,
    docs: DocsMembership,
    /// The coordinator's.
    authority: Option<DirectAuthority>,
    router: Router,
    self_id: String,
}

impl NodeFixture {
    async fn shutdown(self) {
        self.router.shutdown().await.ok();
        self.endpoint.close().await;
    }

    /// Stops the node and bootstraps it from its saved state, after `change`.
    async fn restart(
        self,
        coord_sk: Option<SigningKey>,
        change: impl FnOnce(&mut DirectState),
    ) -> Self {
        let disco = MemoryLookup::new();
        self.restart_on(&disco, Transport::Open, coord_sk, change)
            .await
    }

    async fn restart_on(
        self,
        disco: &MemoryLookup,
        transport: Transport,
        coord_sk: Option<SigningKey>,
        change: impl FnOnce(&mut DirectState),
    ) -> Self {
        self.stop()
            .await
            .start_on(disco, transport, coord_sk, change)
            .await
    }

    async fn stop(self) -> StoppedNode {
        let namespace_id = self.docs.namespace_id().to_string();
        self.router.shutdown().await.unwrap();
        self.endpoint.close().await;
        StoppedNode {
            state_dir: self._tmp,
            namespace_id,
            catch_up_limit: AT_ONCE,
        }
    }
}

fn make_member_entry(
    endpoint_id: String,
    hostname: &str,
    ipv4: Ipv4Addr,
    coordinator: bool,
) -> MembershipEntry {
    MembershipEntry {
        endpoint_id,
        hostname: hostname.into(),
        ipv4,
        tags: vec![],
        joined_at: Timestamp::now(),
        coordinator,
        status: "active".into(),
        ssh_host_key: None,
    }
}

fn sign_self_record(
    coord_sk: &SigningKey,
    network_id: Uuid,
    endpoint_id: &str,
    hostname: &str,
    ipv4: Ipv4Addr,
    coordinator: bool,
    content_key: &str,
) -> (NetworkGrant, SignedMemberRecord) {
    let now = Timestamp::now();
    let grant = sign_grant(
        coord_sk,
        NetworkGrant {
            network_id,
            endpoint_id: endpoint_id.into(),
            role: if coordinator {
                MemberRole::Coordinator
            } else {
                MemberRole::Member
            },
            network_epoch: 0,
            issued_at: now,
            expires_at: grant_expiry(now).unwrap(),
            content_key: content_key.into(),
            sig: String::new(),
        },
    )
    .unwrap();
    let record = sign_member_record(
        coord_sk,
        SignedMemberRecord {
            schema_version: MEMBER_SCHEMA_VERSION,
            network_id,
            endpoint_id: endpoint_id.into(),
            hostname: hostname.into(),
            ipv4,
            tags: vec![],
            status: "active".into(),
            sequence: 1,
            joined_at: now,
            grant: grant.clone(),
            endpoint_sig: String::new(),
            coordinator,
        },
    )
    .unwrap();
    (grant, record)
}

async fn spawn_node(
    identity: AgentIdentity,
    disco: &MemoryLookup,
    direct: DirectState,
    coord_sk: Option<SigningKey>,
    transport: Transport,
) -> NodeFixture {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_dir(tmp.path().to_path_buf());
    paths.ensure().unwrap();
    persist_agent(
        &paths,
        &identity,
        PersistedState::Direct {
            networks: vec![direct.clone()],
        },
        SealPolicy {
            allow_encrypt: false,
        },
    )
    .unwrap();
    start_node(tmp, identity, disco, direct, coord_sk, transport, NEVER).await
}

/// Starts a node on a state directory that may already hold its stores.
async fn start_node(
    tmp: tempfile::TempDir,
    identity: AgentIdentity,
    disco: &MemoryLookup,
    direct: DirectState,
    coord_sk: Option<SigningKey>,
    transport: Transport,
    catch_up_limit: Duration,
) -> NodeFixture {
    let paths = StatePaths::from_dir(tmp.path().to_path_buf());
    let self_id = identity.endpoint_id_hex();
    let secret = iroh::SecretKey::from_bytes(&identity.secret_bytes);
    let auth = AuthCache::new();
    for trusted in [Some(&self_id), direct.coordinator_endpoint_id.as_ref()] {
        auth.insert(trusted.unwrap().clone(), direct.network_id);
    }
    let mut endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal);
    if transport.is_authenticated() {
        endpoint = endpoint.hooks(DirectAuthHook::new(auth.clone()));
    }
    let endpoint = endpoint
        .secret_key(secret)
        .address_lookup(disco.clone())
        .alpns(vec![
            AUTH_ALPN.to_vec(),
            DOCS_ALPN.to_vec(),
            GOSSIP_ALPN.to_vec(),
            iroh_blobs::ALPN.to_vec(),
        ])
        .bind()
        .await
        .expect("bind endpoint");
    disco.add_endpoint_info(endpoint.addr());

    let blobs_dir = paths.blobs_dir();
    std::fs::create_dir_all(&blobs_dir).unwrap();
    let blobs = FsStore::load(&blobs_dir).await.unwrap();
    let gossip = Gossip::builder().spawn(endpoint.clone());
    let docs_dir = paths.docs_root_dir();
    std::fs::create_dir_all(&docs_dir).unwrap();
    let docs_engine = Docs::persistent(docs_dir)
        .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
        .await
        .unwrap();

    let routes = RoutingTable::new();
    let acl = AclEngine::new(
        SelfIdentity {
            endpoint_hex: self_id.clone(),
            ip: direct.self_record.ipv4,
            tags: vec![],
            network: direct.network_name.clone(),
        },
        routes.clone(),
        PolicyBundle::default(),
    );
    let relay_config = Arc::new(parking_lot::RwLock::new(KnownRelayConfig::Unpublished));
    let authority = coord_sk.as_ref().map(|_| {
        let genesis = direct.genesis.clone();
        DirectAuthority::load(
            &paths,
            direct.network_id,
            genesis,
            direct.topic_hash.clone(),
        )
        .unwrap()
    });

    let (docs, _ticket, _ns) = DocsMembership::bootstrap(DocsBootstrap {
        docs: docs_engine.clone(),
        gossip: gossip.clone(),
        paths: &paths,
        direct: &direct,
        self_endpoint_id: &self_id,
        coordinator_signing_key: coord_sk,
        endpoint_signing_key: identity.signing_key.clone(),
        coordinator_verifying_key: direct.coordinator_verifying_key.clone().unwrap(),
        content_key: direct.content_key.clone().unwrap(),
        blobs: blobs.clone(),
        routes,
        acl,
        auth: auth.clone(),
        policy: PolicyBundle::default(),
        firewall: None,
        dns: DnsConfig::default(),
        relay_config,
        relay_runtime: None,
        authority: authority.clone(),
        catch_up_limit,
    })
    .await
    .unwrap();

    if transport.is_authenticated() {
        spawn_seed_auth(endpoint.clone(), auth.clone(), &docs);
    }

    let mut builder = Router::builder(endpoint.clone())
        .accept(GOSSIP_ALPN, gossip)
        .accept(DOCS_ALPN, docs_engine);
    if transport == Transport::WithholdingContent {
        builder = builder.accept(iroh_blobs::ALPN, NoContent(blobs.clone()));
    } else {
        builder = builder.accept(iroh_blobs::ALPN, BlobsProtocol::new(&blobs, None));
    }
    if transport != Transport::Open {
        let mut map = HashMap::new();
        map.insert(direct.network_id, docs.clone());
        let ctx = build_auth_server_context(&map);
        builder = builder.accept(
            AUTH_ALPN,
            AuthHandler {
                ctx,
                auth: auth.clone(),
                self_id: self_id.clone(),
            },
        );
    }
    if let Some(authority) = authority.clone() {
        let docs = docs.clone();
        builder = builder.accept(JOIN_ALPN, JoinHandler { authority, docs });
    }
    let router = builder.spawn();

    NodeFixture {
        _tmp: tmp,
        paths,
        endpoint,
        blobs,
        docs,
        authority,
        router,
        self_id,
    }
}

fn coord_direct_state(
    coord_id: &AgentIdentity,
    coord_sk: &SigningKey,
    coord_vk_hex: &str,
    content_key: &str,
) -> (Genesis, DirectState) {
    let network_id = Uuid::new_v4();
    let plan = select_peer_cidr(&[], &[]).unwrap();
    let coord_ip = Ipv4Addr::from(u32::from(plan.peer_cidr.network()) + 1);
    let coord_hex = coord_id.endpoint_id_hex();
    let genesis = sign_genesis(
        coord_sk,
        Genesis {
            schema_version: GENESIS_SCHEMA_VERSION,
            network_id,
            network_name: "kick-test".into(),
            coordinator_endpoint_id: coord_hex.clone(),
            coordinator_verifying_key: coord_vk_hex.into(),
            address_plan: plan,
            created_at: Timestamp::now(),
            sig: String::new(),
        },
    )
    .unwrap();
    let (grant, self_record) = sign_self_record(
        coord_sk,
        network_id,
        &coord_hex,
        "coord",
        coord_ip,
        true,
        content_key,
    );
    let state = DirectState {
        network_name: "kick-test".into(),
        join_secret: "11".repeat(32),
        topic_hash: "22".repeat(32),
        network_id,
        coordinator: true,
        open: false,
        hostname: "coord".into(),
        coordinator_endpoint_id: Some(coord_hex),
        coordinator_verifying_key: Some(coord_vk_hex.into()),
        network_epoch: 0,
        genesis: genesis.clone(),
        self_record,
        doc_ticket: None,
        namespace_id: None,
        coordinator_signing_key: Some(hex::encode(coord_sk.to_bytes())),
        network_grant: Some(serde_json::to_string(&grant).unwrap()),
        content_key: Some(content_key.into()),
        auto_accept_firewall: false,
        created_at: Timestamp::now(),
    };
    (genesis, state)
}

#[tokio::test]
async fn kick_reissues_grants_and_keeps_coordinator_and_remaining_member_verified() {
    let disco = MemoryLookup::new();
    let coord_id = AgentIdentity::generate();
    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let content_key = hex::encode([0x5Au8; 32]);
    let (genesis, coord_state) =
        coord_direct_state(&coord_id, &coord_sk, &coord_vk_hex, &content_key);

    let coord = spawn_node(
        coord_id.clone(),
        &disco,
        coord_state,
        Some(coord_sk.clone()),
        Transport::Open,
    )
    .await;

    let alice_id = AgentIdentity::generate();
    let bob_id = AgentIdentity::generate();
    let base = u32::from(genesis.address_plan.peer_cidr.network()) + 1;
    let alice_ip = Ipv4Addr::from(base + 1);
    let bob_ip = Ipv4Addr::from(base + 2);

    let alice_entry = make_member_entry(alice_id.endpoint_id_hex(), "alice", alice_ip, false);
    let bob_entry = make_member_entry(bob_id.endpoint_id_hex(), "bob", bob_ip, false);
    coord.docs.admit_peer(&alice_entry).await.unwrap();
    coord.docs.admit_peer(&bob_entry).await.unwrap();
    coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(coord.docs.snapshot_members().len(), 3);

    // Kick Bob: coordinator and Alice must stay verified at epoch 1.
    coord.docs.kick_peer(&bob_entry.endpoint_id).await.unwrap();
    coord.docs.rebuild_from_doc().await.unwrap();

    assert_eq!(coord.docs.network_epoch(), 1);
    let members: Vec<String> = coord
        .docs
        .snapshot_members()
        .into_iter()
        .map(|m| m.endpoint_id)
        .collect();
    assert_eq!(members.len(), 2);
    assert!(members.contains(&coord.self_id));
    assert!(members.contains(&alice_entry.endpoint_id));
    assert!(!members.contains(&bob_entry.endpoint_id));
    assert!(
        coord
            .docs
            .revoked_snapshot()
            .contains(&bob_entry.endpoint_id)
    );

    let coord_grant = coord.docs.current_grant().expect("coordinator grant");
    assert_eq!(coord_grant.network_epoch, 1);
    verify_grant(&coord_vk, &coord_grant, 1).expect("coordinator grant valid at epoch 1");

    // Coordinator's persisted state must also carry the re-issued grant and record.
    let (_id, persisted, _tier) = load_agent(
        &coord.paths,
        SealPolicy {
            allow_encrypt: false,
        },
    )
    .unwrap();
    let saved = persisted.direct_networks().first().unwrap();
    assert_eq!(saved.network_epoch, 1);
    let reissued = signed_record(&coord, &coord.self_id).await;
    assert_eq!(saved.self_record.sequence, reissued.sequence);
    assert_eq!(saved.self_record.grant.network_epoch, 1);
    let saved_grant: NetworkGrant =
        serde_json::from_str(saved.network_grant.as_deref().unwrap()).unwrap();
    assert_eq!(saved_grant.network_epoch, 1);

    coord.shutdown().await;
}

async fn remaining_member_syncs_after_kick_adopts_grant_and_passes_auth() {
    let disco = MemoryLookup::new();
    let coord_id = AgentIdentity::generate();
    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let content_key = hex::encode([0x33u8; 32]);
    let (genesis, coord_state) =
        coord_direct_state(&coord_id, &coord_sk, &coord_vk_hex, &content_key);

    let coord = spawn_node(
        coord_id.clone(),
        &disco,
        coord_state,
        Some(coord_sk.clone()),
        Transport::Authenticated,
    )
    .await;

    let alice_id = AgentIdentity::generate();
    let bob_id = AgentIdentity::generate();
    let base = u32::from(genesis.address_plan.peer_cidr.network()) + 1;
    let alice_ip = Ipv4Addr::from(base + 1);
    let bob_ip = Ipv4Addr::from(base + 2);

    let alice_entry = make_member_entry(alice_id.endpoint_id_hex(), "alice", alice_ip, false);
    let bob_entry = make_member_entry(bob_id.endpoint_id_hex(), "bob", bob_ip, false);
    let alice_admission = coord
        .docs
        .publish_admission(alice_entry.clone())
        .await
        .unwrap();
    let bob_admission = coord
        .docs
        .publish_admission(bob_entry.clone())
        .await
        .unwrap();

    let alice_old_grant = alice_admission.network_grant.clone();
    let bob_old_grant = bob_admission.network_grant.clone();

    // Kick Bob BEFORE Alice even comes online, simulating an offline member
    // that syncs after the kick.
    coord.docs.kick_peer(&bob_entry.endpoint_id).await.unwrap();
    coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(coord.docs.network_epoch(), 1);

    // Boot Alice with her pre-kick (epoch 0) admission state and ticket.
    let alice_state = joined_state(&coord.self_id, &coord_vk_hex, "alice", &alice_admission);
    let alice = spawn_node(
        alice_id.clone(),
        &disco,
        alice_state,
        None,
        Transport::Authenticated,
    )
    .await;

    // Wait for Alice to sync the doc and adopt her re-issued epoch 1 grant
    // as well as the epoch bump and revocation.
    let mut grant_rx = alice.docs.subscribe_grant();
    let adopted = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Some(g) = grant_rx.borrow_and_update().clone()
                && g.network_epoch >= 1
            {
                return g;
            }
            grant_rx.changed().await.expect("grant channel open");
        }
    })
    .await
    .expect("Alice must adopt re-issued epoch 1 grant after syncing");

    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let members: Vec<String> = alice
                .docs
                .snapshot_members()
                .into_iter()
                .map(|m| m.endpoint_id)
                .collect();
            if alice.docs.network_epoch() >= 1
                && alice
                    .docs
                    .revoked_snapshot()
                    .contains(&bob_entry.endpoint_id)
                && members.contains(&coord.self_id)
                && members.contains(&alice.self_id)
                && !members.contains(&bob_entry.endpoint_id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Alice must sync epoch bump, Bob's revocation, and surviving members");

    assert_eq!(adopted.network_epoch, 1);
    assert_eq!(alice.docs.network_epoch(), 1);
    let alice_members: Vec<String> = alice
        .docs
        .snapshot_members()
        .into_iter()
        .map(|m| m.endpoint_id)
        .collect();
    assert!(alice_members.contains(&coord.self_id));
    assert!(alice_members.contains(&alice.self_id));
    assert!(!alice_members.contains(&bob_entry.endpoint_id));

    // Verify Alice persisted the adopted grant + record to disk.
    let (_id, persisted, _tier) = load_agent(
        &alice.paths,
        SealPolicy {
            allow_encrypt: false,
        },
    )
    .unwrap();
    let saved = persisted.direct_networks().first().unwrap();
    assert_eq!(saved.network_epoch, 1);
    assert_eq!(saved.self_record.grant.network_epoch, 1);
    let reissued = signed_record(&coord, &alice.self_id).await;
    assert_eq!(saved.self_record.sequence, reissued.sequence);
    let saved_grant: NetworkGrant =
        serde_json::from_str(saved.network_grant.as_deref().unwrap()).unwrap();
    assert_eq!(saved_grant.network_epoch, 1);

    // AUTH against Coordinator: Alice's new epoch 1 grant is accepted.
    let conn = alice
        .endpoint
        .connect(coord.endpoint.id(), AUTH_ALPN)
        .await
        .unwrap();
    run_auth_client(&conn, adopted, &alice.self_id)
        .await
        .expect("adopted epoch 1 grant must pass AUTH");
    conn.close(0u32.into(), b"done");

    // AUTH against Coordinator: Alice's stale epoch 0 grant is rejected.
    let conn = alice
        .endpoint
        .connect(coord.endpoint.id(), AUTH_ALPN)
        .await
        .unwrap();
    assert!(
        run_auth_client(&conn, alice_old_grant, &alice.self_id)
            .await
            .is_err(),
        "stale epoch 0 grant must be rejected"
    );
    conn.close(0u32.into(), b"done");

    // AUTH against Coordinator: kicked Bob's grant is rejected.
    let bob_ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(iroh::SecretKey::from_bytes(&bob_id.secret_bytes))
        .address_lookup(disco.clone())
        .alpns(vec![AUTH_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let conn = bob_ep
        .connect(coord.endpoint.id(), AUTH_ALPN)
        .await
        .unwrap();
    assert!(
        run_auth_client(&conn, bob_old_grant, &bob_entry.endpoint_id)
            .await
            .is_err(),
        "kicked peer must be rejected at AUTH"
    );
    conn.close(0u32.into(), b"done");
    bob_ep.close().await;

    alice.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test]
async fn apply_pending_kicks_batches_into_single_epoch_bump() {
    let disco = MemoryLookup::new();
    let coord_id = AgentIdentity::generate();
    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let content_key = hex::encode([0x77u8; 32]);
    let (genesis, coord_state) =
        coord_direct_state(&coord_id, &coord_sk, &coord_vk_hex, &content_key);

    let coord = spawn_node(
        coord_id.clone(),
        &disco,
        coord_state,
        Some(coord_sk.clone()),
        Transport::Open,
    )
    .await;

    let base = u32::from(genesis.address_plan.peer_cidr.network()) + 1;
    let alice = make_member_entry(
        AgentIdentity::generate().endpoint_id_hex(),
        "alice",
        Ipv4Addr::from(base + 1),
        false,
    );
    let bob = make_member_entry(
        AgentIdentity::generate().endpoint_id_hex(),
        "bob",
        Ipv4Addr::from(base + 2),
        false,
    );
    let charlie = make_member_entry(
        AgentIdentity::generate().endpoint_id_hex(),
        "charlie",
        Ipv4Addr::from(base + 3),
        false,
    );

    coord.docs.admit_peer(&alice).await.unwrap();
    coord.docs.admit_peer(&bob).await.unwrap();
    coord.docs.admit_peer(&charlie).await.unwrap();
    coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(coord.docs.snapshot_members().len(), 4);

    let kick_file = coord.paths.pending_kick_file(genesis.network_id);
    std::fs::write(
        &kick_file,
        serde_json::to_vec(&vec![&bob.endpoint_id, &charlie.endpoint_id]).unwrap(),
    )
    .unwrap();

    coord.docs.apply_pending_kicks().await.unwrap();
    coord.docs.rebuild_from_doc().await.unwrap();

    assert!(!kick_file.exists());
    assert_eq!(coord.docs.network_epoch(), 1);
    let members: Vec<String> = coord
        .docs
        .snapshot_members()
        .into_iter()
        .map(|m| m.endpoint_id)
        .collect();
    assert_eq!(members.len(), 2);
    assert!(members.contains(&coord.self_id));
    assert!(members.contains(&alice.endpoint_id));
    assert!(coord.docs.revoked_snapshot().contains(&bob.endpoint_id));
    assert!(coord.docs.revoked_snapshot().contains(&charlie.endpoint_id));

    coord.shutdown().await;
}

/// Coordinator node with two admitted members, plus a second author on its
/// replica: what any member can write with the ticket it was given.
struct SharedDocument {
    disco: MemoryLookup,
    coord: NodeFixture,
    coord_sk: SigningKey,
    genesis: Genesis,
    alice: MembershipEntry,
    /// She runs only once [`Self::start_alice`] is called.
    alice_identity: AgentIdentity,
    bob: MembershipEntry,
    doc: Doc,
    member_author: AuthorId,
    transport: Transport,
}

impl SharedDocument {
    async fn new() -> Self {
        Self::between(Transport::Open).await
    }

    /// For nodes that connect to each other over `transport`.
    async fn between(transport: Transport) -> Self {
        let disco = MemoryLookup::new();
        let coord_id = AgentIdentity::generate();
        let (coord_sk, coord_vk) = generate_coordinator_keypair();
        let (genesis, coord_state) = coord_direct_state(
            &coord_id,
            &coord_sk,
            &hex::encode(coord_vk.to_bytes()),
            &hex::encode([0x5Au8; 32]),
        );
        let coord = spawn_node(
            coord_id,
            &disco,
            coord_state,
            Some(coord_sk.clone()),
            transport,
        )
        .await;
        let alice_identity = AgentIdentity::generate();
        let mut alice = member_at(&genesis, "alice", 1);
        alice.endpoint_id = alice_identity.endpoint_id_hex();
        let bob = member_at(&genesis, "bob", 2);
        coord.docs.admit_peer(&alice).await.unwrap();
        coord.docs.admit_peer(&bob).await.unwrap();
        coord.docs.rebuild_from_doc().await.unwrap();
        let (doc, member_author) = open_as_member(&coord).await;
        Self {
            disco,
            coord,
            coord_sk,
            genesis,
            alice,
            alice_identity,
            bob,
            doc,
            member_author,
            transport,
        }
    }

    /// Restarts the coordinator, after `change` to its saved state.
    async fn restart(self, change: impl FnOnce(&mut DirectState)) -> NodeFixture {
        self.coord.restart(Some(self.coord_sk), change).await
    }

    /// The same, and lets it catch up with `member`.
    async fn restart_answered_by(self, member: &NodeFixture) -> NodeFixture {
        let disco = self.disco.clone();
        let coord = self.restart_reaching(&disco).await;
        catch_up(&coord, member).await;
        coord
    }

    /// The same, see [`catch_up_despite_junk`].
    async fn restart_answered_despite_junk(self, member: &NodeFixture) -> NodeFixture {
        let disco = self.disco.clone();
        let coord = self.restart_reaching(&disco).await;
        catch_up_despite_junk(&coord, member).await;
        coord
    }

    async fn start_alice(&self) -> NodeFixture {
        let admission = self.coord.docs.publish_admission(self.alice.clone());
        let identity = self.alice_identity.clone();
        self.start_admitted(self.transport, identity, admission.await.unwrap())
            .await
    }

    /// Restarts the coordinator from its saved state, able to reach only the
    /// nodes that `disco` knows.
    async fn restart_reaching(self, disco: &MemoryLookup) -> NodeFixture {
        self.coord
            .restart_on(disco, self.transport, Some(self.coord_sk), |_| {})
            .await
    }

    /// Admits a member that is a running node, and starts it.
    async fn start_member(&self, entry: MembershipEntry) -> NodeFixture {
        self.start_member_over(self.transport, entry).await
    }

    async fn start_member_over(
        &self,
        transport: Transport,
        mut entry: MembershipEntry,
    ) -> NodeFixture {
        let identity = AgentIdentity::generate();
        entry.endpoint_id = identity.endpoint_id_hex();
        let admission = self.coord.docs.publish_admission(entry).await.unwrap();
        self.start_admitted(transport, identity, admission).await
    }

    async fn start_admitted(
        &self,
        transport: Transport,
        identity: AgentIdentity,
        admission: JoinAdmission,
    ) -> NodeFixture {
        self.coord.docs.rebuild_from_doc().await.unwrap();
        let state = joined_state(
            &self.coord.self_id,
            &self.genesis.coordinator_verifying_key,
            &admission.member_record.hostname,
            &admission,
        );
        spawn_node(identity, &self.disco, state, None, transport).await
    }

    /// Starts a node that was given bob's address after him, up to the point
    /// where it knows that it was left out.
    async fn start_node_on_bobs_address(&self) -> NodeFixture {
        let identity = AgentIdentity::generate();
        let mut entry = self.member_on_bobs_address();
        entry.endpoint_id = identity.endpoint_id_hex();
        let record = file_record(&self.coord, &self.coord_sk, &entry).await;
        let admission = JoinAdmission {
            genesis: self.genesis.clone(),
            ipv4: record.ipv4,
            doc_ticket: self.coord.docs.share_write_ticket().await.unwrap(),
            network_grant: record.grant.clone(),
            content_key: record.grant.content_key.clone(),
            member_record: record,
            topic_hash: "22".repeat(32),
        };
        let node = self
            .start_admitted(self.transport, identity, admission)
            .await;
        let mut members = vec![
            self.coord.self_id.clone(),
            self.alice.endpoint_id.clone(),
            self.bob.endpoint_id.clone(),
        ];
        members.sort();
        wait_until("the other members", || member_ids(&node) == members).await;
        node
    }

    /// Joins after bob, so he keeps the address.
    fn member_on_bobs_address(&self) -> MembershipEntry {
        let mut second = member_at(&self.genesis, "second", 2);
        assert_eq!(second.ipv4, self.bob.ipv4);
        second.joined_at = self.bob.joined_at + SignedDuration::from_secs(1);
        second
    }
}

/// The member dials: without a grant that it accepted, the coordinator takes
/// its own dials for an answer only if they bring something.
async fn catch_up(coord: &NodeFixture, member: &NodeFixture) {
    let pairs = [(member, coord)];
    wait_while_syncing("the coordinator to catch up", &pairs, async || {
        coord.docs.has_caught_up()
    })
    .await;
}

/// The same with an entry whose content nobody has, so that the time in which it
/// may arrive has to pass. Only on one thread.
async fn catch_up_despite_junk(coord: &NodeFixture, member: &NodeFixture) {
    let (doc, _) = open_as_member(member).await;
    for _ in 0..30 {
        doc.start_sync(vec![coord.endpoint.id().into()])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        pass(CATCH_UP_LIMIT).await;
        if coord.docs.has_caught_up() {
            return;
        }
    }
    panic!("the coordinator never caught up");
}

fn member_at(genesis: &Genesis, hostname: &str, offset: u32) -> MembershipEntry {
    let coordinator_ip = u32::from(genesis.address_plan.peer_cidr.network()) + 1;
    make_member_entry(
        AgentIdentity::generate().endpoint_id_hex(),
        hostname,
        Ipv4Addr::from(coordinator_ip + offset),
        false,
    )
}

/// Files a member record as v0.10.5 did, which could give one address to
/// several members. The coordinator learns of it as it reads the document.
async fn file_record(
    coord: &NodeFixture,
    coord_sk: &SigningKey,
    entry: &MembershipEntry,
) -> SignedMemberRecord {
    let grant = coord.docs.current_grant().unwrap();
    let (_, mut record) = sign_self_record(
        coord_sk,
        grant.network_id,
        &entry.endpoint_id,
        &entry.hostname,
        entry.ipv4,
        false,
        &grant.content_key,
    );
    record.joined_at = entry.joined_at;
    let record = sign_member_record(coord_sk, record).unwrap();
    let docs = coord.docs.docs_protocol();
    let doc = docs.open(coord.docs.namespace_id()).await.unwrap().unwrap();
    doc.set_bytes(
        docs.author_default().await.unwrap(),
        format!("peers/{}/record", entry.endpoint_id),
        serde_json::to_vec(&record).unwrap(),
    )
    .await
    .unwrap();
    record
}

async fn open_as_member(node: &NodeFixture) -> (Doc, AuthorId) {
    let docs = node.docs.docs_protocol();
    let doc = docs.open(node.docs.namespace_id()).await.unwrap().unwrap();
    let author = docs.author_create().await.unwrap();
    (doc, author)
}

async fn copy_entry(doc: &Doc, author: AuthorId, from: &str, to: &str) {
    let entry = doc
        .get_one(Query::all().key_exact(from))
        .await
        .unwrap()
        .expect("entry to copy");
    doc.set_hash(
        author,
        to.to_string(),
        entry.content_hash(),
        entry.content_len(),
    )
    .await
    .unwrap();
}

fn member_ids(node: &NodeFixture) -> Vec<String> {
    node.docs
        .snapshot_members()
        .into_iter()
        .map(|m| m.endpoint_id)
        .collect()
}

#[tokio::test]
async fn unreadable_document_store_keeps_the_previous_membership() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    assert_eq!(before.len(), 3);

    ProtocolHandler::shutdown(&net.coord.docs.docs_protocol()).await;

    assert!(net.coord.docs.rebuild_from_doc().await.is_err());
    assert_eq!(member_ids(&net.coord), before);
}

#[tokio::test]
async fn copied_revocation_removes_only_the_endpoint_it_names() {
    let net = SharedDocument::new().await;
    net.coord
        .docs
        .kick_peer(&net.bob.endpoint_id)
        .await
        .unwrap();
    let genuine = format!("revocations/{}", net.bob.endpoint_id);
    for victim in [&net.alice.endpoint_id, &net.coord.self_id] {
        copy_entry(
            &net.doc,
            net.member_author,
            &genuine,
            &format!("revocations/{victim}"),
        )
        .await;
    }

    net.coord.docs.rebuild_from_doc().await.unwrap();

    let members = member_ids(&net.coord);
    assert!(
        members.contains(&net.alice.endpoint_id),
        "alice was removed"
    );
    assert!(
        members.contains(&net.coord.self_id),
        "coordinator was removed"
    );
    assert_eq!(
        net.coord.docs.revoked_snapshot(),
        HashSet::from([net.bob.endpoint_id.clone()])
    );
}

/// Above the 256 KiB a node accepts for one entry's content.
const OVERSIZED: usize = 256 * 1024 + 1;

fn joined_state(
    coordinator_id: &str,
    coordinator_vk_hex: &str,
    hostname: &str,
    admission: &JoinAdmission,
) -> DirectState {
    DirectState {
        network_name: admission.genesis.network_name.clone(),
        join_secret: String::new(),
        topic_hash: admission.topic_hash.clone(),
        network_id: admission.genesis.network_id,
        coordinator: false,
        open: false,
        hostname: hostname.into(),
        coordinator_endpoint_id: Some(coordinator_id.into()),
        coordinator_verifying_key: Some(coordinator_vk_hex.into()),
        network_epoch: 0,
        genesis: admission.genesis.clone(),
        self_record: admission.member_record.clone(),
        doc_ticket: Some(admission.doc_ticket.clone()),
        namespace_id: None,
        coordinator_signing_key: None,
        network_grant: Some(serde_json::to_string(&admission.network_grant).unwrap()),
        content_key: Some(admission.content_key.clone()),
        auto_accept_firewall: false,
        created_at: Timestamp::now(),
    }
}

/// Waits for `condition` while each `(node, peer)` keeps syncing with that peer.
///
/// For what the coordinator does not deliver again by itself: iroh-docs sends
/// it once, and on a busy machine loses some of the content for good.
async fn wait_while_syncing(
    what: &str,
    pairs: &[(&NodeFixture, &NodeFixture)],
    condition: impl AsyncFn() -> bool,
) {
    let sync = async {
        loop {
            for (node, peer) in pairs {
                let (doc, _) = open_as_member(node).await;
                doc.start_sync(vec![peer.endpoint.id().into()])
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let reached = async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::select! {
        () = sync => {}
        reached = tokio::time::timeout(Duration::from_secs(90), reached) => {
            if reached.is_err() {
                panic!("timed out waiting for {what}");
            }
        }
    }
}

/// Generous, so that only a node that never gets there runs into the limit.
async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let reached = tokio::time::timeout(Duration::from_secs(90), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });
    if reached.await.is_err() {
        panic!("timed out waiting for {what}");
    }
}

#[tokio::test]
async fn unparsable_revocations_leave_the_membership_unchanged() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    for (key, content) in [
        ("revocations/x".to_string(), "garbage"),
        (format!("revocations/{}", net.alice.endpoint_id), "{}"),
    ] {
        net.doc
            .set_bytes(net.member_author, key, content)
            .await
            .unwrap();
    }

    net.coord
        .docs
        .rebuild_from_doc()
        .await
        .expect("an unparsable revocation must not stop the rebuild");

    assert_eq!(member_ids(&net.coord), before);
    assert!(net.coord.docs.revoked_snapshot().is_empty());
}

#[tokio::test]
async fn copied_member_record_counts_only_for_the_endpoint_it_names() {
    let net = SharedDocument::new().await;
    // Re-admitted, so alice's record outranks the ones it is copied over.
    net.coord.docs.admit_peer(&net.alice).await.unwrap();
    net.coord.docs.rebuild_from_doc().await.unwrap();
    let addresses = |node: &NodeFixture| -> Vec<(String, Ipv4Addr)> {
        node.docs
            .snapshot_members()
            .into_iter()
            .map(|m| (m.endpoint_id, m.ipv4))
            .collect()
    };
    let before = addresses(&net.coord);
    let own_grant = net.coord.docs.current_grant().unwrap();
    let outsider = AgentIdentity::generate().endpoint_id_hex();
    for target in [
        &net.coord.self_id,
        &net.bob.endpoint_id,
        &outsider,
        &"zzz".to_string(),
    ] {
        copy_entry(
            &net.doc,
            net.member_author,
            &format!("peers/{}/record", net.alice.endpoint_id),
            &format!("peers/{target}/record"),
        )
        .await;
    }

    net.coord
        .docs
        .rebuild_from_doc()
        .await
        .expect("a misplaced member record must not stop the rebuild");

    assert_eq!(addresses(&net.coord), before);
    assert_eq!(net.coord.docs.self_record().endpoint_id, net.coord.self_id);
    assert_eq!(net.coord.docs.current_grant().unwrap().sig, own_grant.sig);
}

async fn a_removal_reaches_a_member_after_another_member_wrote_hostile_entries() {
    let disco = MemoryLookup::new();
    let coord_id = AgentIdentity::generate();
    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let (genesis, coord_state) = coord_direct_state(
        &coord_id,
        &coord_sk,
        &coord_vk_hex,
        &hex::encode([0x44u8; 32]),
    );
    let coord = spawn_node(
        coord_id,
        &disco,
        coord_state,
        Some(coord_sk),
        Transport::Authenticated,
    )
    .await;
    let bob = member_at(&genesis, "bob", 1);
    let carol = member_at(&genesis, "carol", 2);
    coord.docs.admit_peer(&bob).await.unwrap();
    coord.docs.admit_peer(&carol).await.unwrap();
    let mut nodes = Vec::new();
    for (hostname, offset) in [("alice", 3), ("mallory", 4)] {
        let identity = AgentIdentity::generate();
        let mut entry = member_at(&genesis, hostname, offset);
        entry.endpoint_id = identity.endpoint_id_hex();
        let admission = coord.docs.publish_admission(entry).await.unwrap();
        let state = joined_state(&coord.self_id, &coord_vk_hex, hostname, &admission);
        nodes.push(spawn_node(identity, &disco, state, None, Transport::Authenticated).await);
    }
    let [alice, mallory] = nodes.try_into().ok().unwrap();
    coord.docs.kick_peer(&bob.endpoint_id).await.unwrap();
    for node in [&alice, &mallory] {
        wait_until("bob's removal", || {
            node.docs.revoked_snapshot().contains(&bob.endpoint_id)
                && member_ids(node).contains(&alice.self_id)
        })
        .await;
    }

    let (doc, author) = open_as_member(&mallory).await;
    let revocation = format!("revocations/{}", bob.endpoint_id);
    for victim in [&alice.self_id, &coord.self_id] {
        copy_entry(&doc, author, &revocation, &format!("revocations/{victim}")).await;
    }
    copy_entry(
        &doc,
        author,
        &format!("peers/{}/record", mallory.self_id),
        &format!("peers/{}/record", alice.self_id),
    )
    .await;
    let oversized = mallory
        .blobs
        .add_bytes(vec![b'x'; OVERSIZED])
        .await
        .unwrap();
    doc.set_hash(author, "peers/x/record", oversized.hash, 10)
        .await
        .unwrap();
    let garbage = doc
        .set_bytes(author, "revocations/x", "garbage")
        .await
        .unwrap();
    // Alice holds the last hostile entry before the removal that must get through.
    wait_while_syncing(
        "the hostile entries at alice",
        &[(&coord, &mallory), (&alice, &coord)],
        async || alice.blobs.has(garbage).await.unwrap(),
    )
    .await;

    coord.docs.kick_peer(&carol.endpoint_id).await.unwrap();

    wait_until("carol's removal", || {
        alice.docs.revoked_snapshot().contains(&carol.endpoint_id)
    })
    .await;
    let mut survivors = vec![
        coord.self_id.clone(),
        alice.self_id.clone(),
        mallory.self_id.clone(),
    ];
    survivors.sort();
    wait_until("the surviving members", || member_ids(&alice) == survivors).await;
    coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&coord), survivors);

    for node in [alice, mallory, coord] {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn oversized_entries_are_skipped_without_being_read() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    // Genuine apart from its size, so that only the limit can exclude it.
    let outsider = AgentIdentity::generate().endpoint_id_hex();
    let (_, mut record) = sign_self_record(
        &net.coord_sk,
        net.genesis.network_id,
        &outsider,
        "outsider",
        Ipv4Addr::from(u32::from(net.genesis.address_plan.peer_cidr.network()) + 9),
        false,
        &hex::encode([0x5Au8; 32]),
    );
    record.tags = vec!["x".repeat(OVERSIZED)];
    let record = sign_member_record(&net.coord_sk, record).unwrap();
    let content = serde_json::to_vec(&record).unwrap();
    let real_len = content.len() as u64;
    let hash = net.coord.blobs.add_bytes(content).await.unwrap().hash;
    let key = format!("peers/{outsider}/record");
    for claimed_len in [10, real_len] {
        net.doc
            .set_hash(net.member_author, key.clone(), hash, claimed_len)
            .await
            .unwrap();
        net.coord.docs.rebuild_from_doc().await.unwrap();
        assert_eq!(
            member_ids(&net.coord),
            before,
            "an entry of {real_len} bytes claiming {claimed_len} was read"
        );
    }

    // Damaged content that was loaded would be rejected as unreadable instead.
    damage_blob(&net.coord, hash).await;
    assert!(net.coord.blobs.get_bytes(hash).await.is_err());
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&net.coord), before);
    let reasons = warnings.mentioning(&key);
    assert!(!reasons.is_empty());
    for reason in reasons {
        assert!(reason.contains("above the size limit"), "{reason}");
    }
}

#[tokio::test]
async fn unreadable_blob_store_keeps_the_previous_membership() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    assert_eq!(before.len(), 3);

    net.coord.blobs.shutdown().await.unwrap();

    let rebuilt = net.coord.docs.rebuild_from_doc().await;
    assert_eq!(member_ids(&net.coord), before);
    assert!(rebuilt.is_err());
}

#[tokio::test]
async fn coordinator_refuses_to_publish_content_above_the_limit() {
    let net = SharedDocument::new().await;
    let policy_naming = |hostname_len: usize| HashMap::from([("h".repeat(hostname_len), vec![])]);
    let docs = &net.coord.docs;

    docs.publish_firewall_policy(vec![], policy_naming(200 * 1024))
        .await
        .unwrap();
    let published = docs.read_suggested_policy().await.unwrap().unwrap();
    assert!(
        docs.publish_firewall_policy(vec![], policy_naming(OVERSIZED))
            .await
            .is_err(),
        "an oversized firewall policy was published"
    );
    let current = docs.read_suggested_policy().await.unwrap().unwrap();
    assert_eq!(current.sig, published.sig);

    let mut carol = member_at(&net.genesis, "carol", 3);
    carol.tags = vec!["x".repeat(OVERSIZED)];
    assert!(
        docs.admit_peer(&carol).await.is_err(),
        "an oversized member record was published"
    );
    assert!(!member_ids(&net.coord).contains(&carol.endpoint_id));
}

/// Lines logged at WARN or above on this thread, which is where a
/// `#[tokio::test]` runs the membership tasks.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<u8>>>);

impl Warnings {
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn mentioning(&self, text: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_string)
            .collect()
    }
}

impl std::io::Write for Warnings {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Leaves `hash` complete in the blob store's database without its data, as a
/// power loss can. Only content above 16 KiB has a data file.
async fn damage_blob(node: &NodeFixture, hash: iroh_blobs::Hash) {
    let idle = || async {
        tokio::time::timeout(Duration::from_secs(30), node.blobs.wait_idle())
            .await
            .expect("the blob store stays busy")
            .unwrap();
    };
    // While something reads a blob, the store keeps its file open, and on
    // Windows mapped. Once idle, it opens the file again for the next reader.
    idle().await;
    let data = node
        .paths
        .blobs_dir()
        .join(format!("data/{}.data", hash.to_hex()));
    // Windows does not shorten a file that anyone still has mapped, but lets it
    // be renamed.
    std::fs::rename(&data, data.with_extension("whole")).unwrap();
    std::fs::File::create_new(data).unwrap();
    // The node may have begun to read the whole file just before.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while node.blobs.get_bytes(hash).await.is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the blob is still whole"
        );
        idle().await;
    }
}

/// One member's 20 KiB of junk under every kind of key, damaged once stored.
async fn write_damaged_junk(net: &SharedDocument) {
    let mut junk = None;
    for key in [
        "meta/genesis".to_string(),
        "meta/epoch".to_string(),
        "config/relays".to_string(),
        "policy/v1/bundle".to_string(),
        "revocations/x".to_string(),
        format!("revocations/{}", net.alice.endpoint_id),
        "peers/x/record".to_string(),
        format!("peers/{}/record", net.alice.endpoint_id),
        format!("peers/{}/metadata", net.alice.endpoint_id),
    ] {
        let hash = net
            .doc
            .set_bytes(net.member_author, key, vec![b'x'; 20 * 1024])
            .await
            .unwrap();
        junk = Some(hash);
    }
    let junk = junk.unwrap();
    damage_blob(&net.coord, junk).await;
    assert!(net.coord.blobs.get_bytes(junk).await.is_err());
}

#[tokio::test]
async fn damaged_junk_does_not_stop_a_rebuild() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    write_damaged_junk(&net).await;

    let docs = &net.coord.docs;
    docs.rebuild_from_doc()
        .await
        .expect("a damaged entry must not stop the rebuild");
    assert_eq!(member_ids(&net.coord), before);
    assert!(docs.revoked_snapshot().is_empty());
    assert!(docs.read_suggested_policy().await.unwrap().is_none());
}

#[tokio::test]
async fn damaged_junk_does_not_stop_a_node_from_starting() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    write_damaged_junk(&net).await;

    let restarted = net.restart(|_| {}).await;

    assert_eq!(member_ids(&restarted), before);
    restarted.shutdown().await;
}

#[tokio::test]
async fn members_survive_a_saved_epoch_ahead_of_the_document() {
    let net = SharedDocument::new().await;
    net.coord
        .docs
        .kick_peer(&net.bob.endpoint_id)
        .await
        .unwrap();
    net.coord.docs.rebuild_from_doc().await.unwrap();
    let before = member_ids(&net.coord);
    assert_eq!(before.len(), 2);

    // A node saves the epoch of its own re-issued record, which a removal
    // writes before the epoch itself.
    let restarted = net.restart(|state| state.network_epoch = 2).await;

    assert_eq!(member_ids(&restarted), before);
    assert_eq!(restarted.docs.network_epoch(), 1);
    restarted.shutdown().await;
}

#[tokio::test]
async fn damaged_genuine_entries_keep_what_the_node_knew() {
    let net = SharedDocument::new().await;
    // Spaces after the JSON push genuine content into a data file.
    let padded = |mut json: Vec<u8>| {
        json.resize(json.len() + 20 * 1024, b' ');
        json
    };
    let at_epoch_1 = |entry: &MembershipEntry| {
        let (mut grant, mut record) = sign_self_record(
            &net.coord_sk,
            net.genesis.network_id,
            &entry.endpoint_id,
            &entry.hostname,
            entry.ipv4,
            false,
            &hex::encode([0x5Au8; 32]),
        );
        grant.network_epoch = 1;
        record.grant = sign_grant(&net.coord_sk, grant).unwrap();
        let record = sign_member_record(&net.coord_sk, record).unwrap();
        serde_json::to_vec(&record).unwrap()
    };
    let carol = member_at(&net.genesis, "carol", 3);
    let dave = member_at(&net.genesis, "dave", 4);
    let epoch = EpochRecord {
        network_epoch: 1,
        sig: String::new(),
    };
    let epoch = sign_epoch(&net.coord_sk, epoch).unwrap();
    let removal = Revocation {
        endpoint_id: dave.endpoint_id.clone(),
        network_epoch: 1,
        reason: "kicked".into(),
        sig: String::new(),
    };
    let removal = sign_revocation(&net.coord_sk, removal).unwrap();
    let write = async |key: String, content: Vec<u8>| {
        net.doc
            .set_bytes(net.member_author, key, content)
            .await
            .unwrap()
    };
    let dave_record = format!("peers/{}/record", dave.endpoint_id);
    write(dave_record, at_epoch_1(&dave)).await;
    let large = [
        write(
            "meta/epoch".into(),
            padded(serde_json::to_vec(&epoch).unwrap()),
        )
        .await,
        write(
            format!("revocations/{}", dave.endpoint_id),
            padded(serde_json::to_vec(&removal).unwrap()),
        )
        .await,
        write(
            format!("peers/{}/record", carol.endpoint_id),
            padded(at_epoch_1(&carol)),
        )
        .await,
    ];
    // Only carol is current: the other records are from epoch 0 or revoked.
    let assert_known = || {
        assert_eq!(
            member_ids(&net.coord),
            std::slice::from_ref(&carol.endpoint_id)
        );
        assert_eq!(
            net.coord.docs.revoked_snapshot(),
            HashSet::from([dave.endpoint_id.clone()])
        );
        assert_eq!(net.coord.docs.network_epoch(), 1);
    };
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_known();

    for hash in large {
        damage_blob(&net.coord, hash).await;
        assert!(net.coord.blobs.get_bytes(hash).await.is_err());
    }
    for _ in 0..2 {
        net.coord
            .docs
            .rebuild_from_doc()
            .await
            .expect("a damaged entry must not stop the rebuild");
        assert_known();
    }
}

#[tokio::test]
async fn rejected_relay_configs_are_logged() {
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    let net = SharedDocument::new().await;
    let (other_sk, _) = generate_coordinator_keypair();
    let forged = sign_relay_config(
        &other_sk,
        net.genesis.network_id,
        9,
        EffectiveRelayPolicy::Disabled,
    )
    .unwrap();
    let (_, second_author) = open_as_member(&net.coord).await;
    for (author, content) in [
        (net.member_author, b"garbage".to_vec()),
        (second_author, serde_json::to_vec(&forged).unwrap()),
    ] {
        net.doc
            .set_bytes(author, "config/relays", content)
            .await
            .unwrap();
    }

    net.coord.docs.rebuild_from_doc().await.unwrap();

    assert!(net.coord.docs.relay_config().is_none());
    let logged = warnings.mentioning("key=config/relays");
    for reason in ["content does not parse", "relay config signature"] {
        assert!(
            logged.iter().any(|line| line.contains(reason)),
            "no {reason:?} in {logged:?}"
        );
    }
}

#[tokio::test]
async fn records_left_behind_by_a_removal_do_not_crowd_out_hostile_entries() {
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    let net = SharedDocument::new().await;
    // As a joiner does, which leaves an epoch 0 record after any removal.
    let own_record = format!("peers/{}/record", net.alice.endpoint_id);
    copy_entry(&net.doc, net.member_author, &own_record, &own_record).await;
    net.coord
        .docs
        .kick_peer(&net.bob.endpoint_id)
        .await
        .unwrap();
    for _ in 0..12 {
        net.coord.docs.rebuild_from_doc().await.unwrap();
    }
    net.doc
        .set_bytes(net.member_author, "revocations/x", "garbage")
        .await
        .unwrap();

    net.coord.docs.rebuild_from_doc().await.unwrap();

    assert_eq!(warnings.mentioning(&own_record), Vec::<String>::new());
    assert!(!warnings.mentioning("key=revocations/x").is_empty());
}

/// The content of every record written by the coordinator.
async fn signed_records(net: &SharedDocument) -> Vec<iroh_blobs::Hash> {
    let docs = net.coord.docs.docs_protocol();
    let author = docs.author_default().await.unwrap();
    let entries = net
        .doc
        .get_many(Query::author(author).key_prefix("peers/"))
        .await
        .unwrap();
    entries
        .map(|entry| entry.unwrap().content_hash())
        .collect()
        .await
}

#[tokio::test]
async fn an_admission_during_a_removal_is_valid_after_it() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let carol = member_at(&net.genesis, "carol", 3);

    // Stopped once it has chosen whom to sign a new record for.
    let before = signed_records(&net).await;
    let mut removal = pin!(docs.kick_peer(&net.alice.endpoint_id));
    while signed_records(&net).await == before {
        assert!(poll!(&mut removal).is_pending());
    }
    assert_eq!(docs.network_epoch(), 0);
    let mut admission = pin!(docs.publish_admission(carol.clone()));
    assert!(poll!(&mut admission).is_pending());
    let (removed, admission) = tokio::join!(removal, admission);
    removed.unwrap();
    let admission = admission.unwrap();

    docs.rebuild_from_doc().await.unwrap();
    assert_eq!(docs.network_epoch(), 1);
    assert!(member_ids(&net.coord).contains(&carol.endpoint_id));
    assert_eq!(admission.network_grant.network_epoch, 1);
}

#[tokio::test]
async fn an_admission_does_not_bring_back_someone_removed() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    docs.kick_peer(&net.alice.endpoint_id).await.unwrap();

    // As one decided on before the removal would.
    let admitted = docs.publish_admission(net.alice.clone()).await;

    assert!(!member_ids(&net.coord).contains(&net.alice.endpoint_id));
    assert!(admitted.is_err(), "a removed endpoint was given a grant");
}

/// The coordinator's own document author, which signed records are filed under.
struct CoordinatorAuthor<'a> {
    net: &'a SharedDocument,
    author: AuthorId,
}

impl<'a> CoordinatorAuthor<'a> {
    async fn new(net: &'a SharedDocument) -> Self {
        let docs = net.coord.docs.docs_protocol();
        let author = docs.author_default().await.unwrap();
        Self { net, author }
    }

    async fn write(&self, key: String, content: &impl serde::Serialize) {
        let content = serde_json::to_vec(content).unwrap();
        self.net
            .doc
            .set_bytes(self.author, key, content)
            .await
            .unwrap();
    }

    async fn write_revocation(&self, endpoint_id: &str, network_epoch: u64) {
        let revocation = Revocation {
            endpoint_id: endpoint_id.into(),
            network_epoch,
            reason: "kicked".into(),
            sig: String::new(),
        };
        let revocation = sign_revocation(&self.net.coord_sk, revocation).unwrap();
        self.write(format!("revocations/{endpoint_id}"), &revocation)
            .await;
    }

    async fn write_epoch(&self, network_epoch: u64) {
        let epoch = EpochRecord {
            network_epoch,
            sig: String::new(),
        };
        let epoch = sign_epoch(&self.net.coord_sk, epoch).unwrap();
        self.write("meta/epoch".into(), &epoch).await;
    }

    async fn reissue_record(&self, endpoint_id: &str, network_epoch: u64) {
        let sk = &self.net.coord_sk;
        let mut record = signed_record(&self.net.coord, endpoint_id).await;
        record.sequence += 1;
        record.grant.network_epoch = network_epoch;
        record.grant = sign_grant(sk, record.grant).unwrap();
        let record = sign_member_record(sk, record).unwrap();
        self.write(format!("peers/{endpoint_id}/record"), &record)
            .await;
    }

    /// What v0.10.5 left once bob was removed while `victim` was falsely
    /// revoked: everyone but the victim holds a record at the new epoch.
    async fn remove_bob_leaving_behind(&self, victim: &str) {
        let bob = &self.net.bob.endpoint_id;
        let members = member_ids(&self.net.coord);
        self.write_revocation(bob, 1).await;
        for survivor in &members {
            if survivor != victim && survivor != bob {
                self.reissue_record(survivor, 1).await;
            }
        }
        self.write_epoch(1).await;
    }
}

/// The entry the coordinator filed the record of `endpoint_id` under.
async fn signed_record_entry(coord: &NodeFixture, endpoint_id: &str) -> iroh_docs::sync::Entry {
    let docs = coord.docs.docs_protocol();
    let doc = docs.open(coord.docs.namespace_id()).await.unwrap().unwrap();
    let author = docs.author_default().await.unwrap();
    doc.get_one(Query::author(author).key_exact(format!("peers/{endpoint_id}/record")))
        .await
        .unwrap()
        .expect("a record signed by the coordinator")
}

async fn signed_record(coord: &NodeFixture, endpoint_id: &str) -> SignedMemberRecord {
    let entry = signed_record_entry(coord, endpoint_id).await;
    let content = coord.blobs.get_bytes(entry.content_hash()).await.unwrap();
    serde_json::from_slice(&content).unwrap()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test]
async fn a_member_left_behind_by_a_removal_is_a_member_again_after_a_restart() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let alice = net.alice.clone();
    let bob = net.bob.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice.endpoint_id).await;
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(
        member_ids(&net.coord),
        std::slice::from_ref(&net.coord.self_id)
    );

    let restarted = net.restart_answered_by(&alice_node).await;

    assert_eq!(
        member_ids(&restarted),
        sorted(vec![restarted.self_id.clone(), alice.endpoint_id.clone()])
    );
    let repaired = signed_record(&restarted, &alice.endpoint_id).await;
    assert_eq!(repaired.grant.network_epoch, 1);
    assert_eq!(
        (repaired.ipv4, repaired.hostname),
        (alice.ipv4, alice.hostname)
    );
    assert_eq!(restarted.docs.revoked_snapshot(), HashSet::from([bob]));
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn a_coordinator_left_behind_by_a_removal_is_a_member_again_after_a_restart() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let coordinator = net.coord.self_id.clone();
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&coordinator).await;
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&net.coord), std::slice::from_ref(&alice));

    let restarted = net.restart_answered_by(&alice_node).await;

    assert_eq!(member_ids(&restarted), sorted(vec![coordinator, alice]));
    assert_eq!(restarted.docs.current_grant().unwrap().network_epoch, 1);
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

/// Everyone refuses the grant that it saved, and has nothing new for it.
async fn a_coordinator_left_behind_by_a_removal_catches_up_by_itself() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let alice = net.start_alice().await;
    wait_until("every member at alice", || member_ids(&alice).len() == 3).await;
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&net.coord.self_id).await;
    wait_while_syncing(
        "the removal at alice",
        &[(&alice, &net.coord)],
        async || alice.docs.network_epoch() == 1,
    )
    .await;

    let mut stopped = net.coord.stop().await;
    stopped.catch_up_limit = NEVER;
    let coord_sk = Some(net.coord_sk);
    let coord = stopped
        .start_on(&net.disco, Transport::Authenticated, coord_sk, |_| {})
        .await;

    wait_until("the end of catching up", || coord.docs.has_caught_up()).await;
    let expected = sorted(vec![coord.self_id.clone(), alice.self_id.clone()]);
    for node in [&coord, &alice] {
        wait_until("both members", || member_ids(node) == expected).await;
    }
    alice.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test]
async fn someone_removed_stays_removed_after_a_restart() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let alice = net.alice.endpoint_id.clone();
    let bob = net.bob.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    let old_record = format!("peers/{bob}/record");
    copy_entry(&net.doc, net.member_author, &old_record, &old_record).await;

    let restarted = net.restart_answered_by(&alice_node).await;

    assert!(!member_ids(&restarted).contains(&bob));
    let record = signed_record(&restarted, &bob).await;
    assert_eq!(record.grant.network_epoch, 0, "bob was given a new grant");
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

/// As typed by someone who copies the shortened id that the CLI shows.
fn start_of(endpoint_id: &str) -> String {
    endpoint_id[..6].into()
}

/// The other spelling of an endpoint id that iroh accepts.
fn in_base32(endpoint_id: &str) -> String {
    let bits: String = hex::decode(endpoint_id)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:08b}"))
        .collect();
    let digit = |bits: &[u8]| {
        let value = u8::from_str_radix(std::str::from_utf8(bits).unwrap(), 2).unwrap();
        char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from(value << (5 - bits.len()))])
    };
    bits.as_bytes().chunks(5).map(digit).collect()
}

/// Every entry the coordinator filed, whatever its key.
async fn written_by_coordinator(coord: &NodeFixture) -> Vec<(Vec<u8>, u64)> {
    let docs = coord.docs.docs_protocol();
    let doc = docs.open(coord.docs.namespace_id()).await.unwrap().unwrap();
    let author = docs.author_default().await.unwrap();
    let entries = doc.get_many(Query::author(author)).await.unwrap();
    entries
        .map(|entry| entry.unwrap())
        .map(|entry| (entry.key().to_vec(), entry.timestamp()))
        .collect()
        .await
}

#[tokio::test]
async fn a_removal_by_part_of_an_id_does_not_bring_back_someone_removed() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let bob = net.bob.endpoint_id.clone();
    net.coord.docs.kick_peer(&bob).await.unwrap();
    // Its answer is the subject of another test.
    let _ = net.coord.docs.kick_peer(&start_of(&bob)).await;

    let restarted = net.restart_answered_by(&alice_node).await;

    assert!(!member_ids(&restarted).contains(&bob));
    assert!(restarted.docs.revoked_snapshot().contains(&bob));
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn a_document_with_a_removal_by_part_of_an_id_does_not_bring_back_someone_removed() {
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let bob = net.bob.endpoint_id.clone();
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    net.coord.docs.kick_peer(&bob).await.unwrap();
    // What v0.10.5 wrote for it. Filing it deletes the revocation of bob.
    author.write_revocation(&start_of(&bob), 2).await;
    author.reissue_record(&net.coord.self_id, 2).await;
    author.write_epoch(2).await;

    let restarted = net.restart_answered_by(&alice_node).await;

    assert!(!member_ids(&restarted).contains(&bob));
    let record = signed_record(&restarted, &bob).await;
    assert_eq!(record.grant.network_epoch, 0, "bob was given a new grant");
    assert!(!warnings.mentioning(&bob).is_empty());
    // Left behind as well, but nothing suggests that she was removed.
    assert!(member_ids(&restarted).contains(&alice));
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn a_removal_needs_full_endpoint_ids() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let before = written_by_coordinator(&net.coord).await;
    for target in ["bob", "", &start_of(&net.bob.endpoint_id)] {
        let kicked = docs
            .kick_peers(&[net.alice.endpoint_id.clone(), target.into()])
            .await;
        let error = kicked.expect_err("the coordinator claimed to have removed someone");
        assert!(error.to_string().contains("full endpoint id"), "{error}");
    }
    assert_eq!(written_by_coordinator(&net.coord).await, before);
    assert_eq!(docs.network_epoch(), 0);

    // The same endpoint, however its id is written.
    docs.kick_peer(&in_base32(&net.bob.endpoint_id))
        .await
        .unwrap();
    assert_eq!(
        docs.revoked_snapshot(),
        HashSet::from([net.bob.endpoint_id.clone()])
    );
}

#[tokio::test]
async fn an_invalid_queued_removal_does_not_hold_up_the_others() {
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let queue = net.coord.paths.pending_kick_file(net.genesis.network_id);
    let queued = ["laptop", &net.bob.endpoint_id];
    std::fs::write(&queue, serde_json::to_vec(&queued).unwrap()).unwrap();

    docs.apply_pending_kicks().await.unwrap();

    assert!(!queue.exists());
    assert_eq!(
        docs.revoked_snapshot(),
        HashSet::from([net.bob.endpoint_id.clone()])
    );
    assert!(!warnings.mentioning("laptop").is_empty());
}

#[tokio::test]
async fn only_a_full_endpoint_id_is_queued_for_removal() {
    let net = SharedDocument::new().await;
    let network_id = net.genesis.network_id;
    let paths = &net.coord.paths;
    let queue = paths.pending_kick_file(network_id);

    assert!(queue_kick(paths, network_id, "bob").is_err());
    assert!(!queue.exists());

    let bob = &net.bob.endpoint_id;
    for id in [bob.clone(), in_base32(bob)] {
        queue_kick(paths, network_id, &id).unwrap();
    }
    let queued: Vec<String> = serde_json::from_slice(&std::fs::read(queue).unwrap()).unwrap();
    assert_eq!(&queued, std::slice::from_ref(bob));
}

#[tokio::test]
async fn a_queued_removal_of_someone_left_behind_still_takes_effect() {
    let net = SharedDocument::new().await;
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    let queue = net.coord.paths.pending_kick_file(net.genesis.network_id);
    std::fs::write(queue, serde_json::to_vec(&[&alice]).unwrap()).unwrap();

    let restarted = net.restart(|_| {}).await;

    assert_eq!(
        member_ids(&restarted),
        std::slice::from_ref(&restarted.self_id)
    );
    assert!(restarted.docs.revoked_snapshot().contains(&alice));
    restarted.shutdown().await;
}

/// Stops the coordinator after its own record reached the new epoch and
/// before the new epoch was published.
async fn interrupt_removal_of_bob(net: &SharedDocument) {
    let author = CoordinatorAuthor::new(net).await;
    author.write_revocation(&net.bob.endpoint_id, 1).await;
    author.reissue_record(&net.coord.self_id, 1).await;
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(net.coord.docs.current_grant().unwrap().network_epoch, 1);
}

async fn assert_removal_of_bob_was_finished(coord: &NodeFixture, alice: &str, bob: &str) {
    assert_eq!(
        member_ids(coord),
        sorted(vec![coord.self_id.clone(), alice.into()])
    );
    assert!(coord.docs.revoked_snapshot().contains(bob));
    assert_eq!(coord.docs.network_epoch(), 1);
    for member in [&coord.self_id, alice] {
        let record = signed_record(coord, member).await;
        assert_eq!(record.grant.network_epoch, 1);
    }
}

#[tokio::test]
async fn an_interrupted_removal_is_finished_after_a_restart() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let (alice, bob) = (net.alice.endpoint_id.clone(), net.bob.endpoint_id.clone());
    interrupt_removal_of_bob(&net).await;

    let restarted = net.restart_answered_by(&alice_node).await;

    assert_removal_of_bob_was_finished(&restarted, &alice, &bob).await;
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn an_interrupted_removal_is_finished_whatever_a_member_filed_as_the_epoch() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let (alice, bob) = (net.alice.endpoint_id.clone(), net.bob.endpoint_id.clone());
    interrupt_removal_of_bob(&net).await;
    announce_without_content(&net.doc, net.member_author, "meta/epoch".into()).await;

    let restarted = net.restart_answered_despite_junk(&alice_node).await;

    assert_removal_of_bob_was_finished(&restarted, &alice, &bob).await;
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn nobody_is_repaired_while_a_revocation_by_the_coordinator_is_unread() {
    let net = SharedDocument::new().await;
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    let key = format!("revocations/{alice}");
    announce_without_content(&net.doc, author.author, key).await;

    let restarted = net.restart_answered_despite_junk(&dave).await;

    assert!(!member_ids(&restarted).contains(&alice));
    let record = signed_record(&restarted, &alice).await;
    assert_eq!(record.grant.network_epoch, 0, "alice was given a new grant");
    restarted.shutdown().await;
    dave.shutdown().await;
}

#[tokio::test]
async fn an_unread_revocation_filed_by_a_member_does_not_prevent_a_repair() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    let key = format!("revocations/{alice}");
    announce_without_content(&net.doc, net.member_author, key).await;

    let restarted = net.restart_answered_despite_junk(&alice_node).await;

    assert!(member_ids(&restarted).contains(&alice));
    restarted.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn a_second_start_signs_nothing_new() {
    let net = SharedDocument::new().await;
    let alice_node = net.start_alice().await;
    let (disco, coord_sk) = (net.disco.clone(), net.coord_sk.clone());
    let alice = net.alice.endpoint_id.clone();
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    let first = net.restart_answered_by(&alice_node).await;
    assert!(member_ids(&first).contains(&alice));
    let after_first = written_by_coordinator(&first).await;

    let second = first
        .restart_on(&disco, Transport::Open, Some(coord_sk), |_| {})
        .await;
    catch_up(&second, &alice_node).await;

    assert_eq!(written_by_coordinator(&second).await, after_first);
    assert!(member_ids(&second).contains(&alice));
    second.shutdown().await;
    alice_node.shutdown().await;
}

async fn a_restarted_coordinator_delivers_a_repair_and_then_a_removal() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let alice = net.alice.endpoint_id.clone();
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    wait_until("every member at dave", || member_ids(&dave).len() == 4).await;
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    wait_while_syncing(
        "bob's removal at dave",
        &[(&dave, &net.coord)],
        async || member_ids(&dave).len() == 2,
    )
    .await;

    let disco = net.disco.clone();
    let coord = net.restart_reaching(&disco).await;

    wait_until("the repaired record of alice at dave", || {
        member_ids(&dave).contains(&alice)
    })
    .await;
    coord.docs.kick_peer(&alice).await.unwrap();
    wait_until("alice's removal at dave", || {
        dave.docs.revoked_snapshot().contains(&alice) && !member_ids(&dave).contains(&alice)
    })
    .await;
    dave.shutdown().await;
    coord.shutdown().await;
}

async fn a_removal_reaches_a_member_once_the_restarted_coordinator_can() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let alice = net.alice.endpoint_id.clone();
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    wait_until("every member at dave", || member_ids(&dave).len() == 4).await;

    // Neither can find the other's new address.
    let disco = MemoryLookup::new();
    let coord = net.restart_reaching(&disco).await;
    coord.docs.kick_peer(&alice).await.unwrap();
    // Not needed to pass: it lets the first attempts fail.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(member_ids(&dave).contains(&alice));

    disco.add_endpoint_info(dave.endpoint.addr());
    wait_until("alice's removal at dave", || {
        dave.docs.revoked_snapshot().contains(&alice) && !member_ids(&dave).contains(&alice)
    })
    .await;
    dave.shutdown().await;
    coord.shutdown().await;
}

/// Whether `node` holds these entries, with or without their content.
async fn holds_entries(node: &NodeFixture, entries: &[(String, iroh_blobs::Hash)]) -> bool {
    let docs = node.docs.docs_protocol();
    let doc = docs.open(node.docs.namespace_id()).await.unwrap().unwrap();
    for (key, content) in entries {
        let entry = doc.get_one(Query::all().key_exact(key)).await.unwrap();
        if entry.is_none_or(|entry| entry.content_hash() != *content) {
            return false;
        }
    }
    true
}

async fn a_removal_takes_effect_where_the_removed_person_withheld_its_content() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let mallory = member_at(&net.genesis, "mallory", 3);
    let mallory = net
        .start_member_over(Transport::WithholdingContent, mallory)
        .await;
    let dave = net.start_member(member_at(&net.genesis, "dave", 4)).await;
    for node in [&mallory, &dave] {
        wait_while_syncing("every member", &[(node, &net.coord)], async || {
            member_ids(node).len() == 5
        })
        .await;
    }

    // Dave is away while mallory is removed, and meets her first. She got the
    // entries before the coordinator stopped answering her.
    let dave = dave.stop().await;
    let coord_sk = net.coord_sk.clone();
    let start_coordinator = async |coord: StoppedNode, disco: &MemoryLookup, transport| {
        coord
            .start_on(disco, transport, Some(coord_sk.clone()), |_| {})
            .await
    };
    let coord = net.coord.stop().await;
    let coord = start_coordinator(coord, &net.disco, Transport::OpenWithAuthServer).await;
    catch_up(&coord, &mallory).await;
    coord.docs.kick_peer(&mallory.self_id).await.unwrap();
    let mut signed = Vec::new();
    for key in [
        "meta/epoch".to_string(),
        format!("revocations/{}", mallory.self_id),
    ] {
        let content = signed_by_coordinator(&coord, &key).await;
        signed.push((key, content));
    }
    wait_while_syncing(
        "the removal at mallory",
        &[(&mallory, &coord)],
        async || holds_entries(&mallory, &signed).await,
    )
    .await;
    let coord = coord.stop().await;
    let disco = MemoryLookup::new();
    disco.add_endpoint_info(mallory.endpoint.addr());
    let dave = dave
        .start_on(&disco, Transport::Authenticated, None, |_| {})
        .await;
    wait_while_syncing("the entries at dave", &[(&dave, &mallory)], async || {
        holds_entries(&dave, &signed).await
    })
    .await;
    for (key, content) in &signed {
        assert!(!dave.blobs.has(*content).await.unwrap(), "{key} was given");
    }
    assert!(member_ids(&dave).contains(&mallory.self_id));

    let coord = start_coordinator(coord, &disco, Transport::Authenticated).await;

    wait_until("mallory's removal at dave", || {
        dave.docs.revoked_snapshot().contains(&mallory.self_id)
            && dave.docs.network_epoch() == 1
            && !member_ids(&dave).contains(&mallory.self_id)
    })
    .await;
    wait_until("the remaining members at dave", || {
        member_ids(&dave).len() == 4
    })
    .await;
    for node in [mallory, dave, coord] {
        node.shutdown().await;
    }
}

/// The content of the coordinator's own entry for `key`.
async fn signed_by_coordinator(coord: &NodeFixture, key: &str) -> iroh_blobs::Hash {
    let docs = coord.docs.docs_protocol();
    let doc = docs.open(coord.docs.namespace_id()).await.unwrap().unwrap();
    let own = Query::author(docs.author_default().await.unwrap()).key_exact(key);
    let entry = doc.get_one(own).await.unwrap();
    entry.expect("an entry of the coordinator").content_hash()
}

async fn a_revocation_the_coordinator_cannot_read_is_fetched_and_no_longer_blocks_a_repair() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let (alice, bob) = (net.alice.endpoint_id.clone(), net.bob.endpoint_id.clone());
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    wait_until("every member at dave", || member_ids(&dave).len() == 4).await;
    let author = CoordinatorAuthor::new(&net).await;
    author.remove_bob_leaving_behind(&alice).await;
    // Only dave has the content of the revocation that counts.
    let revocation = Revocation {
        endpoint_id: bob.clone(),
        network_epoch: 1,
        reason: "kicked, as only dave can tell".into(),
        sig: String::new(),
    };
    let revocation = sign_revocation(&net.coord_sk, revocation).unwrap();
    let content = serde_json::to_vec(&revocation).unwrap();
    let len = content.len() as u64;
    let hash = dave.blobs.add_bytes(content).await.unwrap().hash;
    let key = format!("revocations/{bob}");
    net.doc
        .set_hash(author.author, key, hash, len)
        .await
        .unwrap();
    let (disco, coord_sk) = (net.disco.clone(), net.coord_sk.clone());

    let coord = net.restart_reaching(&disco).await;
    let fetched = async {
        while !coord.blobs.has(hash).await.unwrap() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(90), fetched)
        .await
        .expect("bob's revocation never reached the coordinator");
    let coord = coord
        .restart_on(&disco, Transport::Authenticated, Some(coord_sk), |_| {})
        .await;
    catch_up(&coord, &dave).await;

    let members = member_ids(&coord);
    assert!(members.contains(&alice));
    assert!(!members.contains(&bob));
    dave.shutdown().await;
    coord.shutdown().await;
}

async fn a_coordinator_restored_from_a_backup_catches_up_with_its_members() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let bob = net.bob.endpoint_id.clone();
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    wait_until("every member at dave", || member_ids(&dave).len() == 4).await;
    let (disco, coord_sk) = (net.disco.clone(), net.coord_sk.clone());
    let start = async |node: StoppedNode, disco: &MemoryLookup| {
        node.start_on(
            disco,
            Transport::Authenticated,
            Some(coord_sk.clone()),
            |_| {},
        )
        .await
    };
    let coord = net.coord.stop().await;
    let backup = coord.copy();
    let coord = start(coord, &disco).await;
    coord.docs.kick_peer(&bob).await.unwrap();
    wait_until("bob's removal at dave", || {
        dave.docs.network_epoch() == 1 && dave.docs.revoked_snapshot().contains(&bob)
    })
    .await;
    coord.shutdown().await;

    // Out of reach at first, because iroh-docs dials those it remembers once.
    let disco = MemoryLookup::new();
    let restored = start(backup, &disco).await;
    assert!(member_ids(&restored).contains(&bob));
    // Not needed to pass: it lets the first attempts fail.
    tokio::time::sleep(Duration::from_secs(1)).await;
    disco.add_endpoint_info(dave.endpoint.addr());

    wait_until("bob's removal at the restored coordinator", || {
        restored.docs.revoked_snapshot().contains(&bob) && !member_ids(&restored).contains(&bob)
    })
    .await;
    wait_until("the coordinator's own new grant", || {
        restored.docs.current_grant().unwrap().network_epoch == 1
    })
    .await;
    dave.shutdown().await;
    restored.shutdown().await;
}

async fn someone_removed_cannot_sync_with_the_coordinator() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let mallory = net
        .start_member(member_at(&net.genesis, "mallory", 3))
        .await;
    wait_until("every member at mallory", || {
        member_ids(&mallory).len() == 4
    })
    .await;
    net.coord.docs.kick_peer(&mallory.self_id).await.unwrap();
    let disco = net.disco.clone();
    let coord = net.restart_reaching(&disco).await;

    let (doc, _) = open_as_member(&mallory).await;
    let mut events = doc.subscribe().await.unwrap();
    let asked = std::time::SystemTime::now();
    doc.start_sync(vec![coord.endpoint.id().into()])
        .await
        .unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let LiveEvent::SyncFinished(sync) = events.next().await.unwrap().unwrap()
                && sync.peer == coord.endpoint.id()
                && sync.started >= asked
            {
                return sync.result;
            }
        }
    });

    let answer = answer.await.expect("an answer from the coordinator");
    assert!(answer.is_err(), "synced with someone removed: {answer:?}");
    mallory.shutdown().await;
    coord.shutdown().await;
}

async fn a_coordinator_reaches_a_member_left_out_by_a_clash_and_again_after_a_restart() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let alice = net.alice.endpoint_id.clone();
    let second = net.start_node_on_bobs_address().await;

    // An address nobody else remembers.
    let disco = MemoryLookup::new();
    disco.add_endpoint_info(second.endpoint.addr());
    let coord = net.restart_reaching(&disco).await;
    coord.docs.kick_peer(&alice).await.unwrap();

    wait_until("alice's removal at the member left out", || {
        second.docs.revoked_snapshot().contains(&alice)
            && second.docs.current_grant().unwrap().network_epoch == 1
    })
    .await;
    second.shutdown().await;
    coord.shutdown().await;
}

/// It was let in again while its copy of the document had only its old record,
/// and the coordinator went away before the new one spread.
#[tokio::test]
async fn a_member_let_in_again_does_not_need_the_coordinator_to_have_its_new_address() {
    let net = SharedDocument::new().await;
    let second = net.start_node_on_bobs_address().await;
    let id = second.self_id.clone();
    let second = second.stop().await;
    let mut entry = member_at(&net.genesis, "second", 3);
    entry.endpoint_id = id.clone();
    let admission = net.coord.docs.publish_admission(entry).await.unwrap();
    let state = joined_state(
        &net.coord.self_id,
        &net.genesis.coordinator_verifying_key,
        "second",
        &admission,
    );
    net.coord.shutdown().await;

    let second = second
        .start_on(&MemoryLookup::new(), Transport::Open, None, |saved| {
            *saved = state;
        })
        .await;

    let members = second.docs.snapshot_members();
    let own = members.iter().find(|member| member.endpoint_id == id);
    assert_eq!(own.map(|member| member.ipv4), Some(admission.ipv4));
    second.shutdown().await;
}

/// What a node holds between learning of an entry and downloading its content.
async fn announce_without_content(doc: &Doc, author: AuthorId, key: String) {
    let hash = iroh_blobs::Hash::new(format!("not arrived: {key}"));
    doc.set_hash(author, key, hash, 100).await.unwrap();
}

#[tokio::test]
async fn a_member_stays_while_its_new_record_is_on_its_way() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    admit_on_bobs_address(&net).await;
    docs.rebuild_from_doc().await.unwrap();
    let before = member_ids(&net.coord);
    assert!(before.contains(&net.bob.endpoint_id));

    let coordinator_author = docs.docs_protocol().author_default().await.unwrap();
    for member in [&net.alice, &net.bob] {
        let key = format!("peers/{}/record", member.endpoint_id);
        announce_without_content(&net.doc, coordinator_author, key).await;
    }
    docs.rebuild_from_doc().await.unwrap();

    // Without bob, the one left out would hold his address instead.
    assert_eq!(member_ids(&net.coord), before);
}

#[tokio::test]
async fn someone_removed_is_not_kept_while_a_record_is_on_its_way() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    docs.kick_peer(&net.alice.endpoint_id).await.unwrap();
    let key = format!("peers/{}/record", net.alice.endpoint_id);
    announce_without_content(&net.doc, net.member_author, key).await;
    let key = format!("revocations/{}", net.alice.endpoint_id);
    let coordinator_author = docs.docs_protocol().author_default().await.unwrap();
    announce_without_content(&net.doc, coordinator_author, key).await;

    docs.rebuild_from_doc().await.unwrap();

    assert!(!member_ids(&net.coord).contains(&net.alice.endpoint_id));
    assert!(docs.revoked_snapshot().contains(&net.alice.endpoint_id));
}

/// A coordinator restored from a backup learns of a removal like this.
#[tokio::test]
async fn someone_whose_removal_the_coordinator_cannot_read_is_out() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let (alice, bob) = (&net.alice.endpoint_id, &net.bob.endpoint_id);
    let carol = member_at(&net.genesis, "carol", 3);
    docs.admit_peer(&carol).await.unwrap();
    let coordinator_author = docs.docs_protocol().author_default().await.unwrap();
    for (author, removed) in [(coordinator_author, bob), (net.member_author, alice)] {
        announce_without_content(&net.doc, author, format!("revocations/{removed}")).await;
    }

    docs.rebuild_from_doc().await.unwrap();

    let members = [&net.coord.self_id, alice, &carol.endpoint_id].map(Clone::clone);
    assert_eq!(member_ids(&net.coord), sorted(members.into()));
    let (auth, routes) = (AuthCache::new(), RoutingTable::new());
    let myself = SelfIdentity {
        endpoint_hex: net.coord.self_id.clone(),
        ip: docs.self_record().ipv4,
        tags: vec![],
        network: net.genesis.network_name.clone(),
    };
    let acl = AclEngine::new(myself, routes.clone(), PolicyBundle::default());
    // He authenticated before his removal was known.
    auth.insert(bob.clone(), net.genesis.network_id);
    docs.project_runtime(&auth, &routes, &acl, &PolicyBundle::default());
    assert!(auth.contains(alice) && !auth.contains(bob));
    assert!(routes.lookup_endpoint(alice).is_some());
    assert!(routes.lookup_endpoint(bob).is_none());
    let networks = [(net.genesis.network_id, docs.clone())].into();
    let server = build_auth_server_context(&networks);
    assert!((server.is_revoked)(net.genesis.network_id, bob));
    assert!(!(server.is_revoked)(net.genesis.network_id, alice));

    docs.kick_peer(&carol.endpoint_id).await.unwrap();
    let epoch_of = async |id: &str| signed_record(&net.coord, id).await.grant.network_epoch;
    assert_eq!(epoch_of(alice).await, 1);
    assert_eq!(epoch_of(bob).await, 0, "bob was given a new grant");
}

/// Only on the coordinator does filing one prove a removal.
#[tokio::test]
async fn a_revocation_that_a_member_filed_itself_removes_nobody() {
    let net = SharedDocument::new().await;
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    let alice = &net.alice.endpoint_id;
    wait_until("every member at dave", || member_ids(&dave).len() == 4).await;
    let docs = dave.docs.docs_protocol();
    let doc = docs.open(dave.docs.namespace_id()).await.unwrap().unwrap();
    let author = docs.author_default().await.unwrap();

    announce_without_content(&doc, author, format!("revocations/{alice}")).await;
    dave.docs.rebuild_from_doc().await.unwrap();

    assert!(member_ids(&dave).contains(alice));
    assert!(dave.docs.revoked_snapshot().is_empty());
    dave.shutdown().await;
}

async fn admit_on_bobs_address(net: &SharedDocument) -> String {
    let second = net.member_on_bobs_address();
    file_record(&net.coord, &net.coord_sk, &second).await;
    second.endpoint_id
}

#[tokio::test]
async fn two_members_on_one_address_leave_one() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    admit_on_bobs_address(&net).await;

    net.coord
        .docs
        .rebuild_from_doc()
        .await
        .expect("a duplicate address must not stop the rebuild");

    assert_eq!(member_ids(&net.coord), before);
}

#[tokio::test]
async fn a_node_starts_on_a_document_with_a_duplicate_address() {
    let net = SharedDocument::new().await;
    let before = member_ids(&net.coord);
    admit_on_bobs_address(&net).await;

    let restarted = net.restart(|_| {}).await;

    assert_eq!(member_ids(&restarted), before);
    restarted.shutdown().await;
}

#[tokio::test]
async fn an_address_clash_is_logged_once_with_both_endpoints() {
    let warnings = Warnings::default();
    let _guard = warnings.capture();
    let net = SharedDocument::new().await;
    let second = admit_on_bobs_address(&net).await;

    for _ in 0..3 {
        // Its result is the subject of other tests.
        let _ = net.coord.docs.rebuild_from_doc().await;
    }

    let logged = warnings.mentioning(&second);
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(logged[0].contains(&net.bob.endpoint_id), "{logged:?}");
    assert!(logged[0].contains(&net.bob.ipv4.to_string()), "{logged:?}");
}

async fn a_removal_after_an_address_clash_reaches_the_other_nodes() {
    let disco = MemoryLookup::new();
    let coord_id = AgentIdentity::generate();
    let (coord_sk, coord_vk) = generate_coordinator_keypair();
    let coord_vk_hex = hex::encode(coord_vk.to_bytes());
    let (genesis, coord_state) = coord_direct_state(
        &coord_id,
        &coord_sk,
        &coord_vk_hex,
        &hex::encode([0x44u8; 32]),
    );
    let coord = spawn_node(
        coord_id,
        &disco,
        coord_state,
        Some(coord_sk.clone()),
        Transport::Authenticated,
    )
    .await;
    let carol = member_at(&genesis, "carol", 1);
    coord.docs.admit_peer(&carol).await.unwrap();
    let mut nodes = Vec::new();
    for (hostname, offset) in [("alice", 2), ("second", 3)] {
        let identity = AgentIdentity::generate();
        let mut entry = member_at(&genesis, hostname, offset);
        entry.endpoint_id = identity.endpoint_id_hex();
        let admission = coord.docs.publish_admission(entry).await.unwrap();
        let state = joined_state(&coord.self_id, &coord_vk_hex, hostname, &admission);
        nodes.push(spawn_node(identity, &disco, state, None, Transport::Authenticated).await);
    }
    let [alice, second] = nodes.try_into().ok().unwrap();
    for node in [&alice, &second] {
        wait_while_syncing("the first four members", &[(node, &coord)], async || {
            member_ids(node).len() == 4
        })
        .await;
    }

    // Joined before the second node, whose address it was given too.
    let mut bob = member_at(&genesis, "bob", 3);
    bob.joined_at = second.docs.self_record().joined_at - SignedDuration::from_secs(1);
    file_record(&coord, &coord_sk, &bob).await;
    // One that began before the admission could still drop bob from the
    // members that a removal re-signs. The result is for other tests.
    let _ = coord.docs.rebuild_from_doc().await;
    let (doc, _) = open_as_member(&coord).await;
    let key = format!("peers/{}/record", bob.endpoint_id);
    let entry = doc.get_one(Query::all().key_exact(key)).await.unwrap();
    let record = entry.unwrap().content_hash();
    // Both nodes hold the clash before the removal that must get through.
    for node in [&alice, &second] {
        wait_while_syncing("the clash at both nodes", &[(node, &coord)], async || {
            node.blobs.has(record).await.unwrap()
        })
        .await;
    }

    coord.docs.kick_peer(&carol.endpoint_id).await.unwrap();

    let mut survivors = vec![
        coord.self_id.clone(),
        alice.self_id.clone(),
        bob.endpoint_id,
    ];
    survivors.sort();
    for (name, node) in [("alice", &alice), ("the one left out", &second)] {
        wait_until(&format!("carol's removal to take effect at {name}"), || {
            node.docs.revoked_snapshot().contains(&carol.endpoint_id)
                && member_ids(node) == survivors
        })
        .await;
    }
    coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&coord), survivors);

    for node in [alice, second, coord] {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn a_removal_keeps_a_left_out_member_admitted() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let second = admit_on_bobs_address(&net).await;
    docs.rebuild_from_doc().await.unwrap();

    docs.kick_peer(&net.alice.endpoint_id).await.unwrap();
    docs.rebuild_from_doc().await.unwrap();
    let mut expected = vec![net.coord.self_id.clone(), net.bob.endpoint_id.clone()];
    expected.sort();
    assert_eq!(member_ids(&net.coord), expected);

    // Nobody else holds the address any more.
    docs.kick_peer(&net.bob.endpoint_id).await.unwrap();
    docs.rebuild_from_doc().await.unwrap();
    let mut expected = vec![net.coord.self_id.clone(), second.clone()];
    expected.sort();
    assert_eq!(member_ids(&net.coord), expected);

    docs.kick_peer(&second).await.unwrap();
    docs.rebuild_from_doc().await.unwrap();
    assert_eq!(
        member_ids(&net.coord),
        std::slice::from_ref(&net.coord.self_id)
    );
}

#[tokio::test]
async fn a_left_out_member_can_be_removed() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let before = member_ids(&net.coord);
    let second = admit_on_bobs_address(&net).await;
    docs.rebuild_from_doc().await.unwrap();

    docs.kick_peer(&second).await.unwrap();
    docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&net.coord), before);
    assert_eq!(docs.revoked_snapshot(), HashSet::from([second.clone()]));

    docs.kick_peer(&net.bob.endpoint_id).await.unwrap();
    docs.rebuild_from_doc().await.unwrap();
    assert!(!member_ids(&net.coord).contains(&second));
}

async fn a_left_out_node_adopts_its_grant_after_a_removal() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let second = net.start_node_on_bobs_address().await;

    net.coord
        .docs
        .kick_peer(&net.alice.endpoint_id)
        .await
        .unwrap();

    // Without it, no other node would let this one back in after a restart.
    wait_until("the re-issued grant", || {
        second
            .docs
            .current_grant()
            .is_some_and(|grant| grant.network_epoch == 1)
    })
    .await;
    second.shutdown().await;
}

async fn a_left_out_node_does_not_publish_its_record_again_when_it_restarts() {
    async fn own_entry_written_at(node: &NodeFixture) -> Option<u64> {
        let docs = node.docs.docs_protocol();
        let doc = docs.open(node.docs.namespace_id()).await.unwrap().unwrap();
        let own = Query::author(docs.author_default().await.unwrap())
            .key_exact(format!("peers/{}/record", node.self_id));
        doc.get_one(own)
            .await
            .unwrap()
            .map(|entry| entry.timestamp())
    }
    let net = SharedDocument::between(Transport::Authenticated).await;
    let second = net.start_node_on_bobs_address().await;
    let before = own_entry_written_at(&second).await;
    let members = member_ids(&second);

    let restarted = second.restart(None, |_| {}).await;

    assert_eq!(own_entry_written_at(&restarted).await, before);
    assert_eq!(member_ids(&restarted), members);
    restarted.shutdown().await;
}

async fn a_node_left_out_as_it_starts_publishes_its_ssh_host_key() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let second = net.start_node_on_bobs_address().await;

    second
        .docs
        .set_ssh_host_key("ssh-ed25519 AAAA")
        .await
        .expect("a node left out by a clash is still admitted");

    // Nothing publishes it again once the node has the address to itself.
    net.coord
        .docs
        .kick_peer(&net.bob.endpoint_id)
        .await
        .unwrap();
    wait_until("the SSH host key of the member that was left out", || {
        net.coord.docs.snapshot_members().iter().any(|member| {
            member.endpoint_id == second.self_id
                && member.ssh_host_key.as_deref() == Some("ssh-ed25519 AAAA")
        })
    })
    .await;
    second.shutdown().await;
}

fn address_of(node: &NodeFixture, endpoint_id: &str) -> Option<Ipv4Addr> {
    let members = node.docs.snapshot_members();
    let member = members.iter().find(|m| m.endpoint_id == endpoint_id);
    member.map(|m| m.ipv4)
}

/// Two members' authors: one whose entries are read before the coordinator's,
/// and one whose entries are read after them.
async fn authors_around_the_coordinator(net: &SharedDocument) -> [AuthorId; 2] {
    let docs = net.coord.docs.docs_protocol();
    let coordinator = docs.author_default().await.unwrap().to_bytes();
    let authors = || {
        (0u64..).map(|seed| {
            let mut secret = [0; 32];
            secret[..8].copy_from_slice(&seed.to_le_bytes());
            Author::from_bytes(&secret)
        })
    };
    let before = authors().find(|author| author.id().to_bytes() < coordinator);
    let after = authors().find(|author| author.id().to_bytes() > coordinator);
    let around = [before.unwrap(), after.unwrap()];
    for author in &around {
        docs.author_import(author.clone()).await.unwrap();
    }
    around.map(|author| author.id())
}

async fn a_left_out_member_let_in_again_has_its_new_address_on_every_node() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    // As it starts, a node files its own copy of its record. Which copy is
    // read first depends on the authors, so there is one on either side.
    let second = net.start_node_on_bobs_address().await;
    let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
    let key = format!("peers/{}/record", second.self_id);
    for author in authors_around_the_coordinator(&net).await {
        copy_entry(&net.doc, author, &key, &key).await;
    }
    net.coord.docs.rebuild_from_doc().await.unwrap();
    assert_eq!(address_of(&net.coord, &second.self_id), None);

    let mut entry = member_at(&net.genesis, "second", 4);
    entry.endpoint_id = second.self_id.clone();
    net.coord
        .docs
        .publish_admission(entry.clone())
        .await
        .unwrap();
    net.coord.docs.rebuild_from_doc().await.unwrap();

    let has_new_address = |node| address_of(node, &second.self_id) == Some(entry.ipv4);
    assert!(has_new_address(&net.coord), "not at the coordinator");
    let nodes = [(&dave, &net.coord), (&second, &net.coord)];
    wait_while_syncing("the new address at every node", &nodes, async || {
        has_new_address(&dave) && has_new_address(&second)
    })
    .await;
    assert_eq!(second.docs.self_record().ipv4, entry.ipv4);
    for node in [dave, second] {
        node.shutdown().await;
    }
}

#[tokio::test]
async fn a_new_record_wins_over_one_the_coordinator_could_not_read() {
    let hour_ago = Timestamp::now() - SignedDuration::from_hours(1);
    let signed_by_a_coordinator_since_restored = hour_ago.as_second().try_into().unwrap();
    // Up to v0.10.5 the first record had 1, and each removal added 1.
    for sequence in [5000, signed_by_a_coordinator_since_restored] {
        let net = SharedDocument::new().await;
        let docs = &net.coord.docs;
        let alice = &net.alice.endpoint_id;
        let mut unread = signed_record(&net.coord, alice).await;
        unread.sequence = sequence;
        unread.ipv4 = member_at(&net.genesis, "alice", 7).ipv4;
        let unread = sign_member_record(&net.coord_sk, unread).unwrap();
        let content = serde_json::to_vec(&unread).unwrap();
        let hash = iroh_blobs::Hash::new(&content);
        let len = content.len() as u64;
        net.doc
            .set_hash(
                net.member_author,
                format!("peers/{alice}/record"),
                hash,
                len,
            )
            .await
            .unwrap();
        docs.rebuild_from_doc().await.unwrap();
        assert_eq!(address_of(&net.coord, alice), Some(net.alice.ipv4));

        let mut again = net.alice.clone();
        again.ipv4 = member_at(&net.genesis, "alice", 4).ipv4;
        docs.admit_peer(&again).await.unwrap();
        net.coord.blobs.add_bytes(content).await.unwrap();
        docs.rebuild_from_doc().await.unwrap();

        assert_eq!(address_of(&net.coord, alice), Some(again.ipv4));
    }
}

#[tokio::test]
async fn a_new_record_wins_over_one_that_an_interrupted_removal_signed() {
    let net = SharedDocument::new().await;
    let alice = net.alice.endpoint_id.clone();
    interrupt_removal_of_bob(&net).await;
    CoordinatorAuthor::new(&net)
        .await
        .reissue_record(&alice, 1)
        .await;
    let key = format!("peers/{alice}/record");
    copy_entry(&net.doc, net.member_author, &key, &key).await;
    net.coord.docs.rebuild_from_doc().await.unwrap();

    let mut again = net.alice.clone();
    again.ipv4 = member_at(&net.genesis, "alice", 4).ipv4;
    net.coord.docs.admit_peer(&again).await.unwrap();
    // Publishes the epoch of the removal.
    let restarted = net.restart(|_| {}).await;

    assert_eq!(restarted.docs.network_epoch(), 1);
    assert_eq!(address_of(&restarted, &alice), Some(again.ipv4));
    restarted.shutdown().await;
}

#[tokio::test]
async fn a_damaged_record_of_a_left_out_member_still_counts() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let before = member_ids(&net.coord);
    let second = net.member_on_bobs_address();
    let (_, record) = sign_self_record(
        &net.coord_sk,
        net.genesis.network_id,
        &second.endpoint_id,
        &second.hostname,
        second.ipv4,
        false,
        &hex::encode([0x5Au8; 32]),
    );
    // Spaces after the JSON push the content into a data file.
    let mut content = serde_json::to_vec(&record).unwrap();
    content.resize(content.len() + 20 * 1024, b' ');
    let key = format!("peers/{}/record", second.endpoint_id);
    let hash = net
        .doc
        .set_bytes(net.member_author, key, content)
        .await
        .unwrap();
    docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&net.coord), before);
    damage_blob(&net.coord, hash).await;
    assert!(net.coord.blobs.get_bytes(hash).await.is_err());
    docs.rebuild_from_doc().await.unwrap();
    assert_eq!(member_ids(&net.coord), before);

    let removal = Revocation {
        endpoint_id: net.bob.endpoint_id.clone(),
        network_epoch: 1,
        reason: "kicked".into(),
        sig: String::new(),
    };
    let removal = sign_revocation(&net.coord_sk, removal).unwrap();
    net.doc
        .set_bytes(
            net.member_author,
            format!("revocations/{}", net.bob.endpoint_id),
            serde_json::to_vec(&removal).unwrap(),
        )
        .await
        .unwrap();
    docs.rebuild_from_doc().await.unwrap();

    let members = member_ids(&net.coord);
    assert!(!members.contains(&net.bob.endpoint_id));
    assert!(members.contains(&second.endpoint_id));
}

#[tokio::test]
async fn a_node_that_stops_being_a_member_while_publishing_its_ssh_key_keeps_running() {
    let net = SharedDocument::new().await;
    let docs = &net.coord.docs;
    let mut publishing = pin!(docs.set_ssh_host_key("ssh-ed25519 AAAA"));
    tokio::select! {
        biased;
        _ = &mut publishing => panic!("published without waiting for the document"),
        () = std::future::ready(()) => {}
    }

    docs.kick_peer(&net.coord.self_id).await.unwrap();
    assert!(!member_ids(&net.coord).contains(&net.coord.self_id));

    publishing.await.unwrap();
}

/// Someone who asks to join, from the same endpoint each time.
struct Joiner {
    endpoint: Endpoint,
    told_to_wait: Arc<tokio::sync::Notify>,
    waited_for: Arc<Mutex<Vec<JoinWait>>>,
    answered: tokio::sync::Notify,
}

impl Joiner {
    async fn new() -> Self {
        let endpoint = Endpoint::bind(iroh::endpoint::presets::Minimal);
        Self {
            endpoint: endpoint.await.unwrap(),
            told_to_wait: Arc::default(),
            waited_for: Arc::default(),
            answered: tokio::sync::Notify::new(),
        }
    }

    fn id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Asks once, and returns the answer that ends the wait.
    async fn join(&self, coord: &NodeFixture, invite: &str) -> JoinResponse {
        let conn = self.endpoint.connect(coord.endpoint.addr(), JOIN_ALPN);
        let conn = conn.await.unwrap();
        let told_to_wait = self.told_to_wait.clone();
        let waited_for = self.waited_for.clone();
        let answer = run_join_client_notified(&conn, invite, "joiner", move |wait| {
            waited_for.lock().push(wait);
            told_to_wait.notify_one();
        })
        .await;
        self.answered.notify_one();
        answer.unwrap()
    }
}

async fn one_time_invite(coord: &NodeFixture) -> String {
    let authority = coord.authority.as_ref().unwrap();
    let expires = jiff::Span::new().hours(1);
    let invite = authority.issue_invite(&coord.self_id, false, false, expires);
    invite.await.unwrap().invite_secret
}

/// A network whose coordinator is about to be restored from a backup.
struct BackedUp {
    net: SharedDocument,
    /// A member that runs all the time, and knows all that happened since.
    dave: NodeFixture,
    backup: StoppedNode,
}

impl BackedUp {
    /// Takes the backup after `before`.
    async fn new(before: impl AsyncFnOnce(&SharedDocument)) -> Self {
        let mut net = SharedDocument::between(Transport::Authenticated).await;
        let dave = net.start_member(member_at(&net.genesis, "dave", 3)).await;
        wait_until("every member at dave", || member_ids(&dave).len() == 4).await;
        before(&net).await;
        let stopped = net.coord.stop().await;
        let backup = stopped.copy();
        net.coord = stopped
            .start_on(
                &net.disco,
                Transport::Authenticated,
                Some(net.coord_sk.clone()),
                |_| {},
            )
            .await;
        wait_until("the coordinator to catch up", || {
            net.coord.docs.has_caught_up()
        })
        .await;
        Self { net, dave, backup }
    }

    /// Removes someone, and waits until dave knows it.
    async fn remove(&self, endpoint_id: &str) {
        self.net.coord.docs.kick_peer(endpoint_id).await.unwrap();
        let epoch = self.net.coord.docs.network_epoch();
        wait_until("a removal at dave", || {
            self.dave.docs.revoked_snapshot().contains(endpoint_id)
                && self.dave.docs.current_grant().unwrap().network_epoch == epoch
        })
        .await;
    }

    /// Stops the coordinator for good and starts its backup, which reaches
    /// nobody until [`Restored::reach_dave`].
    async fn restore(self) -> Restored {
        let Self {
            net,
            dave,
            mut backup,
        } = self;
        backup.catch_up_limit = NEVER;
        net.coord.shutdown().await;
        let disco = MemoryLookup::new();
        let coord = backup
            .start_on(
                &disco,
                Transport::Authenticated,
                Some(net.coord_sk.clone()),
                |_| {},
            )
            .await;
        Restored {
            coord,
            dave,
            disco,
            coord_sk: net.coord_sk,
            alice: net.alice,
            bob: net.bob,
        }
    }
}

struct Restored {
    coord: NodeFixture,
    dave: NodeFixture,
    disco: MemoryLookup,
    coord_sk: SigningKey,
    alice: MembershipEntry,
    bob: MembershipEntry,
}

impl Restored {
    fn reach_dave(&self) {
        self.disco.add_endpoint_info(self.dave.endpoint.addr());
    }

    async fn shutdown(self) {
        self.dave.shutdown().await;
        self.coord.shutdown().await;
    }
}

async fn someone_removed_since_the_backup_is_not_let_in_with_an_old_invite() {
    let mut invite = String::new();
    let network = BackedUp::new(async |net: &SharedDocument| {
        // Neither runs, so neither could answer.
        for member in [&net.alice, &net.bob] {
            net.coord.docs.kick_peer(&member.endpoint_id).await.unwrap();
        }
        invite = one_time_invite(&net.coord).await;
    })
    .await;
    let mallory = Joiner::new().await;
    let joined = mallory.join(&network.net.coord, &invite).await;
    assert_eq!(joined.status, JoinStatus::Admitted);
    mallory.answered.notified().await;
    network.remove(&mallory.id()).await;

    let restored = network.restore().await;
    let (answer, ()) = tokio::join!(mallory.join(&restored.coord, &invite), async {
        tokio::select! {
            () = mallory.told_to_wait.notified() => restored.reach_dave(),
            () = mallory.answered.notified() => {}
        }
    });

    assert_eq!(answer.reason.as_deref(), Some("revoked"), "{answer:?}");
    assert!(!member_ids(&restored.coord).contains(&mallory.id()));
    restored.shutdown().await;
}

#[tokio::test]
async fn a_coordinator_without_members_lets_people_in_at_once() {
    let net = SharedDocument::new().await;
    for member in [&net.alice, &net.bob] {
        net.coord.docs.kick_peer(&member.endpoint_id).await.unwrap();
    }
    let joins_at_once = async |coord: &NodeFixture| {
        let joiner = Joiner::new().await;
        let joined = joiner.join(coord, &one_time_invite(coord).await).await;
        assert_eq!(joined.status, JoinStatus::Admitted);
        assert_eq!(*joiner.waited_for.lock(), []);
        coord.docs.kick_peer(&joiner.id()).await.unwrap();
    };

    // The network is new.
    joins_at_once(&net.coord).await;
    let mut stopped = net.coord.stop().await;
    stopped.catch_up_limit = NEVER;
    let coord = stopped
        .start_on(&net.disco, Transport::Open, Some(net.coord_sk), |_| {})
        .await;

    joins_at_once(&coord).await;
    coord.shutdown().await;
}

async fn a_join_right_after_an_ordinary_start_waits_only_for_the_members() {
    let mut invite = String::new();
    let network = BackedUp::new(async |net: &SharedDocument| {
        // Neither runs, so neither could answer.
        for member in [&net.alice, &net.bob] {
            net.coord.docs.kick_peer(&member.endpoint_id).await.unwrap();
        }
        invite = one_time_invite(&net.coord).await;
    })
    .await;

    // Nothing has happened since the backup, but the coordinator cannot know.
    let restored = network.restore().await;
    // Dave would like it to believe that it lost something.
    let (doc, author) = open_as_member(&restored.dave).await;
    let own = format!("peers/{}/record", restored.coord.self_id);
    copy_entry(&doc, author, "meta/epoch", "meta/epoch").await;
    copy_entry(&doc, author, "meta/genesis", &own).await;
    let joiner = Joiner::new().await;
    let (joined, ()) = tokio::join!(joiner.join(&restored.coord, &invite), async {
        joiner.told_to_wait.notified().await;
        let pending = restored.coord.authority.as_ref().unwrap().pending().await;
        assert!(pending.is_empty(), "nobody has to decide");
        restored.reach_dave();
    });

    assert_eq!(joined.status, JoinStatus::Admitted, "{joined:?}");
    assert_eq!(*joiner.waited_for.lock(), [JoinWait::CatchingUp]);
    restored.shutdown().await;
}

/// Lets everyone's clock jump ahead.
async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_member_that_withholds_content_holds_up_joins_only_until_the_limit() {
    let net = SharedDocument::between(Transport::Authenticated).await;
    let mallory = member_at(&net.genesis, "mallory", 3);
    let mallory = net
        .start_member_over(Transport::WithholdingContent, mallory)
        .await;
    for member in [&net.alice, &net.bob] {
        net.coord.docs.kick_peer(&member.endpoint_id).await.unwrap();
    }
    let (doc, author) = open_as_member(&mallory).await;
    announce_without_content(&doc, author, "revocations/junk".into()).await;
    let invite = one_time_invite(&net.coord).await;
    let mut stopped = net.coord.stop().await;
    stopped.catch_up_limit = CATCH_UP_LIMIT;
    let coord_sk = Some(net.coord_sk);
    let coord = stopped
        .start_on(&net.disco, Transport::Authenticated, coord_sk, |_| {})
        .await;
    let (own_doc, _) = open_as_member(&coord).await;
    wait_while_syncing("the junk", &[(&coord, &mallory)], async || {
        let junk = Query::all().key_exact("revocations/junk");
        own_doc.get_one(junk).await.unwrap().is_some()
    })
    .await;

    pass(CATCH_UP_LIMIT / 2).await;
    assert!(coord.docs.is_catching_up());
    pass(CATCH_UP_LIMIT / 2).await;
    wait_until("the limit", || !coord.docs.is_catching_up()).await;

    let joined = Joiner::new().await.join(&coord, &invite).await;
    assert_eq!(joined.status, JoinStatus::Admitted, "{joined:?}");
    mallory.shutdown().await;
    coord.shutdown().await;
}

async fn a_removal_waits_for_a_member_to_sign_the_others_also_after_the_limit() {
    let network = BackedUp::new(async |_: &SharedDocument| {}).await;
    network.remove(&network.net.bob.endpoint_id).await;
    let mut restored = network.restore().await;
    let restart = async |coord: NodeFixture| {
        let sk = Some(restored.coord_sk.clone());
        coord
            .restart_on(&restored.disco, Transport::Authenticated, sk, |_| {})
            .await
    };
    // The limit of its next start passes at once, and nobody answers.
    restored.coord = restart(restored.coord).await;
    wait_until("the limit", || !restored.coord.docs.is_catching_up()).await;
    let alice = restored.alice.endpoint_id.clone();
    let dave = restored.dave.self_id.clone();
    let before = signed_record(&restored.coord, &dave).await.sequence;

    let removal = restored.coord.docs.kick_peer(&alice).await.unwrap();

    assert_eq!(removal, Removal::RecordsFollow);
    assert!(!member_ids(&restored.coord).contains(&alice));
    signed_by_coordinator(&restored.coord, &format!("revocations/{alice}")).await;
    // What is left of it survives a restart.
    restored.coord = restart(restored.coord).await;
    assert!(restored.coord.docs.revoked_snapshot().contains(&alice));
    let record = signed_record(&restored.coord, &dave).await;
    assert_eq!(record.sequence, before, "signed dave from an old record");

    restored.reach_dave();
    wait_until("the end of alice's removal", || {
        [&restored.coord, &restored.dave].iter().all(|node| {
            node.docs.network_epoch() == 2
                && node.docs.current_grant().unwrap().network_epoch == 2
                && node.docs.revoked_snapshot().contains(&alice)
        })
    })
    .await;
    restored.shutdown().await;
}

/// Whether someone who asks with `invite` waits for a person, or is let in.
async fn needs_approval(joiner: &Joiner, coord: &NodeFixture, invite: &str) -> bool {
    let is_listed = async || {
        let pending = coord.authority.as_ref().unwrap().pending().await;
        pending.iter().any(|join| join.endpoint_id == joiner.id())
    };
    let listed = async {
        while !is_listed().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::select! {
        answer = joiner.join(coord, invite) => {
            assert_eq!(answer.status, JoinStatus::Admitted, "{answer:?}");
            false
        }
        () = listed => true,
    }
}

async fn an_invite_used_since_the_backup_needs_approval() {
    let mut invite = String::new();
    let network = BackedUp::new(async |net: &SharedDocument| {
        // Neither runs, so neither could answer.
        for member in [&net.alice, &net.bob] {
            net.coord.docs.kick_peer(&member.endpoint_id).await.unwrap();
        }
        invite = one_time_invite(&net.coord).await;
    })
    .await;
    let erin = Joiner::new().await;
    let joined = erin.join(&network.net.coord, &invite).await;
    assert_eq!(joined.status, JoinStatus::Admitted);
    network.net.coord.docs.rebuild_from_doc().await.unwrap();
    wait_until("erin at dave", || {
        member_ids(&network.dave).contains(&erin.id())
    })
    .await;
    // She does not run either.
    network.remove(&erin.id()).await;

    let mut restored = network.restore().await;
    restored.reach_dave();
    let frank = Joiner::new().await;
    assert!(needs_approval(&frank, &restored.coord, &invite).await);

    // It has all it lacked by now, so nothing shows that it was restored.
    restored.coord = restored
        .coord
        .restart_on(
            &restored.disco,
            Transport::Authenticated,
            Some(restored.coord_sk.clone()),
            |_| {},
        )
        .await;
    let grace = Joiner::new().await;
    let still = needs_approval(&frank, &restored.coord, &invite).await;
    assert!(still, "forgot that it was restored");
    let new_invite = one_time_invite(&restored.coord).await;
    assert!(!needs_approval(&grace, &restored.coord, &new_invite).await);
    restored.shutdown().await;
}

async fn a_stop_before_it_is_noted_does_not_hide_that_a_coordinator_was_restored() {
    let mut invite = String::new();
    let network = BackedUp::new(async |net: &SharedDocument| {
        invite = one_time_invite(&net.coord).await;
    })
    .await;
    network.remove(&network.net.bob.endpoint_id).await;
    let mut restored = network.restore().await;
    let network_id = restored.coord.docs.current_grant().unwrap().network_id;
    let authority = restored.coord.paths.authority_file(network_id);
    let before_syncing = std::fs::read(&authority).unwrap();
    restored.reach_dave();
    let bob = restored.bob.endpoint_id.clone();
    wait_until("bob's removal", || {
        restored.coord.docs.revoked_snapshot().contains(&bob)
    })
    .await;

    // What a stop right after the entries arrived leaves.
    let stopped = restored.coord.stop().await;
    std::fs::write(&authority, before_syncing).unwrap();
    let coord_sk = Some(restored.coord_sk.clone());
    restored.coord = stopped
        .start_on(&restored.disco, Transport::Authenticated, coord_sk, |_| {})
        .await;

    assert!(needs_approval(&Joiner::new().await, &restored.coord, &invite).await);
    restored.shutdown().await;
}

async fn an_invite_from_before_the_document_was_lost_needs_approval() {
    let net = SharedDocument::new().await;
    let invite = one_time_invite(&net.coord).await;
    let ticket = net.coord.docs.share_write_ticket().await.unwrap();
    // A copy, because nothing has its files open.
    let stopped = net.coord.stop().await.copy();
    let paths = StatePaths::from_dir(stopped.state_dir.path().to_path_buf());
    std::fs::remove_dir_all(paths.docs_root_dir()).unwrap();
    let disco = MemoryLookup::new();

    let coord = stopped
        .start_on(&disco, Transport::Open, Some(net.coord_sk), |state| {
            state.doc_ticket = Some(ticket);
            // With it, the network would not start.
            state.namespace_id = None;
        })
        .await;

    assert!(needs_approval(&Joiner::new().await, &coord, &invite).await);
    coord.shutdown().await;
}

async fn a_removal_on_a_restored_coordinator_signs_nobody_from_old_records() {
    let network = BackedUp::new(async |_: &SharedDocument| {}).await;
    network.remove(&network.net.bob.endpoint_id).await;
    let mut moved = member_at(&network.net.genesis, "dave", 9);
    moved.endpoint_id = network.dave.self_id.clone();
    network.net.coord.docs.admit_peer(&moved).await.unwrap();
    wait_until("dave's new address at dave", || {
        network.dave.docs.self_record().ipv4 == moved.ipv4
    })
    .await;

    let restored = network.restore().await;
    let (coord, dave) = (&restored.coord, &restored.dave);
    let alice = &restored.alice.endpoint_id;
    let before = signed_record_entry(coord, &dave.self_id).await;
    coord.docs.kick_peer(alice).await.unwrap();

    assert!(coord.docs.revoked_snapshot().contains(alice));
    assert!(!member_ids(coord).contains(alice));
    let after = signed_record_entry(coord, &dave.self_id).await;
    assert_eq!(
        after.content_hash(),
        before.content_hash(),
        "signed dave again from an old record"
    );

    restored.reach_dave();
    wait_until("the end of alice's removal", || {
        dave.docs.revoked_snapshot().contains(alice)
            && [coord, dave].iter().all(|node| {
                node.docs.network_epoch() == 2
                    && node.docs.current_grant().unwrap().network_epoch == 2
            })
    })
    .await;
    for node in [coord, dave] {
        wait_until("dave on his new address", || {
            address_of(node, &dave.self_id) == Some(moved.ipv4)
        })
        .await;
        let revoked = node.docs.revoked_snapshot();
        assert!(revoked.contains(&restored.bob.endpoint_id) && revoked.contains(alice));
    }
    restored.shutdown().await;
}

async fn a_start_that_ends_during_the_first_sync_leads_to_no_repair() {
    let network = BackedUp::new(async |net: &SharedDocument| {
        // She does not run, so she could not answer.
        let alice = &net.alice.endpoint_id;
        net.coord.docs.kick_peer(alice).await.unwrap();
    })
    .await;
    network.remove(&network.net.bob.endpoint_id).await;

    let mut restored = network.restore().await;
    // All that arrives before it stops: the epoch, and not whom it removed.
    let bob = restored.bob.endpoint_id.clone();
    let epoch = EpochRecord {
        network_epoch: restored.dave.docs.network_epoch(),
        sig: String::new(),
    };
    let epoch = sign_epoch(&restored.coord_sk, epoch).unwrap();
    let before = signed_record(&restored.coord, &bob).await.sequence;
    let docs = restored.coord.docs.docs_protocol();
    let namespace = restored.coord.docs.namespace_id();
    let doc = docs.open(namespace).await.unwrap().unwrap();
    doc.set_bytes(
        docs.author_default().await.unwrap(),
        "meta/epoch",
        serde_json::to_vec(&epoch).unwrap(),
    )
    .await
    .unwrap();
    restored.coord = restored
        .coord
        .restart_on(
            &restored.disco,
            Transport::Authenticated,
            Some(restored.coord_sk.clone()),
            |_| {},
        )
        .await;

    let bobs_record = async || signed_record(&restored.coord, &bob).await.sequence;
    assert_eq!(bobs_record().await, before, "signed bob again");
    restored.reach_dave();
    wait_until("bob's removal", || {
        restored.coord.docs.revoked_snapshot().contains(&bob)
    })
    .await;
    assert_eq!(bobs_record().await, before, "signed bob again");
    restored.shutdown().await;
}

/// Runs each test on one thread, where the order of events is easier to follow,
/// and on many, as the product does.
macro_rules! on_both_runtimes {
    ($($test:ident,)*) => {
        mod on_one_thread {
            $(
                #[tokio::test]
                async fn $test() {
                    super::$test().await;
                }
            )*
        }

        mod on_many_threads {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $test() {
                    super::$test().await;
                }
            )*
        }
    };
}

on_both_runtimes! {
    remaining_member_syncs_after_kick_adopts_grant_and_passes_auth,
    a_removal_reaches_a_member_after_another_member_wrote_hostile_entries,
    a_restarted_coordinator_delivers_a_repair_and_then_a_removal,
    a_removal_reaches_a_member_once_the_restarted_coordinator_can,
    a_coordinator_left_behind_by_a_removal_catches_up_by_itself,
    a_removal_takes_effect_where_the_removed_person_withheld_its_content,
    a_revocation_the_coordinator_cannot_read_is_fetched_and_no_longer_blocks_a_repair,
    a_coordinator_restored_from_a_backup_catches_up_with_its_members,
    someone_removed_cannot_sync_with_the_coordinator,
    a_coordinator_reaches_a_member_left_out_by_a_clash_and_again_after_a_restart,
    a_removal_after_an_address_clash_reaches_the_other_nodes,
    a_left_out_node_adopts_its_grant_after_a_removal,
    a_left_out_member_let_in_again_has_its_new_address_on_every_node,
    a_left_out_node_does_not_publish_its_record_again_when_it_restarts,
    a_node_left_out_as_it_starts_publishes_its_ssh_host_key,
    someone_removed_since_the_backup_is_not_let_in_with_an_old_invite,
    a_join_right_after_an_ordinary_start_waits_only_for_the_members,
    a_removal_waits_for_a_member_to_sign_the_others_also_after_the_limit,
    an_invite_used_since_the_backup_needs_approval,
    a_stop_before_it_is_noted_does_not_hide_that_a_coordinator_was_restored,
    an_invite_from_before_the_document_was_lost_needs_approval,
    a_removal_on_a_restored_coordinator_signs_nobody_from_old_records,
    a_start_that_ends_during_the_first_sync_leads_to_no_repair,
}
