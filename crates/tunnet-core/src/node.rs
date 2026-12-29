#[cfg(feature = "direct")]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "direct")]
use std::sync::Mutex;
#[cfg(any(feature = "managed", feature = "direct"))]
use std::time::Duration;

#[cfg(any(feature = "managed", feature = "direct"))]
use anyhow::Context;
use iroh::Endpoint;
#[cfg(any(feature = "managed", feature = "direct"))]
use iroh::SecretKey;
#[cfg(any(feature = "managed", feature = "direct"))]
use tunnet_common::TUNNEL_ALPN;
#[cfg(feature = "direct")]
use uuid::Uuid;

use crate::acl::AclEngine;
#[cfg(any(feature = "managed", feature = "direct"))]
use crate::acl::SelfIdentity;
#[cfg(feature = "managed")]
use crate::control::{SignedClient, basic_metadata};
#[cfg(feature = "direct")]
use crate::direct::PresenceTable;
#[cfg(feature = "managed")]
use crate::direct::apply_connectivity;
#[cfg(feature = "direct")]
use crate::direct::{
    AUTH_ALPN, AuthCache, CONNECT_ALPN, DirectAuthHook, DirectAuthority, DocsBootstrap,
    DocsMembership, JOIN_ALPN, NetworkGrant, signing_key_from_hex, spawn_discovery,
    spawn_seed_auth, validate_member_against_genesis, verify_genesis, verify_member_record,
    verifying_key_from_hex,
};
#[cfg(any(feature = "managed", feature = "direct"))]
use crate::direct::{
    ConnectivityOptions, DiscoveryOptions, apply_overlay_addr_filter, endpoint_builder,
    relay_auth_denied_detail,
};
#[cfg(feature = "direct")]
use crate::direct::{RelayPolicyFilter, apply_connectivity_with_filter};
use crate::identity::AgentIdentity;
use crate::iroh_pool::ConnPool;
use crate::routing::RoutingTable;
#[cfg(feature = "send")]
use crate::send::{InboxPolicy, ProcessRights, SendConfig, SendManager};
#[cfg(feature = "serve")]
use crate::serve::ServeManager;
#[cfg(feature = "direct")]
use crate::state::DirectState;
#[cfg(feature = "managed")]
use crate::state::{ManagedState, load_snapshot_cache, save_snapshot_cache};
use crate::state::{PersistedState, StatePaths};
#[cfg(any(feature = "managed", feature = "direct"))]
use crate::stream::TUNNEL_STREAM_ALPN;
#[cfg(feature = "managed")]
use crate::sync::{apply_membership, membership_for_network};
use crate::transport_auth::TransportAuth;
#[cfg(feature = "tunnel")]
use crate::tunnel::TunnelManager;
#[cfg(feature = "direct")]
use iroh_docs::protocol::Docs;

/// Per-Direct-network runtime (docs + firewall + state).
#[cfg(feature = "direct")]
#[derive(Clone)]
pub struct DirectNetworkRuntime {
    pub docs: DocsMembership,
    pub firewall: crate::direct::FirewallEngine,
    pub spoof_tracker: crate::direct::SpoofTracker,
    pub state: DirectState,
    pub discovery: crate::direct::DiscoveryHandle,
    pub presence: Option<Arc<PresenceTable>>,
    /// Coordinator-only join/invite authority.
    pub authority: Option<Arc<DirectAuthority>>,
    /// The SSH settings in force.
    pub ssh: tokio::sync::watch::Sender<crate::agent_config::DirectSshSection>,
}

#[derive(Clone)]
pub struct CoreNodeConfig {
    pub hostname: String,
    pub agent_version: &'static str,
    pub advertise_datagram_alpn: bool,
    /// Advertise `tunnet/recording/1` (this node can receive session recordings).
    pub advertise_recording_alpn: bool,
    pub kind: &'static str, // "agent" | "sdk"
    /// Shared flag updated by posture status; gates ACL rules with `srcPosture`.
    pub src_posture_ok: Option<Arc<arc_swap::ArcSwap<bool>>>,
    /// Address lookup and LAN flags. The relay policy is resolved per mode:
    /// Direct from `direct_relay` and the network relay config, Managed from
    /// the control-plane snapshot.
    #[cfg(any(feature = "managed", feature = "direct"))]
    pub discovery: DiscoveryOptions,
    /// Advertise/run shared iroh-gossip (Managed needs this for presence + service relay).
    pub enable_gossip: bool,
    /// Keep all peer connections open (Managed default: true; Direct default: false = on-demand).
    pub keep_alive: bool,
    /// Optional pre-seeded effective config store (agent shares this with policy hooks).
    pub effective_config: Option<crate::EffectiveConfigStore>,
    /// Direct mode: the node's own relay choice, resolved against the network
    /// relay config at bootstrap.
    #[cfg(feature = "direct")]
    pub direct_relay: crate::direct::DirectRelayInput,
    #[cfg(feature = "send")]
    pub send: SendConfig,
    /// Decides the default inbox and which others are accepted.
    #[cfg(feature = "send")]
    pub rights: ProcessRights,
}

impl Default for CoreNodeConfig {
    fn default() -> Self {
        Self {
            hostname: "tunnet-node".into(),
            agent_version: env!("CARGO_PKG_VERSION"),
            advertise_datagram_alpn: false,
            advertise_recording_alpn: false,
            kind: "sdk",
            src_posture_ok: None,
            #[cfg(any(feature = "managed", feature = "direct"))]
            discovery: DiscoveryOptions::default(),
            enable_gossip: true,
            keep_alive: true,
            effective_config: None,
            #[cfg(feature = "direct")]
            direct_relay: Default::default(),
            #[cfg(feature = "send")]
            send: SendConfig::default(),
            #[cfg(feature = "send")]
            rights: ProcessRights::current(),
        }
    }
}

#[derive(Clone)]
pub struct CoreNode {
    pub identity: AgentIdentity,
    pub persisted: PersistedState,
    pub endpoint: Endpoint,
    /// Stream pool (`TUNNEL_STREAM_ALPN`).
    pub pool: ConnPool,
    /// Datagram tunnel pool (`TUNNEL_ALPN`), shares keep-alive policy with [`Self::pool`].
    pub tunnel_pool: ConnPool,
    /// Live effective agent config (local TOML + remote org policy).
    pub effective_config: crate::EffectiveConfigStore,
    pub routes: RoutingTable,
    pub acl: AclEngine,
    #[cfg(feature = "managed")]
    pub revisions: Arc<crate::sync::ManagedRevisions>,
    pub self_ipv4: std::net::Ipv4Addr,
    pub paths: StatePaths,
    #[cfg(feature = "serve")]
    pub serves: ServeManager,
    #[cfg(feature = "tunnel")]
    pub tunnels: TunnelManager,
    #[cfg(feature = "send")]
    pub send: SendManager,
    /// Present only in Managed mode.
    #[cfg(feature = "managed")]
    pub signed: Option<SignedClient>,
    /// Live control-plane WebSocket status (Managed only).
    #[cfg(feature = "managed")]
    pub control_link: Option<crate::ws_client::ControlPlaneLink>,
    /// Direct-mode auth cache (None in Managed).
    #[cfg(feature = "direct")]
    pub direct_auth: Option<AuthCache>,
    /// Per-network Direct runtime (empty in Managed).
    #[cfg(feature = "direct")]
    pub direct: HashMap<Uuid, DirectNetworkRuntime>,
    /// Live Direct relay policy (None in Managed).
    #[cfg(feature = "direct")]
    pub direct_relay: Option<Arc<crate::direct::DirectRelayRuntime>>,
    /// Shared agent Gossip (Managed + Direct).
    pub gossip: Option<iroh_gossip::net::Gossip>,
    /// Unified iroh-docs engine (Direct).
    #[cfg(feature = "direct")]
    pub docs_engine: Option<Docs>,
    /// Live presence tables keyed by network id (populated by agent runtime).
    #[cfg(feature = "direct")]
    pub presence_tables: Arc<Mutex<HashMap<Uuid, Arc<PresenceTable>>>>,
    /// Set by the first [`CoreNode::shutdown`]; later calls do nothing.
    pub shut_down: Arc<std::sync::atomic::AtomicBool>,
}

impl CoreNode {
    pub fn snapshot_version(&self) -> u64 {
        #[cfg(feature = "managed")]
        if matches!(self.persisted, PersistedState::Managed(_)) {
            return self.revisions.load().org.0;
        }

        0
    }

    #[cfg(feature = "direct")]
    pub fn firewall_for(&self, network_id: Uuid) -> Option<&crate::direct::FirewallEngine> {
        self.direct.get(&network_id).map(|r| &r.firewall)
    }

    #[cfg(feature = "direct")]
    pub fn docs_for(&self, network_id: Uuid) -> Option<&DocsMembership> {
        self.direct.get(&network_id).map(|r| &r.docs)
    }

    #[cfg(feature = "direct")]
    pub fn presence_for(&self, network_id: Uuid) -> Option<&Arc<PresenceTable>> {
        self.direct
            .get(&network_id)
            .and_then(|r| r.presence.as_ref())
    }

    #[cfg(feature = "direct")]
    pub fn peer_presence_online(&self, endpoint_hex: &str) -> Option<bool> {
        let now = jiff::Timestamp::now();
        let tables = self.presence_tables.lock().ok()?;
        if tables.is_empty() {
            return None;
        }
        let mut saw_entry = false;
        let mut any_online = false;
        for table in tables.values() {
            match table.presence_status(endpoint_hex, now) {
                Some(true) => any_online = true,
                Some(false) => saw_entry = true,
                None => {}
            }
        }
        if any_online {
            return Some(true);
        }
        // Never-seen peers stay unknown (None) so cold-start does not flood Offline.
        if saw_entry {
            return Some(false);
        }
        None
    }

    #[cfg(feature = "direct")]
    pub fn peer_presence_last_seen(&self, endpoint_hex: &str) -> Option<u64> {
        let now = jiff::Timestamp::now();
        self.presence_tables
            .lock()
            .ok()?
            .values()
            .filter_map(|table| table.last_seen(endpoint_hex, now))
            .filter_map(|duration| u64::try_from(duration.as_secs()).ok())
            .min()
    }

    #[cfg(feature = "direct")]
    pub fn register_presence_table(&self, network_id: Uuid, table: Arc<PresenceTable>) {
        if let Ok(mut tables) = self.presence_tables.lock() {
            tables.insert(network_id, table);
        }
    }

    /// Docs for the primary Direct network (explicit network_id, never arbitrary first).
    #[cfg(feature = "direct")]
    pub fn primary_docs(&self) -> Option<&DocsMembership> {
        let nid = self.persisted.primary_network_id()?;
        self.docs_for(nid)
    }

    #[cfg(feature = "direct")]
    pub fn primary_firewall(&self) -> Option<&crate::direct::FirewallEngine> {
        let nid = self.persisted.primary_network_id()?;
        self.firewall_for(nid)
    }

    /// Bootstrap based on persisted mode.
    ///
    /// Spawns no background control-plane tasks. In Managed builds the node
    /// is returned alongside its unowned transport; the caller owns control
    /// lifecycle explicitly (agent `ControlPlaneActor`, or an explicit
    /// managed driver for SDK/kube-node). Direct-only builds return the node
    /// alone so they never name the managed transport type.
    #[cfg(feature = "managed")]
    pub async fn bootstrap(
        identity: AgentIdentity,
        persisted: PersistedState,
        paths: StatePaths,
        cfg: CoreNodeConfig,
    ) -> anyhow::Result<(Self, Option<crate::ws_client::PendingControl>)> {
        match &persisted {
            PersistedState::Managed(m) => {
                Self::bootstrap_managed(identity, persisted.clone(), m.clone(), paths, cfg).await
            }
            PersistedState::Direct { networks } => {
                if networks.is_empty() {
                    anyhow::bail!("no Direct networks joined");
                }
                #[cfg(feature = "direct")]
                {
                    let node =
                        Self::bootstrap_direct(identity, persisted.clone(), paths, cfg).await?;
                    Ok((node, None))
                }
                #[cfg(not(feature = "direct"))]
                {
                    let _ = (identity, paths, cfg);
                    let _ = networks.len();
                    anyhow::bail!("direct mode requires the `direct` feature");
                }
            }
        }
    }

    /// Bootstrap based on persisted mode (Direct-only builds).
    ///
    /// Spawns no background control-plane tasks.
    #[cfg(not(feature = "managed"))]
    pub async fn bootstrap(
        identity: AgentIdentity,
        persisted: PersistedState,
        paths: StatePaths,
        cfg: CoreNodeConfig,
    ) -> anyhow::Result<Self> {
        match &persisted {
            PersistedState::Direct { networks } => {
                if networks.is_empty() {
                    anyhow::bail!("no Direct networks joined");
                }
                #[cfg(feature = "direct")]
                {
                    Self::bootstrap_direct(identity, persisted.clone(), paths, cfg).await
                }
                #[cfg(not(feature = "direct"))]
                {
                    let _ = (identity, paths, cfg);
                    let _ = networks.len();
                    anyhow::bail!("direct mode requires the `direct` feature");
                }
            }
        }
    }

    #[cfg(feature = "managed")]
    async fn bootstrap_managed(
        identity: AgentIdentity,
        persisted: PersistedState,
        managed: ManagedState,
        paths: StatePaths,
        cfg: CoreNodeConfig,
    ) -> anyhow::Result<(Self, Option<crate::ws_client::PendingControl>)> {
        let alpns = build_alpns(&cfg, false, cfg.enable_gossip);

        let my_id_hex = identity.endpoint_id_hex();
        let signed = SignedClient::new(
            managed.control_url.clone(),
            my_id_hex.clone(),
            identity.signing_key.clone(),
        )?;

        let meta = basic_metadata(&cfg.hostname, cfg.agent_version, cfg.kind);
        let snapshot = match signed
            .register(&cfg.hostname, cfg.agent_version, Some(meta))
            .await
        {
            Ok(s) => {
                save_snapshot_cache(&paths, &s).ok();
                s
            }
            Err(e) => {
                tracing::warn!(?e, "register failed; falling back to cache");
                load_snapshot_cache(&paths).context("no cache")?
            }
        };

        let membership = membership_for_network(&snapshot, managed.network_id)?.clone();
        let routes = RoutingTable::new();
        let revisions = Arc::new(crate::sync::ManagedRevisions::new(
            snapshot.version,
            membership.version,
        ));
        let acl = if let Some(flag) = cfg.src_posture_ok.clone() {
            AclEngine::with_posture_flag(
                SelfIdentity {
                    endpoint_hex: my_id_hex.clone(),
                    ip: membership.assigned_ipv4,
                    tags: membership.self_tags.clone(),
                    network: managed.network_name.clone(),
                },
                routes.clone(),
                membership.policy.clone(),
                flag,
            )
        } else {
            AclEngine::new(
                SelfIdentity {
                    endpoint_hex: my_id_hex.clone(),
                    ip: membership.assigned_ipv4,
                    tags: membership.self_tags.clone(),
                    network: managed.network_name.clone(),
                },
                routes.clone(),
                membership.policy.clone(),
            )
        };
        apply_membership(
            &membership,
            &snapshot.org_policy,
            snapshot.policy_verifying_key.as_deref(),
            &routes,
            &acl,
            &revisions,
            snapshot.version,
            &my_id_hex,
            &cfg.hostname,
            Some(&paths.known_hosts_file()),
        );

        let secret = SecretKey::from_bytes(&identity.secret_bytes);
        let connectivity = ConnectivityOptions::managed(
            cfg.discovery,
            &snapshot.connectivity_relays,
            snapshot.connectivity_relay_fallback,
        )
        .context("resolve managed relay policy from control-plane snapshot")?;
        tracing::info!(relay = connectivity.relay.kind(), "managed relay policy");
        let clock = crate::clock::ServiceClock::for_server(&managed.control_url);
        let builder = endpoint_builder(&connectivity)
            .ca_tls_config(clock.ca_tls_config(iroh::tls::CaTlsConfig::default()))
            .secret_key(secret)
            .alpns(alpns)
            .hooks(crate::transport_auth::TransportHook::managed(&routes));
        let overlay = [
            ipnet::Ipv4Net::new(membership.assigned_ipv4, 32).expect("/32 is valid"),
            tunnet_common::VirtualResolverEndpoint::host_route(),
        ];
        let endpoint =
            apply_overlay_addr_filter(apply_connectivity(builder, &connectivity), &overlay)
                .bind()
                .await
                .context("bind iroh endpoint")?;

        debug_assert_eq!(format!("{}", endpoint.id()), my_id_hex);

        // Don't block control-plane WS / IPC readiness on relay bring-up.
        {
            let ep = endpoint.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_secs(10), ep.online()).await {
                    Ok(()) => tracing::info!("endpoint online"),
                    Err(_) => match relay_auth_denied_detail(&ep) {
                        Some((url, reason)) => tracing::error!(
                            %url,
                            %reason,
                            "relay denied authentication (check relay auth token); continuing without relay"
                        ),
                        None => tracing::warn!("timed out waiting for relay; continuing"),
                    },
                }
            });
        }

        let members = TransportAuth::managed(&routes);
        #[cfg(feature = "serve")]
        let serves = ServeManager::new(membership.assigned_ipv4, members.clone());
        let pool = ConnPool::new(endpoint.clone(), TUNNEL_STREAM_ALPN);
        let tunnel_pool = ConnPool::with_shared_policy(endpoint.clone(), TUNNEL_ALPN, &pool);
        pool.set_transport_auth(members);
        pool.set_cloud_relay_urls(
            snapshot
                .connectivity_relays
                .iter()
                .filter(|r| r.metering)
                .map(|r| r.url.clone()),
        );
        let effective_config = cfg.effective_config.clone().unwrap_or_default();
        #[cfg(feature = "tunnel")]
        let tunnels = TunnelManager::new(pool.clone());
        #[cfg(feature = "send")]
        let inbox_policy = InboxPolicy::new(cfg.rights, &paths);
        #[cfg(feature = "send")]
        crate::send::delete_old_transfers(&paths, &inbox_policy).await;
        #[cfg(feature = "send")]
        let send = SendManager::open(
            paths.transfers_dir(),
            pool.clone(),
            routes.clone(),
            acl.clone(),
            my_id_hex.clone(),
            cfg.send.clone(),
            inbox_policy,
        )
        .await
        .context("open send manager")?;

        // Unowned transport: no task spawned. The owner runs
        // `PendingControl::transport.run(...)` explicitly.
        let pending = crate::ws_client::PendingControl::new(
            managed.control_url.clone(),
            my_id_hex.clone(),
            identity.signing_key.clone(),
        );
        let control_link = Some(pending.link());
        #[cfg(feature = "serve")]
        serves.set_client_tx(pending.client_tx.clone());
        #[cfg(feature = "send")]
        send.set_client_tx(pending.client_tx.clone());

        let _ = persisted;
        pool.set_keep_alive(cfg.keep_alive);

        let gossip = if cfg.enable_gossip {
            tracing::info!("Managed shared Gossip enabled");
            Some(iroh_gossip::net::Gossip::builder().spawn(endpoint.clone()))
        } else {
            None
        };

        Ok((
            Self {
                identity,
                persisted: PersistedState::Managed(managed),
                endpoint,
                pool,
                tunnel_pool,
                effective_config,
                routes,
                acl,
                revisions,
                self_ipv4: membership.assigned_ipv4,
                paths,
                #[cfg(feature = "serve")]
                serves,
                #[cfg(feature = "tunnel")]
                tunnels,
                #[cfg(feature = "send")]
                send,
                signed: Some(signed),
                control_link,
                #[cfg(feature = "direct")]
                direct_auth: None,
                #[cfg(feature = "direct")]
                direct: HashMap::new(),
                #[cfg(feature = "direct")]
                direct_relay: None,
                gossip,
                #[cfg(feature = "direct")]
                docs_engine: None,
                #[cfg(feature = "direct")]
                presence_tables: Arc::new(Mutex::new(HashMap::new())),
                shut_down: Default::default(),
            },
            Some(pending),
        ))
    }

    /// Leaves nothing open if it fails, so that the node can start again on
    /// another state in the same process.
    #[cfg(feature = "direct")]
    async fn bootstrap_direct(
        identity: AgentIdentity,
        persisted: PersistedState,
        paths: StatePaths,
        cfg: CoreNodeConfig,
    ) -> anyhow::Result<Self> {
        let mut opened = OpenedParts::default();
        let started = Self::start_direct(identity, persisted, paths, cfg, &mut opened).await;
        if started.is_err() {
            opened.close().await;
        }
        started
    }

    #[cfg(feature = "direct")]
    async fn start_direct(
        identity: AgentIdentity,
        persisted: PersistedState,
        paths: StatePaths,
        cfg: CoreNodeConfig,
        opened: &mut OpenedParts,
    ) -> anyhow::Result<Self> {
        let networks = persisted.direct_networks().to_vec();
        if networks.is_empty() {
            anyhow::bail!("no Direct networks joined");
        }

        let alpns = build_alpns(&cfg, true, true);
        let my_id_hex = identity.endpoint_id_hex();
        let primary = &networks[0];
        for d in &networks {
            let vk =
                verifying_key_from_hex(d.coordinator_verifying_key.as_deref().unwrap_or_default())
                    .with_context(|| format!("coordinator key for '{}'", d.network_name))?;
            verify_genesis(&vk, &d.genesis)?;
            verify_member_record(&vk, &d.self_record, d.network_epoch)
                .with_context(|| format!("self membership signature for '{}'", d.network_name))?;
            validate_member_against_genesis(&d.genesis, &d.self_record)?;
            if d.self_record.endpoint_id != my_id_hex {
                anyhow::bail!(
                    "self record mismatch for '{}'; re-join with a fresh invite",
                    d.network_name
                );
            }
        }
        for (a, b) in networks
            .iter()
            .enumerate()
            .flat_map(|(i, a)| networks.iter().skip(i + 1).map(move |b| (a, b)))
        {
            let pa = a.genesis.address_plan.peer_cidr;
            let pb = b.genesis.address_plan.peer_cidr;
            if pa.contains(&pb.network())
                || pa.contains(&pb.broadcast())
                || pb.contains(&pa.network())
                || pb.contains(&pa.broadcast())
            {
                anyhow::bail!(
                    "overlapping Direct networks '{}' ({}) and '{}' ({}); leave one",
                    a.network_name,
                    pa,
                    b.network_name,
                    pb
                );
            }
        }
        let self_ipv4 = primary.self_record.ipv4;

        let routes = RoutingTable::new();
        #[cfg(feature = "managed")]
        let revisions = Arc::new(crate::sync::ManagedRevisions::new(0, 0));
        // ACL/self identity uses primary network name; per-network policy applied via docs.
        let policy0 = tunnet_common::policy::PolicyBundle::default();
        let acl = AclEngine::new(
            SelfIdentity {
                endpoint_hex: my_id_hex.clone(),
                ip: self_ipv4,
                tags: vec![],
                network: primary.network_name.clone(),
            },
            routes.clone(),
            policy0,
        );

        let auth = AuthCache::new();
        for d in &networks {
            auth.insert(my_id_hex.clone(), d.network_id);
        }

        let relay_cells = crate::direct::load_relay_config_cells(&paths, &networks);
        let network_relay = crate::direct::combined_network_policy(relay_cells.values());
        let relay_resolution =
            crate::direct::resolve_startup_relay(&cfg.direct_relay, network_relay.as_ref())
                .context("resolve Direct relay policy")?;
        let connectivity = ConnectivityOptions::new(relay_resolution.policy.clone(), cfg.discovery);
        tracing::info!(
            relay = %crate::direct::describe_relay_policy(&connectivity.relay),
            network_relay = ?network_relay.as_ref().map(crate::direct::describe_relay_policy),
            mdns = connectivity.discovery.enable_mdns,
            lan_discovery = connectivity.discovery.enable_lan_discovery,
            dht = connectivity.discovery.enable_dht,
            "direct connectivity"
        );

        let secret = SecretKey::from_bytes(&identity.secret_bytes);
        let relay_filter = RelayPolicyFilter::new(connectivity.relay.clone());
        let builder = endpoint_builder(&connectivity)
            .secret_key(secret)
            .alpns(alpns)
            .hooks(DirectAuthHook::new(auth.clone()));
        let overlay: Vec<_> = networks
            .iter()
            .map(|d| d.genesis.address_plan.peer_cidr)
            .collect();
        let endpoint = apply_overlay_addr_filter(
            apply_connectivity_with_filter(builder, &connectivity, &relay_filter),
            &overlay,
        )
        .bind()
        .await
        .context("bind iroh endpoint (direct)")?;
        opened.endpoint = Some(endpoint.clone());
        let direct_relay = crate::direct::DirectRelayRuntime::new(
            cfg.direct_relay.clone(),
            endpoint.clone(),
            relay_filter,
            relay_cells.clone(),
            relay_resolution,
        );

        {
            let ep = endpoint.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_secs(10), ep.online()).await {
                    Ok(()) => tracing::info!("direct endpoint online"),
                    Err(_) => match relay_auth_denied_detail(&ep) {
                        Some((url, reason)) => tracing::error!(
                            %url,
                            %reason,
                            "relay denied authentication (check relay auth token); continuing without relay"
                        ),
                        None => tracing::warn!("timed out waiting for relay; continuing"),
                    },
                }
            });
        }

        let members = TransportAuth::direct(&auth, &routes);
        #[cfg(feature = "serve")]
        let serves = ServeManager::new(self_ipv4, members.clone());
        let pool = ConnPool::new(endpoint.clone(), TUNNEL_STREAM_ALPN);
        let tunnel_pool = ConnPool::with_shared_policy(endpoint.clone(), TUNNEL_ALPN, &pool);
        pool.set_transport_auth(members.clone());
        let effective_config = cfg.effective_config.clone().unwrap_or_default();
        pool.set_keep_alive(cfg.keep_alive);
        #[cfg(feature = "tunnel")]
        let tunnels = TunnelManager::new(pool.clone());

        let blobs = crate::direct::open_document_content(&paths, &networks).await?;
        opened.blobs = Some(blobs.clone());
        #[cfg(feature = "send")]
        let inbox_policy = InboxPolicy::new(cfg.rights, &paths);
        #[cfg(all(unix, feature = "send"))]
        crate::send::remove_half_imported_files(&blobs, &paths.blobs_dir(), &inbox_policy);

        let gossip = iroh_gossip::net::Gossip::builder().spawn(endpoint.clone());
        let docs_dir = paths.docs_root_dir();
        tunnet_common::persistence::create_private_dir_all(&docs_dir)?;
        let docs_engine = Docs::persistent(docs_dir)
            .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
            .await
            .context("spawn unified Docs engine")?;
        opened.docs = Some(docs_engine.clone());

        #[cfg(feature = "send")]
        let send = {
            let mgr = SendManager::open(
                paths.transfers_dir(),
                pool.clone(),
                routes.clone(),
                acl.clone(),
                my_id_hex.clone(),
                cfg.send.clone(),
                inbox_policy,
            )
            .await
            .context("open send manager")?;
            opened.send = Some(mgr.clone());
            mgr.serve_documents((*blobs).clone());
            if let Some(key) = primary.content_key.clone() {
                mgr.set_content_key(Some(key));
            }
            mgr.set_transport_auth(members);
            mgr
        };

        let mut direct_runtimes = HashMap::new();
        // Runtime networks that bootstrapped; persisted list keeps skipped ones so leave works.
        let mut persisted_networks = Vec::new();
        let mut new_documents = Vec::new();
        let mut skipped = Vec::new();
        let config = crate::TunnetConfig::load(&paths).unwrap_or_default();

        for mut direct in networks.into_iter() {
            let network_name = direct.network_name.clone();
            match bootstrap_one_direct_network(
                BootstrapOneArgs {
                    my_id_hex: &my_id_hex,
                    paths: &paths,
                    docs_engine: &docs_engine,
                    gossip: &gossip,
                    blobs: &blobs,
                    routes: &routes,
                    acl: &acl,
                    auth: &auth,
                    endpoint: &endpoint,
                    endpoint_signing_key: &identity.signing_key,
                    relay_config: relay_cells
                        .get(&direct.network_id)
                        .cloned()
                        .expect("a relay config cell per network"),
                    relay_runtime: &direct_relay,
                    opened: &mut opened.memberships,
                },
                &mut direct,
            )
            .await
            {
                Ok(parts) => {
                    if parts.new_document {
                        new_documents.push(direct.clone());
                    }
                    direct_runtimes.insert(
                        direct.network_id,
                        DirectNetworkRuntime {
                            docs: parts.docs,
                            firewall: parts.firewall,
                            spoof_tracker: parts.spoof_tracker,
                            state: direct.clone(),
                            discovery: parts.discovery,
                            presence: None,
                            authority: parts.authority,
                            ssh: tokio::sync::watch::Sender::new(
                                config.ssh_for_network(&network_name),
                            ),
                        },
                    );
                    persisted_networks.push(direct);
                }
                Err(e) => {
                    tracing::error!(
                        network = %network_name,
                        error = ?e,
                        "skipping Direct network (leave it or re-join with a fresh invite)"
                    );
                    // Nothing here processes its removals.
                    auth.forget_network(direct.network_id);
                    routes.remove_network(direct.network_id);
                    skipped.push(network_name);
                    persisted_networks.push(direct);
                }
            }
        }

        if direct_runtimes.is_empty() {
            let detail = if skipped.is_empty() {
                "no Direct networks joined".to_string()
            } else {
                format!(
                    "all Direct networks failed to start ({}); leave or re-join with `tunnet leave` / a fresh invite",
                    skipped.join(", ")
                )
            };
            anyhow::bail!("{detail}");
        }
        if !skipped.is_empty() {
            tracing::warn!(
                skipped = %skipped.join(","),
                active = direct_runtimes.len(),
                "started with some Direct networks skipped"
            );
        }

        // The docs bootstrap may have synced a newer relay config than the
        // persisted one the endpoint was built with.
        direct_relay.reapply().await;

        if !new_documents.is_empty() {
            let policy = crate::secret_store::SealPolicy::from_env_and_flag(false);
            crate::secret_store::change_agent(&paths, policy, |saved| {
                for started in new_documents {
                    if let Some(network) = saved.network_mut(started.network_id) {
                        network.doc_ticket = started.doc_ticket;
                        network.namespace_id = started.namespace_id;
                    }
                }
                Ok(())
            })?;
        }

        let contact = crate::direct::contact_id_from_endpoint(&endpoint.id());
        tracing::info!(%contact, networks = direct_runtimes.len(), "direct contact id");

        let _ = cfg.agent_version;
        Ok(Self {
            identity,
            persisted: PersistedState::Direct {
                networks: persisted_networks,
            },
            endpoint,
            pool,
            tunnel_pool,
            effective_config,
            routes,
            acl,
            #[cfg(feature = "managed")]
            revisions,
            self_ipv4,
            paths,
            #[cfg(feature = "serve")]
            serves,
            #[cfg(feature = "tunnel")]
            tunnels,
            #[cfg(feature = "send")]
            send,
            #[cfg(feature = "managed")]
            signed: None,
            #[cfg(feature = "managed")]
            control_link: None,
            direct_auth: Some(auth),
            direct: direct_runtimes,
            direct_relay: Some(direct_relay),
            gossip: Some(gossip),
            docs_engine: Some(docs_engine),
            presence_tables: Arc::new(Mutex::new(HashMap::new())),
            shut_down: Default::default(),
        })
    }

    /// Shared Gossip for presence / service-relay topics.
    pub fn shared_gossip(&self) -> Option<iroh_gossip::net::Gossip> {
        self.gossip.clone()
    }

    /// Says who is a member.
    pub fn transport_auth(&self) -> TransportAuth {
        #[cfg(feature = "direct")]
        if let Some(auth) = &self.direct_auth {
            return TransportAuth::direct(auth, &self.routes);
        }
        TransportAuth::managed(&self.routes)
    }

    pub fn endpoint_id_hex(&self) -> String {
        self.identity.endpoint_id_hex()
    }

    #[cfg(feature = "managed")]
    pub fn require_signed(&self) -> anyhow::Result<&SignedClient> {
        self.signed.as_ref().context(
            "this operation requires Managed mode (control plane client unavailable in Direct)",
        )
    }

    /// Close the endpoint and stop the docs engine and blob store, so their
    /// on-disk stores are released and the node can start again in the same
    /// process. Only the first call does anything.
    pub async fn shutdown(&self) {
        if self
            .shut_down
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        // They listen on an address that the next start may need.
        #[cfg(feature = "serve")]
        self.serves.shutdown().await;
        #[cfg(feature = "tunnel")]
        self.tunnels.shutdown().await;
        #[cfg(feature = "direct")]
        for net in self.direct.values() {
            net.docs.stop();
        }
        #[cfg(feature = "direct")]
        if let Some(docs) = &self.docs_engine {
            iroh::protocol::ProtocolHandler::shutdown(docs).await;
        }
        #[cfg(feature = "send")]
        self.send.shutdown().await;
        self.endpoint.close().await;
    }
}

/// What a Direct node has opened so far.
#[cfg(feature = "direct")]
#[derive(Default)]
struct OpenedParts {
    endpoint: Option<Endpoint>,
    blobs: Option<iroh_blobs::store::fs::FsStore>,
    docs: Option<Docs>,
    #[cfg(feature = "send")]
    send: Option<SendManager>,
    memberships: Vec<DocsMembership>,
}

#[cfg(feature = "direct")]
impl OpenedParts {
    async fn close(self) {
        // Before the document stops answering.
        for membership in &self.memberships {
            membership.stop();
        }
        if let Some(docs) = self.docs {
            iroh::protocol::ProtocolHandler::shutdown(&docs).await;
        }
        if let Some(blobs) = self.blobs {
            blobs.shutdown().await.ok();
        }
        #[cfg(feature = "send")]
        if let Some(send) = self.send {
            send.shutdown().await;
        }
        if let Some(endpoint) = self.endpoint {
            endpoint.close().await;
        }
    }
}

#[cfg(any(feature = "managed", feature = "direct"))]
fn build_alpns(cfg: &CoreNodeConfig, direct: bool, enable_gossip: bool) -> Vec<Vec<u8>> {
    let mut alpns: Vec<Vec<u8>> = vec![TUNNEL_STREAM_ALPN.to_vec()];
    if cfg.advertise_datagram_alpn {
        alpns.push(TUNNEL_ALPN.to_vec());
    }
    if cfg.advertise_recording_alpn {
        #[cfg(feature = "recording")]
        alpns.push(tunnet_common::RECORDING_ALPN.to_vec());
        #[cfg(not(feature = "recording"))]
        tracing::warn!("advertise_recording_alpn set but `recording` feature disabled");
    }
    #[cfg(feature = "send")]
    {
        alpns.push(tunnet_common::SEND_ALPN.to_vec());
        alpns.push(iroh_blobs::ALPN.to_vec());
    }
    if direct {
        #[cfg(feature = "direct")]
        {
            alpns.push(AUTH_ALPN.to_vec());
            alpns.push(JOIN_ALPN.to_vec());
            alpns.push(CONNECT_ALPN.to_vec());
            alpns.push(iroh_gossip::ALPN.to_vec());
            alpns.push(iroh_docs::ALPN.to_vec());
        }
    } else if enable_gossip {
        alpns.push(iroh_gossip::ALPN.to_vec());
    }
    alpns
}

#[cfg(feature = "direct")]
struct BootstrapOneArgs<'a> {
    my_id_hex: &'a str,
    paths: &'a StatePaths,
    docs_engine: &'a Docs,
    gossip: &'a iroh_gossip::net::Gossip,
    blobs: &'a iroh_blobs::store::fs::FsStore,
    routes: &'a RoutingTable,
    acl: &'a AclEngine,
    auth: &'a AuthCache,
    endpoint: &'a Endpoint,
    endpoint_signing_key: &'a ed25519_dalek::SigningKey,
    relay_config: crate::direct::RelayConfigCell,
    relay_runtime: &'a Arc<crate::direct::DirectRelayRuntime>,
    opened: &'a mut Vec<DocsMembership>,
}

#[cfg(feature = "direct")]
struct BootstrappedNetwork {
    docs: DocsMembership,
    firewall: crate::direct::FirewallEngine,
    spoof_tracker: crate::direct::SpoofTracker,
    discovery: crate::direct::DiscoveryHandle,
    /// Whether the ticket or the namespace of the document has yet to be saved.
    new_document: bool,
    authority: Option<Arc<DirectAuthority>>,
}

#[cfg(feature = "direct")]
async fn bootstrap_one_direct_network(
    args: BootstrapOneArgs<'_>,
    direct: &mut DirectState,
) -> anyhow::Result<BootstrappedNetwork> {
    let net_ipv4 = direct.self_record.ipv4;
    validate_member_against_genesis(&direct.genesis, &direct.self_record)?;

    let fw_cfg = crate::agent_config::load_firewall_for(args.paths, &direct.network_name);
    let policy = tunnet_common::policy::PolicyBundle::default();
    let firewall =
        crate::direct::FirewallEngine::from_config(&fw_cfg, net_ipv4, args.my_id_hex.to_string());
    let spoof_tracker = crate::direct::SpoofTracker::new();

    let coordinator_signing_key = direct
        .coordinator_signing_key
        .as_ref()
        .map(|h| signing_key_from_hex(h))
        .transpose()
        .with_context(|| {
            format!(
                "parse coordinator signing key for '{}'",
                direct.network_name
            )
        })?;
    let coordinator_verifying_key = direct.coordinator_verifying_key.clone().unwrap_or_default();
    let content_key = direct.content_key.clone().unwrap_or_default();
    match &direct.network_grant {
        Some(g) => {
            if let Err(e) = serde_json::from_str::<NetworkGrant>(g) {
                if direct.coordinator {
                    tracing::error!(
                        network = %direct.network_name,
                        ?e,
                        "failed to parse network_grant; using self_record grant"
                    );
                } else {
                    anyhow::bail!("corrupt network_grant ({e}); re-join with a fresh invite");
                }
            }
        }
        None => {
            if !direct.coordinator {
                anyhow::bail!("missing network_grant; re-join with a fresh invite");
            }
            tracing::warn!(
                network = %direct.network_name,
                "coordinator missing network_grant; using self_record grant"
            );
        }
    }

    // Before anything runs: without it, the network does not start.
    let authority = if direct.coordinator {
        Some(Arc::new(DirectAuthority::load(
            args.paths,
            direct.network_id,
            direct.genesis.clone(),
            direct.topic_hash.clone(),
        )?))
    } else {
        None
    };

    if let Some(coord) = &direct.coordinator_endpoint_id
        && coord != args.my_id_hex
    {
        // This node already trusts its network's coordinator from genesis; seed AuthCache
        // so outbound docs/gossip/blobs sync to the coordinator passes DirectAuthHook.
        args.auth.insert(coord.clone(), direct.network_id);
    }

    let (docs, new_ticket, namespace) = DocsMembership::bootstrap(DocsBootstrap {
        docs: args.docs_engine.clone(),
        gossip: args.gossip.clone(),
        paths: args.paths,
        direct,
        self_endpoint_id: args.my_id_hex,
        coordinator_signing_key,
        endpoint_signing_key: args.endpoint_signing_key.clone(),
        coordinator_verifying_key,
        content_key: content_key.clone(),
        blobs: args.blobs.clone(),
        routes: args.routes.clone(),
        acl: args.acl.clone(),
        auth: args.auth.clone(),
        policy,
        firewall: Some(firewall.clone()),
        dns: crate::load_dns(args.paths),
        relay_config: args.relay_config,
        relay_runtime: Some(args.relay_runtime.clone()),
        authority: authority.as_deref().cloned(),
        catch_up_limits: Default::default(),
    })
    .await
    .with_context(|| {
        format!(
            "bootstrap iroh-docs membership for '{}'",
            direct.network_name
        )
    })?;

    args.opened.push(docs.clone());

    let mut new_document = false;
    if let Some(ticket) = new_ticket {
        direct.doc_ticket = Some(ticket);
        new_document = true;
    }
    if direct.namespace_id.as_ref() != Some(&namespace) {
        direct.namespace_id = Some(namespace);
        new_document = true;
    }
    // The membership has saved it.
    let live_record = docs.self_record();
    if live_record.grant.network_epoch > direct.self_record.grant.network_epoch
        || (live_record.grant.network_epoch == direct.self_record.grant.network_epoch
            && live_record.sequence > direct.self_record.sequence)
    {
        direct.network_epoch = direct.network_epoch.max(live_record.grant.network_epoch);
        direct.network_grant = Some(serde_json::to_string(&live_record.grant)?);
        direct.self_record = live_record;
    }

    let discovery = spawn_discovery(
        direct.topic_hash.clone(),
        args.my_id_hex.to_string(),
        docs.peers(),
    );
    spawn_seed_auth(args.endpoint.clone(), args.auth.clone(), &docs);

    Ok(BootstrappedNetwork {
        docs,
        firewall,
        spoof_tracker,
        discovery,
        new_document,
        authority,
    })
}

#[cfg(all(test, feature = "local_api"))]
mod tests {
    use iroh_blobs::Hash;
    use iroh_blobs::format::collection::Collection;
    use iroh_blobs::store::fs::FsStore;

    use super::*;
    use crate::local_api::test_support::{coordinated_network, offline_config};
    use crate::secret_store::{SealPolicy, load_agent, persist_agent};

    /// A node that coordinates the networks `home` and `other` and never ran.
    struct NewNode {
        dir: tempfile::TempDir,
        paths: StatePaths,
        identity: AgentIdentity,
        networks: Vec<DirectState>,
    }

    impl NewNode {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let identity = AgentIdentity::generate();
            let home = coordinated_network(&identity, "home", &[]);
            let other = coordinated_network(&identity, "other", std::slice::from_ref(&home));
            let node = Self {
                paths: StatePaths::from_dir(dir.path().join("state")),
                dir,
                identity,
                networks: vec![home, other],
            };
            node.save(node.networks.clone());
            node
        }

        fn save(&self, networks: Vec<DirectState>) {
            let policy = SealPolicy {
                allow_encrypt: false,
            };
            let state = PersistedState::Direct { networks };
            persist_agent(&self.paths, &self.identity, state, policy).unwrap();
        }

        /// Starts on what [`Self::new`] saved.
        async fn start(&self, opened: &mut OpenedParts) -> anyhow::Result<CoreNode> {
            self.start_on(self.networks.clone(), opened).await
        }

        async fn start_on(
            &self,
            networks: Vec<DirectState>,
            opened: &mut OpenedParts,
        ) -> anyhow::Result<CoreNode> {
            let config = offline_config(&self.dir, ProcessRights::Ordinary);
            CoreNode::start_direct(
                self.identity.clone(),
                PersistedState::Direct { networks },
                self.paths.clone(),
                config,
                opened,
            )
            .await
        }
    }

    #[tokio::test]
    async fn a_start_does_not_undo_what_was_saved_since_it_read_the_state() {
        let node = NewNode::new();
        // `other` is left, and `home` changes.
        let mut home = node.networks[0].clone();
        home.auto_accept_firewall = true;
        home.self_record.sequence += 1;
        node.save(vec![home.clone()]);

        let started = node.start(&mut OpenedParts::default()).await.unwrap();
        started.shutdown().await;

        let policy = SealPolicy::from_env_and_flag(false);
        let (_, saved, _) = load_agent(&node.paths, policy).unwrap();
        let [saved] = saved.direct_networks() else {
            panic!("the network that was left came back");
        };
        assert!(saved.auto_accept_firewall);
        assert_eq!(saved.self_record.sequence, home.self_record.sequence);
        assert!(saved.doc_ticket.is_some() && saved.namespace_id.is_some());
    }

    /// Whether the background tasks of a membership were told to end.
    fn is_stopped(membership: &DocsMembership) -> bool {
        membership.stopping().is_cancelled()
    }

    /// Fails to start late, and returns what is still to be closed.
    async fn fail_to_start(node: &NewNode) -> OpenedParts {
        // The tickets of the new documents cannot be saved.
        std::fs::remove_file(node.paths.state_file()).unwrap();
        std::fs::create_dir_all(node.paths.state_file().join("in the way")).unwrap();

        let mut opened = OpenedParts::default();
        assert!(node.start(&mut opened).await.is_err());
        opened
    }

    /// The next start in this process would wait for them forever.
    #[tokio::test]
    async fn a_start_that_fails_closes_the_stores_it_opened() {
        let node = NewNode::new();
        let opened = fail_to_start(&node).await;
        // A deletion or a connection may still hold on to it.
        let _in_use = opened.send.clone().unwrap();

        opened.close().await;

        for dir in [node.paths.blobs_dir(), node.paths.transfers_dir()] {
            let database = std::fs::File::open(dir.join("blobs.db")).unwrap();
            assert!(database.try_lock().is_ok(), "{} is open", dir.display());
        }
    }

    #[tokio::test]
    async fn a_start_that_fails_stops_the_memberships_it_opened() {
        let node = NewNode::new();
        let opened = fail_to_start(&node).await;
        let memberships = opened.memberships.clone();
        opened.close().await;

        assert_eq!(memberships.len(), 2);
        assert!(memberships.iter().all(is_stopped));
    }

    #[tokio::test]
    async fn a_network_that_does_not_start_has_no_membership_running() {
        let node = NewNode::new();
        let [home, other] = [0, 1].map(|index| node.networks[index].network_id);
        let authority = node.paths.authority_file(other);
        std::fs::create_dir_all(authority.parent().unwrap()).unwrap();
        std::fs::write(authority, "damaged").unwrap();

        let mut opened = OpenedParts::default();
        let started = node.start(&mut opened).await.unwrap();

        assert!(started.direct.contains_key(&home) && !started.direct.contains_key(&other));
        let running = opened.memberships.iter().filter(|m| !is_stopped(m));
        let running: Vec<_> = running.map(DocsMembership::network_id).collect();
        assert_eq!(running, [home]);
        started.shutdown().await;
    }

    /// An administrator may write there all the same, so this proves nothing as root.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_coordinator_starts_although_it_cannot_save_its_join_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let node = NewNode::new();
        let started = node.start(&mut OpenedParts::default()).await.unwrap();
        started.shutdown().await;
        let policy = SealPolicy::from_env_and_flag(false);
        let (_, saved, _) = load_agent(&node.paths, policy).unwrap();
        let authority = node.paths.authority_file(node.networks[0].network_id);
        let dir = authority.parent().unwrap();
        let set_mode = |mode| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };

        set_mode(0o500);
        let networks = saved.direct_networks().to_vec();
        let started = node.start_on(networks, &mut OpenedParts::default()).await;
        set_mode(0o700);

        let started = started.unwrap();
        assert_eq!(started.direct.len(), 2);
        started.shutdown().await;
    }

    /// Nothing would take them away if one of them was removed.
    #[tokio::test]
    async fn a_network_that_fails_late_leaves_nobody_with_access() {
        let node = NewNode::new();
        let [home, other] = [0, 1].map(|index| node.networks[index].network_id);
        let member = AgentIdentity::generate().endpoint_id_hex();
        let started = node.start(&mut OpenedParts::default()).await.unwrap();
        for network_id in [home, other] {
            let docs = started.docs_for(network_id).unwrap();
            let plan = docs.genesis().unwrap().address_plan;
            let entry = crate::direct::MembershipEntry {
                endpoint_id: member.clone(),
                hostname: "member".into(),
                ipv4: plan.peer_cidr.hosts().nth(1).unwrap(),
                tags: vec![],
                joined_at: jiff::Timestamp::now(),
                coordinator: false,
                status: "active".into(),
                ssh_host_key: None,
            };
            docs.admit_peer(&entry).await.unwrap();
        }
        started.shutdown().await;
        let policy = SealPolicy::from_env_and_flag(false);
        let (_, saved, _) = load_agent(&node.paths, policy).unwrap();

        crate::direct::membership::FAILS_TO_SYNC.set(Some(other));
        let mut opened = OpenedParts::default();
        let networks = saved.direct_networks().to_vec();
        let started = node.start_on(networks, &mut opened).await.unwrap();

        assert!(started.direct.contains_key(&home) && !started.direct.contains_key(&other));
        let auth = started.direct_auth.as_ref().unwrap();
        assert_eq!(auth.networks_for(&member), [home]);
        assert_eq!(auth.networks_for(&node.identity.endpoint_id_hex()), [home]);
        assert!(started.routes.lookup_endpoint_in(home, &member).is_some());
        assert!(started.routes.lookup_endpoint_in(other, &member).is_none());
        started.shutdown().await;
    }

    fn member_of(docs: &DocsMembership, endpoint_id: &str) -> crate::direct::MembershipEntry {
        let plan = docs.genesis().unwrap().address_plan;
        let taken = docs.snapshot_members();
        let is_free = |ipv4: &_| taken.iter().all(|member| member.ipv4 != *ipv4);
        // The coordinator holds the first.
        let ipv4 = plan.peer_cidr.hosts().skip(1).find(is_free).unwrap();
        crate::direct::MembershipEntry {
            endpoint_id: endpoint_id.into(),
            hostname: format!("member-{}", &endpoint_id[..8]),
            ipv4,
            tags: vec![],
            joined_at: jiff::Timestamp::now(),
            coordinator: false,
            status: "active".into(),
            ssh_host_key: None,
        }
    }

    impl NewNode {
        fn saved_networks(&self) -> Vec<DirectState> {
            let policy = SealPolicy::from_env_and_flag(false);
            let (_, saved, _) = load_agent(&self.paths, policy).unwrap();
            saved.direct_networks().to_vec()
        }

        /// Starts on what is saved now.
        async fn start_again(&self) -> CoreNode {
            let opened = &mut OpenedParts::default();
            self.start_on(self.saved_networks(), opened).await.unwrap()
        }

        /// The content that the documents refer to, while the node is stopped.
        fn document_content(&self) -> Vec<Hash> {
            let path = self.paths.docs_root_dir().join("docs.redb");
            let mut store = iroh_docs::store::Store::persistent(path).unwrap();
            let content = store.content_hashes().unwrap();
            content.map(Result::unwrap).collect()
        }

        /// What the store of the documents holds of `content`, while the node is
        /// stopped.
        async fn stored(&self, content: &[Hash]) -> Vec<Hash> {
            let store = FsStore::load(self.paths.blobs_dir()).await.unwrap();
            let mut stored = Vec::new();
            for hash in content {
                if store.get_bytes(*hash).await.is_ok() {
                    stored.push(*hash);
                }
            }
            store.shutdown().await.unwrap();
            stored
        }
    }

    struct OldTransfers {
        ended: Vec<Hash>,
        pinned: Vec<Hash>,
    }

    /// Leaves in the store what v0.10.5 does.
    async fn transfer_with_v0_10_5(paths: &StatePaths) -> OldTransfers {
        std::fs::create_dir_all(paths.blobs_dir()).unwrap();
        let store = FsStore::load(paths.blobs_dir()).await.unwrap();
        let mut ended = Vec::new();
        for size in [100, 100_000] {
            let sent = store.add_bytes(vec![b's'; size]).await.unwrap();
            let transfer_id = Uuid::new_v4().to_string();
            let tags = store.tags();
            tags.set(transfer_id, sent.hash_and_format()).await.unwrap();
            ended.push(sent.hash);
            let received = store.add_bytes(vec![b'r'; size]).temp_tag().await.unwrap();
            ended.push(received.hash());
        }
        let photo = store.add_bytes(vec![b'p'; 100_000]).temp_tag().await;
        let photo = photo.unwrap().hash();
        let album = [("photo".to_string(), photo)].into_iter();
        let album = album.collect::<Collection>().store(&store).await.unwrap();
        let pin = format!("pin-{}", Uuid::new_v4());
        let tags = store.tags();
        tags.set(pin, album.hash_and_format()).await.unwrap();
        store.shutdown().await.unwrap();
        OldTransfers {
            ended,
            pinned: vec![photo, album.hash()],
        }
    }

    #[tokio::test]
    async fn a_start_deletes_the_transfers_of_an_earlier_version_and_nothing_else() {
        let node = NewNode::new();
        let started = node.start(&mut OpenedParts::default()).await.unwrap();
        let member = AgentIdentity::generate().endpoint_id_hex();
        for docs in started.direct.values().map(|network| &network.docs) {
            docs.admit_peer(&member_of(docs, &member)).await.unwrap();
        }
        started.shutdown().await;
        let documents = node.document_content();
        assert!(!documents.is_empty());
        let old = transfer_with_v0_10_5(&node.paths).await;

        let started = node.start_again().await;

        for docs in started.direct.values().map(|network| &network.docs) {
            assert!(docs.is_member(&member.parse().unwrap()));
        }
        started.shutdown().await;
        assert_eq!(node.stored(&documents).await, documents);
        assert_eq!(node.stored(&old.pinned).await, old.pinned);
        assert_eq!(node.stored(&old.ended).await, []);
    }

    #[tokio::test]
    async fn no_start_deletes_content_of_a_document() {
        let node = NewNode::new();
        let mut members = Vec::new();
        let mut started = node.start(&mut OpenedParts::default()).await.unwrap();
        for round in 0..4 {
            for docs in started.direct.values().map(|network| &network.docs) {
                let member = AgentIdentity::generate().endpoint_id_hex();
                docs.admit_peer(&member_of(docs, &member)).await.unwrap();
                members.push((docs.network_id(), member));
            }
            if round == 2 {
                // Signs everyone again, so older content is not needed any more.
                let (network_id, removed) = members.remove(0);
                let docs = &started.direct[&network_id].docs;
                docs.kick_peer(&removed).await.unwrap();
            }
            started.shutdown().await;
            let documents = node.document_content();
            assert_eq!(node.stored(&documents).await, documents, "round {round}");

            // One of them does not start, and must be able to later.
            if round == 1 {
                let failing = node.networks[1].network_id;
                crate::direct::membership::FAILS_TO_SYNC.set(Some(failing));
                started = node.start_again().await;
                assert_eq!(started.direct.len(), 1);
                started.shutdown().await;
                crate::direct::membership::FAILS_TO_SYNC.set(None);
                assert_eq!(node.stored(&documents).await, documents, "a failed start");
            }
            started = node.start_again().await;
            for (network_id, member) in &members {
                let docs = &started.direct[network_id].docs;
                assert!(docs.is_member(&member.parse().unwrap()), "round {round}");
            }
        }
        started.shutdown().await;
    }

    /// Its content may still be needed, for example once a backup is restored.
    #[tokio::test]
    async fn a_start_deletes_nothing_if_a_document_is_missing() {
        let node = NewNode::new();
        let started = node.start(&mut OpenedParts::default()).await.unwrap();
        started.shutdown().await;
        let documents = node.document_content();
        let old = transfer_with_v0_10_5(&node.paths).await;
        std::fs::remove_file(node.paths.docs_root_dir().join("docs.redb")).unwrap();

        let mut opened = OpenedParts::default();
        let started = node.start_on(node.saved_networks(), &mut opened).await;

        match started {
            Ok(started) => started.shutdown().await,
            Err(_) => opened.close().await,
        }
        assert_eq!(node.stored(&documents).await, documents);
        assert_eq!(node.stored(&old.ended).await, old.ended);
    }

    #[tokio::test]
    async fn the_coordinator_of_a_network_that_does_not_start_has_no_access() {
        let node = NewNode::new();
        let coordinator = AgentIdentity::generate().endpoint_id_hex();
        let mut networks = node.networks.clone();
        networks[1].coordinator_endpoint_id = Some(coordinator.clone());
        networks[1].doc_ticket = Some("damaged".into());

        let started = node.start_on(networks, &mut OpenedParts::default()).await;

        let started = started.unwrap();
        assert_eq!(started.direct.len(), 1);
        assert!(!started.direct_auth.as_ref().unwrap().contains(&coordinator));
        started.shutdown().await;
    }
}
