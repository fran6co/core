//! Direct-mode membership via [iroh-docs](https://github.com/n0-computer/iroh-docs).
//!
//! One document per Direct network. Keys:
//! - `meta/genesis` - network genesis (signed)
//! - `meta/epoch` - current network epoch (signed)
//! - `meta/name` - optional display metadata
//! - `peers/<endpoint_id>/record` - signed [`SignedMemberRecord`] JSON
//! - `peers/<endpoint_id>/metadata` - endpoint-signed mutable metadata
//! - `revocations/<endpoint_id>` - signed [`Revocation`] JSON
//! - `policy/v1/bundle` - coordinator firewall policy bundle
//! - `config/relays` - coordinator-signed [`SignedRelayConfig`] JSON

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context;
use arc_swap::ArcSwap;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use iroh::protocol::ProtocolHandler;
use iroh::{EndpointAddr, EndpointId};
use iroh_blobs::store::fs::FsStore;
use iroh_docs::api::Doc;
use iroh_docs::api::protocol::{AddrInfoOptions, ShareMode};
use iroh_docs::engine::LiveEvent;
use iroh_docs::protocol::Docs;
use iroh_docs::store::Query;
use iroh_docs::{AuthorId, DocTicket, NamespaceId};
use iroh_gossip::net::Gossip;
use jiff::Timestamp;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tunnet_common::DnsConfig;
use uuid::Uuid;

use crate::acl::AclEngine;
use crate::direct::auth::AuthCache;
use crate::direct::grants::{
    EpochRecord, Genesis, MEMBER_METADATA_SCHEMA_VERSION, MEMBER_SCHEMA_VERSION, MemberRole,
    NetworkGrant, Revocation, SignedMemberMetadata, SignedMemberRecord, grant_expiry, sign_epoch,
    sign_grant, sign_member_metadata, sign_member_record, sign_revocation,
    validate_member_against_genesis, verify_epoch, verify_genesis, verify_member_metadata,
    verify_member_record, verify_revocation, verifying_key_from_hex,
};
use crate::direct::relay_docs::{
    KnownRelayConfig, RELAY_CONFIG_KEY, RelayConfigCell, SignedRelayConfig, persist_relay_config,
    select_relay_config, sign_relay_config,
};
use crate::routing::RoutingTable;
use crate::state::{DirectState, StatePaths};

fn peers_for_sync(
    nodes: Vec<EndpointAddr>,
    self_endpoint_id: &str,
    relay_policy: &tunnet_common::EffectiveRelayPolicy,
) -> Vec<EndpointAddr> {
    let self_id = EndpointId::from_str(self_endpoint_id).ok();
    nodes
        .into_iter()
        .filter(|n| self_id.is_none_or(|id| n.id != id))
        .map(|n| super::connectivity::restrict_dial_relays(n, relay_policy))
        .collect()
}

async fn open_membership_replica(
    docs: &Docs,
    direct: &DirectState,
    self_endpoint_id: &str,
    relay_policy: &tunnet_common::EffectiveRelayPolicy,
) -> anyhow::Result<(Doc, Option<String>, Option<String>)> {
    if let Some(ticket_str) = &direct.doc_ticket {
        let ticket = DocTicket::from_str(ticket_str).context("parse doc_ticket")?;
        let capability = ticket.capability;
        let peers = peers_for_sync(ticket.nodes, self_endpoint_id, relay_policy);
        if !peers.is_empty() {
            let (doc, _events) = docs
                .import_and_subscribe(DocTicket::new(capability, peers))
                .await
                .context("import doc ticket")?;
            let ns = doc.id().to_string();
            return Ok((doc, None, Some(ns)));
        }
        if let Some(ns) = &direct.namespace_id {
            let id = NamespaceId::from_str(ns).context("parse namespace_id")?;
            if let Some(doc) = docs
                .open(id)
                .await
                .context("open namespace on unified docs engine")?
            {
                return Ok((doc, None, Some(ns.clone())));
            }
        }
        let doc = docs
            .import_namespace(capability)
            .await
            .context("import namespace from self-only doc ticket")?;
        let ns = doc.id().to_string();
        return Ok((doc, None, Some(ns)));
    }

    if let Some(ns) = &direct.namespace_id {
        let id = NamespaceId::from_str(ns).context("parse namespace_id")?;
        let doc = docs
            .open(id)
            .await
            .context("open namespace on unified docs engine")?
            .context("namespace not found in unified docs store; re-join with a fresh invite")?;
        return Ok((doc, None, Some(ns.clone())));
    }

    if direct.coordinator {
        let doc = docs.create().await.context("create membership doc")?;
        let ticket = doc
            .share(ShareMode::Write, AddrInfoOptions::RelayAndAddresses)
            .await
            .context("share new doc")?;
        let ns = doc.id().to_string();
        return Ok((doc, Some(ticket.to_string()), Some(ns)));
    }

    anyhow::bail!(
        "Direct join state is missing doc_ticket; re-run `tunnet join` with a fresh invite"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MembershipEntry {
    pub endpoint_id: String,
    pub hostname: String,
    pub ipv4: Ipv4Addr,
    #[serde(default)]
    pub tags: Vec<String>,
    pub joined_at: Timestamp,
    #[serde(default)]
    pub coordinator: bool,
    #[serde(default = "default_active")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
}

fn default_active() -> String {
    "active".into()
}

fn genesis_key() -> Bytes {
    Bytes::from("meta/genesis")
}

fn epoch_key() -> Bytes {
    Bytes::from("meta/epoch")
}

fn meta_key(field: &str) -> Bytes {
    Bytes::from(format!("meta/{field}"))
}

fn record_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("peers/{endpoint_id}/record"))
}

fn metadata_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("peers/{endpoint_id}/metadata"))
}

fn revocation_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("revocations/{endpoint_id}"))
}

#[derive(Debug, Clone)]
struct StoredMember {
    sequence: u64,
    entry: MembershipEntry,
}

fn is_newer_self_record(candidate: &SignedMemberRecord, current: &SignedMemberRecord) -> bool {
    candidate.grant.network_epoch > current.grant.network_epoch
        || (candidate.grant.network_epoch == current.grant.network_epoch
            && candidate.sequence > current.sequence)
}

static STATE_PERSIST_LOCK: Mutex<()> = Mutex::new(());

fn persist_adopted_self_record(
    paths: &StatePaths,
    network_id: Uuid,
    record: &SignedMemberRecord,
) -> anyhow::Result<()> {
    if !paths.state_file().exists() || !paths.secrets_file().exists() {
        return Ok(());
    }
    let _guard = STATE_PERSIST_LOCK.lock();
    let policy = crate::secret_store::SealPolicy::from_env_and_flag(false);
    let (identity, mut persisted, _tier) = crate::secret_store::load_agent(paths, policy)?;
    let Some(networks) = persisted.direct_networks_mut() else {
        return Ok(());
    };
    let Some(direct) = networks.iter_mut().find(|d| d.network_id == network_id) else {
        return Ok(());
    };
    if !is_newer_self_record(record, &direct.self_record)
        && direct.network_epoch >= record.grant.network_epoch
    {
        return Ok(());
    }
    direct.self_record = record.clone();
    direct.network_epoch = direct.network_epoch.max(record.grant.network_epoch);
    direct.network_grant = Some(serde_json::to_string(&record.grant)?);
    crate::secret_store::persist_agent(paths, &identity, persisted, policy)?;
    Ok(())
}

/// Live Direct membership document (iroh-docs) plus protocol handlers for accept.
#[derive(Clone)]
pub struct DocsMembership {
    inner: Arc<DocsInner>,
}

struct DocsInner {
    docs: Docs,
    gossip: Gossip,
    blobs: FsStore,
    doc: Doc,
    author: AuthorId,
    members: Mutex<HashMap<String, StoredMember>>,
    self_record: Mutex<SignedMemberRecord>,
    grant_tx: tokio::sync::watch::Sender<Option<NetworkGrant>>,
    network_id: Uuid,
    network_name: String,
    genesis: parking_lot::RwLock<Option<Genesis>>,
    topic_hash: String,
    coordinator_signing_key: Option<SigningKey>,
    endpoint_signing_key: SigningKey,
    coordinator_verifying_key: String,
    network_epoch: Arc<AtomicU64>,
    content_key: String,
    revoked: Arc<Mutex<HashSet<String>>>,
    hostname: String,
    auto_accept_firewall: bool,
    self_endpoint_id: String,
    paths: StatePaths,
    firewall: Option<crate::direct::FirewallEngine>,
    dns: Arc<ArcSwap<DnsConfig>>,
    /// Shared with [`crate::direct::spawn_seed_auth`] so membership updates refresh dials.
    seed_peers: Arc<Mutex<Vec<String>>>,
    coordinator_endpoint_id: Option<String>,
    /// Fired after live membership sync (docs events). The agent uses it to
    /// reconcile connection pools: no polling timers for auth changes.
    change_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Newest verified `config/relays`, seeded from the persisted copy so a
    /// node that cannot sync keeps its last known relays. Shared with the
    /// relay runtime.
    relay_config: RelayConfigCell,
    /// Re-applied whenever `relay_config` changes. Holds no docs, so no cycle.
    relay_runtime: Option<Arc<crate::direct::DirectRelayRuntime>>,
    /// Serialises relay publishes so two cannot pick the same sequence.
    relay_publish: tokio::sync::Mutex<()>,
    /// Serialises kicks so concurrent kicks cannot reuse an epoch or sequence.
    kick_lock: tokio::sync::Mutex<()>,
    /// Stops the live-event task, including work in flight, at node shutdown.
    live_events: tokio_util::sync::CancellationToken,
}

/// Inputs for [`DocsMembership::bootstrap`].
pub struct DocsBootstrap<'a> {
    pub docs: Docs,
    pub gossip: Gossip,
    pub paths: &'a StatePaths,
    pub direct: &'a DirectState,
    pub self_endpoint_id: &'a str,
    pub coordinator_signing_key: Option<SigningKey>,
    pub endpoint_signing_key: SigningKey,
    pub coordinator_verifying_key: String,
    pub content_key: String,
    pub blobs: FsStore,
    pub routes: RoutingTable,
    pub acl: AclEngine,
    pub auth: AuthCache,
    pub policy: tunnet_common::policy::PolicyBundle,
    pub firewall: Option<crate::direct::FirewallEngine>,
    pub dns: DnsConfig,
    pub seed_peers: Arc<Mutex<Vec<String>>>,
    /// Seeded with the persisted relay config; updated on every sync.
    pub relay_config: RelayConfigCell,
    /// Relay runtime to re-apply when the relay config changes.
    pub relay_runtime: Option<Arc<crate::direct::DirectRelayRuntime>>,
}

/// Non-owning handle to a [`DocsMembership`].
#[derive(Clone)]
pub struct WeakDocsMembership(std::sync::Weak<DocsInner>);

impl WeakDocsMembership {
    pub fn upgrade(&self) -> Option<DocsMembership> {
        self.0.upgrade().map(|inner| DocsMembership { inner })
    }
}

impl DocsMembership {
    /// Lets an embedder (and the leak test) check the membership is released
    /// after shutdown without keeping it alive.
    pub fn downgrade(&self) -> WeakDocsMembership {
        WeakDocsMembership(Arc::downgrade(&self.inner))
    }

    /// Stop the live-event task. Called by node shutdown.
    pub(crate) fn stop_live_events(&self) {
        self.inner.live_events.cancel();
    }

    pub fn docs_protocol(&self) -> Docs {
        self.inner.docs.clone()
    }

    pub fn gossip(&self) -> Gossip {
        self.inner.gossip.clone()
    }

    pub fn namespace_id(&self) -> NamespaceId {
        self.inner.doc.id()
    }

    pub fn network_epoch(&self) -> u64 {
        self.inner.network_epoch.load(Ordering::Relaxed)
    }

    pub fn revoked_snapshot(&self) -> HashSet<String> {
        self.inner.revoked.lock().clone()
    }

    /// Register a hook fired after live membership sync. Used to reconcile
    /// connection pools without polling.
    pub fn set_change_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.change_hook.lock() = Some(hook);
    }

    fn fire_change_hook(&self) {
        if let Some(hook) = self.inner.change_hook.lock().clone() {
            hook();
        }
    }

    /// Drop Grant AUTH for peers the doc now lists as revoked/kicked, so the
    /// transport gate closes for them on the next event (not on a timer).
    pub fn evict_revoked_from_auth(&self, auth: &AuthCache) {
        let network_id = self.inner.network_id;
        for id in self.revoked_snapshot() {
            auth.remove_network(&id, network_id);
        }
    }

    pub fn coordinator_verifying_key(&self) -> &str {
        &self.inner.coordinator_verifying_key
    }

    pub fn current_grant(&self) -> Option<NetworkGrant> {
        self.inner.grant_tx.borrow().clone()
    }

    pub fn subscribe_grant(&self) -> tokio::sync::watch::Receiver<Option<NetworkGrant>> {
        self.inner.grant_tx.subscribe()
    }

    pub fn self_record(&self) -> SignedMemberRecord {
        self.inner.self_record.lock().clone()
    }

    pub fn snapshot_members(&self) -> Vec<MembershipEntry> {
        let mut v: Vec<_> = self
            .inner
            .members
            .lock()
            .values()
            .map(|m| m.entry.clone())
            .collect();
        v.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        v
    }

    pub async fn share_write_ticket(&self) -> anyhow::Result<String> {
        let ticket = self
            .inner
            .doc
            .share(ShareMode::Write, AddrInfoOptions::RelayAndAddresses)
            .await
            .context("share write ticket")?;
        Ok(ticket.to_string())
    }

    pub async fn bootstrap(
        cfg: DocsBootstrap<'_>,
    ) -> anyhow::Result<(Self, Option<String>, Option<String>)> {
        let DocsBootstrap {
            docs,
            gossip,
            paths,
            direct,
            self_endpoint_id,
            coordinator_signing_key,
            endpoint_signing_key,
            coordinator_verifying_key,
            content_key,
            blobs,
            routes,
            acl,
            auth,
            policy,
            firewall,
            dns,
            seed_peers,
            relay_config,
            relay_runtime,
        } = cfg;
        paths.ensure_network_dirs(direct.network_id)?;

        let author = docs.author_default().await.context("default author")?;
        let network_epoch = Arc::new(AtomicU64::new(direct.network_epoch));
        let revoked = Arc::new(Mutex::new(HashSet::new()));

        let relay_policy = relay_runtime
            .as_ref()
            .map(|rt| rt.status().policy)
            .unwrap_or(tunnet_common::EffectiveRelayPolicy::N0);
        let (doc, created_ticket, namespace_str) =
            open_membership_replica(&docs, direct, self_endpoint_id, &relay_policy).await?;

        let events = doc.subscribe().await.context("subscribe doc")?;

        let (grant_tx, _) = tokio::sync::watch::channel(Some(direct.self_record.grant.clone()));

        let membership = Self {
            inner: Arc::new(DocsInner {
                docs,
                gossip,
                blobs,
                doc: doc.clone(),
                author,
                members: Mutex::new(HashMap::new()),
                self_record: Mutex::new(direct.self_record.clone()),
                grant_tx,
                network_id: direct.network_id,
                network_name: direct.network_name.clone(),
                genesis: parking_lot::RwLock::new(Some(direct.genesis.clone())),
                topic_hash: direct.topic_hash.clone(),
                coordinator_signing_key,
                endpoint_signing_key,
                coordinator_verifying_key,
                network_epoch: network_epoch.clone(),
                content_key,
                revoked: revoked.clone(),
                hostname: direct.hostname.clone(),
                auto_accept_firewall: direct.auto_accept_firewall,
                self_endpoint_id: self_endpoint_id.to_string(),
                paths: paths.clone(),
                firewall,
                dns: Arc::new(ArcSwap::from_pointee(dns)),
                seed_peers: seed_peers.clone(),
                coordinator_endpoint_id: direct.coordinator_endpoint_id.clone(),
                change_hook: Mutex::new(None),
                relay_config,
                relay_runtime,
                relay_publish: tokio::sync::Mutex::new(()),
                kick_lock: tokio::sync::Mutex::new(()),
                live_events: tokio_util::sync::CancellationToken::new(),
            }),
        };

        if direct.coordinator && direct.doc_ticket.is_none() && direct.namespace_id.is_none() {
            membership.publish_genesis(&direct.genesis).await?;
        }
        membership.rebuild_from_doc().await?;
        // Publish the admitted self record only if the doc does not already
        // hold a valid record for this endpoint. This keeps self membership
        // available before first sync without overwriting a re-issued record
        // on coordinator restart.
        if !membership
            .inner
            .members
            .lock()
            .contains_key(self_endpoint_id)
        {
            membership
                .write_member_record(&direct.self_record)
                .await
                .context("publish admitted self record")?;
            membership.rebuild_from_doc().await?;
        }
        membership.project_runtime(&auth, &routes, &acl, &policy);
        if let Err(e) = membership.sync_firewall_policy().await {
            tracing::debug!(?e, "initial firewall policy sync");
        }
        if let Err(e) = membership.apply_pending_kicks().await {
            tracing::warn!(?e, "apply pending kicks");
        }

        // Weak, so an idle task keeps nothing alive; cancelled at shutdown,
        // so the membership is released without waiting for iroh-docs to end
        // the event stream.
        let bg = membership.downgrade();
        let cancel = membership.inner.live_events.clone();
        let routes_bg = routes.clone();
        let acl_bg = acl.clone();
        let auth_bg = auth.clone();
        let policy_bg = policy.clone();
        tokio::spawn(async move {
            let mut kick_tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tokio::pin!(events);
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    ev = events.next() => {
                        match ev {
                            Some(Ok(LiveEvent::InsertLocal { .. }))
                            | Some(Ok(LiveEvent::InsertRemote { .. }))
                            | Some(Ok(LiveEvent::ContentReady { .. }))
                            | Some(Ok(LiveEvent::PendingContentReady))
                            | Some(Ok(LiveEvent::SyncFinished(_))) => {
                                let Some(bg) = bg.upgrade() else { break };
                                let resync = async {
                                    if let Err(e) = bg.rebuild_from_doc().await {
                                        tracing::debug!(?e, "docs membership rebuild");
                                        return;
                                    }
                                    bg.project_runtime(&auth_bg, &routes_bg, &acl_bg, &policy_bg);
                                    if let Err(e) = bg.sync_firewall_policy().await {
                                        tracing::debug!(?e, "docs firewall policy sync");
                                    }
                                };
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    () = resync => {}
                                }
                            }
                            Some(Ok(LiveEvent::NeighborUp(pk))) => {
                                tracing::debug!(peer = %pk, "docs neighbor up");
                            }
                            Some(Ok(LiveEvent::NeighborDown(pk))) => {
                                tracing::debug!(peer = %pk, "docs neighbor down");
                            }
                            Some(Err(e)) => {
                                tracing::warn!(?e, "docs live event error");
                                break;
                            }
                            None => break,
                        }
                    }
                    _ = kick_tick.tick() => {
                        let Some(bg) = bg.upgrade() else { break };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = bg.apply_pending_kicks() => {}
                        }
                    }
                }
            }
        });

        Ok((membership, created_ticket, namespace_str))
    }

    pub async fn publish_genesis(&self, genesis: &Genesis) -> anyhow::Result<()> {
        let coord_vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;
        verify_genesis(&coord_vk, genesis)?;
        if genesis.network_id != self.inner.network_id {
            anyhow::bail!("genesis network_id mismatch");
        }
        set_json(&self.inner.doc, self.inner.author, genesis_key(), genesis).await?;

        let epoch = if let Some(sk) = &self.inner.coordinator_signing_key {
            sign_epoch(
                sk,
                EpochRecord {
                    network_epoch: 0,
                    sig: String::new(),
                },
            )?
        } else {
            anyhow::bail!("coordinator signing key required to publish genesis");
        };
        set_json(&self.inner.doc, self.inner.author, epoch_key(), &epoch).await?;
        self.inner.network_epoch.store(0, Ordering::Relaxed);

        set_str(
            &self.inner.doc,
            self.inner.author,
            meta_key("name"),
            &self.inner.network_name,
        )
        .await?;
        *self.inner.genesis.write() = Some(genesis.clone());
        Ok(())
    }

    pub fn genesis(&self) -> Option<Genesis> {
        self.inner.genesis.read().clone()
    }

    fn issue_grant(&self, endpoint_id: &str, role: MemberRole) -> anyhow::Result<NetworkGrant> {
        self.issue_grant_at_epoch(
            endpoint_id,
            role,
            self.inner.network_epoch.load(Ordering::Relaxed),
        )
    }

    fn issue_grant_at_epoch(
        &self,
        endpoint_id: &str,
        role: MemberRole,
        epoch: u64,
    ) -> anyhow::Result<NetworkGrant> {
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        let now = Timestamp::now();
        sign_grant(
            sk,
            NetworkGrant {
                network_id: self.inner.network_id,
                endpoint_id: endpoint_id.to_string(),
                role,
                network_epoch: epoch,
                issued_at: now,
                expires_at: grant_expiry(now)?,
                content_key: self.inner.content_key.clone(),
                sig: String::new(),
            },
        )
    }

    fn build_record(
        &self,
        entry: &MembershipEntry,
        grant: NetworkGrant,
        sequence: u64,
    ) -> anyhow::Result<SignedMemberRecord> {
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        let record = SignedMemberRecord {
            schema_version: MEMBER_SCHEMA_VERSION,
            network_id: self.inner.network_id,
            endpoint_id: entry.endpoint_id.clone(),
            hostname: entry.hostname.clone(),
            ipv4: entry.ipv4,
            tags: entry.tags.clone(),
            status: entry.status.clone(),
            sequence,
            joined_at: entry.joined_at,
            grant,
            endpoint_sig: String::new(),
            coordinator: entry.coordinator,
        };
        sign_member_record(sk, record)
    }

    async fn write_member_record(&self, record: &SignedMemberRecord) -> anyhow::Result<()> {
        set_json(
            &self.inner.doc,
            self.inner.author,
            record_key(&record.endpoint_id),
            record,
        )
        .await
    }

    /// Coordinator admits a joiner: issue grant + signed member record.
    /// Runtime projections (AuthCache, routes, seeds) are rebuilt by the caller.
    pub async fn admit_peer(
        &self,
        entry: &MembershipEntry,
    ) -> anyhow::Result<(NetworkGrant, String, SignedMemberRecord)> {
        let grant = self.issue_grant(
            &entry.endpoint_id,
            if entry.coordinator {
                MemberRole::Coordinator
            } else {
                MemberRole::Member
            },
        )?;
        let sequence = self
            .inner
            .members
            .lock()
            .get(&entry.endpoint_id)
            .map_or(1, |m| m.sequence.saturating_add(1));
        let record = self.build_record(entry, grant.clone(), sequence)?;
        self.write_member_record(&record).await?;
        self.inner.members.lock().insert(
            entry.endpoint_id.clone(),
            StoredMember {
                sequence,
                entry: entry.clone(),
            },
        );
        Ok((grant, self.inner.content_key.clone(), record))
    }

    pub async fn publish_admission(
        &self,
        entry: MembershipEntry,
    ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
        let (grant, content_key, record) = self.admit_peer(&entry).await?;
        let ticket = self.share_write_ticket().await?;
        Ok(crate::direct::join::JoinAdmission {
            genesis: self.genesis().context("missing genesis")?,
            ipv4: entry.ipv4,
            doc_ticket: ticket,
            network_grant: grant,
            member_record: record,
            content_key,
            topic_hash: self.inner.topic_hash.clone(),
        })
    }

    pub async fn recover_admission(
        &self,
        entry: &MembershipEntry,
    ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
        if self.inner.members.lock().get(&entry.endpoint_id).is_none() {
            anyhow::bail!("member record not published yet");
        }
        self.publish_admission(entry.clone()).await
    }

    /// Rebuild AuthCache, routes, ACL, and seed peers from authoritative membership.
    pub fn project_runtime(
        &self,
        auth: &AuthCache,
        routes: &RoutingTable,
        acl: &AclEngine,
        policy: &tunnet_common::policy::PolicyBundle,
    ) {
        let network_id = self.inner.network_id;
        for member in self.snapshot_members() {
            if member.status != "kicked" {
                auth.insert(member.endpoint_id.clone(), network_id);
            }
        }
        self.evict_revoked_from_auth(auth);
        self.apply_to_routes(routes, acl, policy);
        self.refresh_seed_peers();
    }

    /// Publish endpoint-owned SSH metadata without coordinator authority.
    pub async fn set_ssh_host_key(&self, openssh_pubkey: &str) -> anyhow::Result<()> {
        let key = openssh_pubkey.trim();
        if key.is_empty() {
            anyhow::bail!("SSH host key is empty");
        }
        anyhow::ensure!(
            self.inner
                .members
                .lock()
                .contains_key(&self.inner.self_endpoint_id),
            "cannot publish SSH metadata without current membership"
        );
        let stream = self
            .inner
            .doc
            .get_many(Query::all().key_exact(metadata_key(&self.inner.self_endpoint_id)))
            .await
            .context("read current SSH metadata")?;
        tokio::pin!(stream);
        let mut last_sequence = 0;
        while let Some(item) = stream.next().await {
            let entry = item.context("SSH metadata entry")?;
            let Ok(bytes) = self.inner.blobs.get_bytes(entry.content_hash()).await else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<SignedMemberMetadata>(&bytes) else {
                continue;
            };
            if record.network_id == self.inner.network_id
                && record.endpoint_id == self.inner.self_endpoint_id
                && verify_member_metadata(&record).is_ok()
            {
                last_sequence = last_sequence.max(record.sequence);
            }
        }
        let sequence = last_sequence.saturating_add(1);
        let record = sign_member_metadata(
            &self.inner.endpoint_signing_key,
            SignedMemberMetadata {
                schema_version: MEMBER_METADATA_SCHEMA_VERSION,
                network_id: self.inner.network_id,
                endpoint_id: self.inner.self_endpoint_id.clone(),
                ssh_host_key: key.to_string(),
                sequence,
                sig: String::new(),
            },
        )?;
        set_json(
            &self.inner.doc,
            self.inner.author,
            metadata_key(&record.endpoint_id),
            &record,
        )
        .await?;
        self.inner
            .members
            .lock()
            .get_mut(&record.endpoint_id)
            .unwrap()
            .entry
            .ssh_host_key = Some(key.to_string());
        Ok(())
    }

    fn adopt_self_record(&self, record: &SignedMemberRecord) {
        let mut current = self.inner.self_record.lock();
        if !is_newer_self_record(record, &current) {
            return;
        }
        if let Err(error) =
            persist_adopted_self_record(&self.inner.paths, self.inner.network_id, record)
        {
            tracing::warn!(%error, "persist adopted network grant");
        }
        *current = record.clone();
        drop(current);
        self.inner.grant_tx.send_replace(Some(record.grant.clone()));
        tracing::info!(
            network = %self.inner.network_name,
            epoch = record.grant.network_epoch,
            sequence = record.sequence,
            "adopted re-issued network grant"
        );
    }

    /// Coordinator revokes one peer: bumps epoch once and re-issues grants for
    /// all surviving members.
    pub async fn kick_peer(&self, endpoint_id: &str) -> anyhow::Result<()> {
        self.kick_peers(&[endpoint_id.to_string()]).await
    }

    /// Coordinator revokes a batch of peers with a single epoch bump: writes
    /// revocations, re-issues grants and member records at the new epoch for
    /// every surviving member (including the coordinator), then publishes the
    /// new epoch record.
    pub async fn kick_peers(&self, endpoint_ids: &[String]) -> anyhow::Result<()> {
        let _kick = self.inner.kick_lock.lock().await;
        let mut targets: Vec<&str> = endpoint_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !id.is_empty())
            .collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return Ok(());
        }

        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };

        let new_epoch = self
            .inner
            .network_epoch
            .load(Ordering::Relaxed)
            .saturating_add(1);
        let kicked_set: HashSet<&str> = targets.iter().copied().collect();

        for endpoint_id in &targets {
            let revocation = sign_revocation(
                sk,
                Revocation {
                    endpoint_id: (*endpoint_id).to_string(),
                    network_epoch: new_epoch,
                    reason: "kicked".into(),
                    sig: String::new(),
                },
            )?;
            set_json(
                &self.inner.doc,
                self.inner.author,
                revocation_key(endpoint_id),
                &revocation,
            )
            .await?;
        }

        let existing_revoked = self.inner.revoked.lock().clone();
        let survivors: Vec<StoredMember> = self
            .inner
            .members
            .lock()
            .values()
            .filter(|m| {
                m.entry.status != "kicked"
                    && !existing_revoked.contains(&m.entry.endpoint_id)
                    && !kicked_set.contains(m.entry.endpoint_id.as_str())
            })
            .cloned()
            .collect();

        // Publish re-issued survivor records before bumping meta/epoch so
        // peers that sync records first already hold valid new-epoch grants.
        let mut reissued_sequences = Vec::with_capacity(survivors.len());
        let mut new_self_record = None;
        for survivor in &survivors {
            let role = if survivor.entry.coordinator {
                MemberRole::Coordinator
            } else {
                MemberRole::Member
            };
            let grant = self.issue_grant_at_epoch(&survivor.entry.endpoint_id, role, new_epoch)?;
            let next_sequence = survivor.sequence.saturating_add(1);
            let record = self.build_record(&survivor.entry, grant, next_sequence)?;
            self.write_member_record(&record).await?;
            if survivor.entry.endpoint_id == self.inner.self_endpoint_id {
                new_self_record = Some(record);
            }
            reissued_sequences.push((survivor.entry.endpoint_id.clone(), next_sequence));
        }

        let epoch = sign_epoch(
            sk,
            EpochRecord {
                network_epoch: new_epoch,
                sig: String::new(),
            },
        )?;
        set_json(&self.inner.doc, self.inner.author, epoch_key(), &epoch).await?;
        self.inner.network_epoch.store(new_epoch, Ordering::Relaxed);

        {
            let mut revoked = self.inner.revoked.lock();
            for endpoint_id in &targets {
                revoked.insert((*endpoint_id).to_string());
            }
        }
        {
            let mut members = self.inner.members.lock();
            for endpoint_id in &targets {
                members.remove(*endpoint_id);
            }
            for (endpoint_id, sequence) in reissued_sequences {
                if let Some(member) = members.get_mut(&endpoint_id) {
                    member.sequence = sequence;
                }
            }
        }
        if let Some(record) = new_self_record {
            self.adopt_self_record(&record);
        }
        Ok(())
    }

    pub async fn rebuild_from_doc(&self) -> anyhow::Result<()> {
        let coord_vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;

        let local_genesis = self.inner.genesis.read().clone();
        let mut verified_genesis = None;
        for bytes in self.get_all_key_bytes(&genesis_key()).await? {
            let Ok(candidate) = serde_json::from_slice::<Genesis>(&bytes) else {
                continue;
            };
            if verify_genesis(&coord_vk, &candidate).is_ok()
                && candidate.network_id == self.inner.network_id
                && local_genesis
                    .as_ref()
                    .is_none_or(|local| local.address_plan == candidate.address_plan)
            {
                verified_genesis = Some(candidate);
                break;
            }
        }
        let genesis = verified_genesis
            .or(local_genesis)
            .context("missing valid genesis; recreate with `tunnet create`")?;
        *self.inner.genesis.write() = Some(genesis.clone());

        let mut min_epoch = 0u64;
        for bytes in self.get_all_key_bytes(&epoch_key()).await? {
            let Ok(epoch) = serde_json::from_slice::<EpochRecord>(&bytes) else {
                continue;
            };
            if verify_epoch(&coord_vk, &epoch).is_ok() {
                min_epoch = min_epoch.max(epoch.network_epoch);
            }
        }

        self.refresh_relay_config(&coord_vk).await?;

        let mut revoked = HashSet::new();
        let rev_stream = self
            .inner
            .doc
            .get_many(Query::all().key_prefix("revocations/"))
            .await
            .context("get_many revocations")?;
        tokio::pin!(rev_stream);
        while let Some(item) = rev_stream.next().await {
            let entry = item.context("revocation entry")?;
            let key = std::str::from_utf8(entry.key()).unwrap_or("");
            let Some(endpoint_id) = key.strip_prefix("revocations/") else {
                continue;
            };
            let hash = entry.content_hash();
            let bytes = match self.inner.blobs.get_bytes(hash).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(%endpoint_id, hash = %hash, error = %e, "skipping unread revocation blob");
                    continue;
                }
            };
            let revocation: Revocation = match serde_json::from_slice(&bytes) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(peer = %endpoint_id, error = %e, "invalid revocation json");
                    continue;
                }
            };
            if revocation.endpoint_id == endpoint_id
                && verify_revocation(&coord_vk, &revocation).is_ok()
            {
                revoked.insert(revocation.endpoint_id);
            }
        }

        let stream = self
            .inner
            .doc
            .get_many(Query::all().key_prefix("peers/"))
            .await
            .context("get_many peers")?;
        tokio::pin!(stream);

        let mut records: HashMap<String, SignedMemberRecord> = HashMap::new();
        while let Some(item) = stream.next().await {
            let entry = item.context("peer entry")?;
            let key = std::str::from_utf8(entry.key()).unwrap_or("");
            let Some(rest) = key.strip_prefix("peers/") else {
                continue;
            };
            let Some((endpoint_id, field)) = rest.split_once('/') else {
                continue;
            };
            if field != "record" {
                continue;
            }
            if revoked.contains(endpoint_id) {
                continue;
            }
            let hash = entry.content_hash();
            let bytes = match self.inner.blobs.get_bytes(hash).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        peer = %endpoint_id,
                        hash = %hash,
                        error = %e,
                        "skipping unread member record blob"
                    );
                    continue;
                }
            };
            let record: SignedMemberRecord = match serde_json::from_slice(&bytes) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(peer = %endpoint_id, error = %e, "invalid member record json");
                    continue;
                }
            };
            if record.endpoint_id != endpoint_id {
                tracing::warn!(peer = %endpoint_id, "member record names another endpoint");
                continue;
            }
            if verify_member_record(&coord_vk, &record, min_epoch).is_err() {
                tracing::warn!(peer = %endpoint_id, "member record verification failed");
                continue;
            }
            if validate_member_against_genesis(&genesis, &record).is_err() {
                tracing::warn!(peer = %endpoint_id, "member record outside address plan");
                continue;
            }
            if record.status == "kicked" || revoked.contains(&record.endpoint_id) {
                continue;
            }
            let replace = records.get(endpoint_id).is_none_or(|current| {
                record.sequence > current.sequence
                    || (record.sequence == current.sequence
                        && record.grant.network_epoch > current.grant.network_epoch)
            });
            if replace {
                records.insert(endpoint_id.to_string(), record);
            }
        }
        let adopted_self = records.get(&self.inner.self_endpoint_id).cloned();
        let mut map: HashMap<String, StoredMember> = records
            .into_iter()
            .map(|(endpoint_id, record)| {
                (
                    endpoint_id,
                    StoredMember {
                        sequence: record.sequence,
                        entry: MembershipEntry {
                            endpoint_id: record.endpoint_id,
                            hostname: record.hostname,
                            ipv4: record.ipv4,
                            tags: record.tags,
                            joined_at: record.joined_at,
                            coordinator: record.coordinator,
                            status: "active".into(),
                            ssh_host_key: None,
                        },
                    },
                )
            })
            .collect();
        let metadata_stream = self
            .inner
            .doc
            .get_many(Query::all().key_prefix("peers/"))
            .await
            .context("get_many member metadata")?;
        tokio::pin!(metadata_stream);
        let mut effective_metadata: HashMap<String, SignedMemberMetadata> = HashMap::new();
        while let Some(item) = metadata_stream.next().await {
            let entry = item.context("member metadata entry")?;
            let key = std::str::from_utf8(entry.key()).unwrap_or("");
            let Some(rest) = key.strip_prefix("peers/") else {
                continue;
            };
            let Some((endpoint_id, field)) = rest.split_once('/') else {
                continue;
            };
            if field != "metadata"
                || !map.contains_key(endpoint_id)
                || revoked.contains(endpoint_id)
            {
                continue;
            }
            let Ok(bytes) = self.inner.blobs.get_bytes(entry.content_hash()).await else {
                continue;
            };
            let Ok(metadata) = serde_json::from_slice::<SignedMemberMetadata>(&bytes) else {
                continue;
            };
            if metadata.network_id != self.inner.network_id
                || metadata.endpoint_id != endpoint_id
                || verify_member_metadata(&metadata).is_err()
            {
                tracing::warn!(peer = %endpoint_id, "ignored invalid member metadata");
                continue;
            }
            let replace = effective_metadata
                .get(endpoint_id)
                .is_none_or(|current| metadata.sequence > current.sequence);
            if replace {
                effective_metadata.insert(endpoint_id.to_string(), metadata);
            }
        }
        for (endpoint_id, metadata) in effective_metadata {
            if let Some(member) = map.get_mut(&endpoint_id) {
                member.entry.ssh_host_key = Some(metadata.ssh_host_key);
            }
        }
        let mut addresses = HashMap::new();
        for member in map.values() {
            if let Some(other) =
                addresses.insert(member.entry.ipv4, member.entry.endpoint_id.clone())
            {
                anyhow::bail!(
                    "duplicate signed member address {} for endpoints {} and {}",
                    member.entry.ipv4,
                    other,
                    member.entry.endpoint_id
                );
            }
        }
        *self.inner.members.lock() = map;
        *self.inner.revoked.lock() = revoked;
        if min_epoch > 0 {
            self.inner.network_epoch.store(min_epoch, Ordering::Relaxed);
        }
        if let Some(record) = adopted_self {
            self.adopt_self_record(&record);
        }
        Ok(())
    }

    /// What this node knows about the network relay config.
    pub fn known_relay_config(&self) -> KnownRelayConfig {
        self.inner.relay_config.read().clone()
    }

    /// Newest verified network relay config (synced or last persisted).
    pub fn relay_config(&self) -> Option<SignedRelayConfig> {
        self.inner.relay_config.read().signed().cloned()
    }

    async fn refresh_relay_config(&self, vk: &ed25519_dalek::VerifyingKey) -> anyhow::Result<()> {
        let candidates = self.get_all_key_bytes(RELAY_CONFIG_KEY.as_bytes()).await?;
        let current = self.inner.relay_config.read().clone();
        if let Some(record) = select_relay_config(&current, candidates, vk, self.inner.network_id) {
            self.store_relay_config(record);
        }
        Ok(())
    }

    fn store_relay_config(&self, record: SignedRelayConfig) {
        tracing::info!(
            network = %self.inner.network_name,
            sequence = record.sequence,
            relay = %crate::direct::describe_relay_policy(&record.policy),
            "network relay config updated"
        );
        if let Err(error) = persist_relay_config(&self.inner.paths, &record) {
            tracing::warn!(%error, "persist network relay config");
        }
        *self.inner.relay_config.write() = KnownRelayConfig::Signed(record);
        if let Some(runtime) = self.inner.relay_runtime.clone() {
            tokio::spawn(async move { runtime.reapply().await });
        }
    }

    /// Coordinator publishes a new network relay config.
    pub async fn publish_relay_config(
        &self,
        policy: crate::direct::EffectiveRelayPolicy,
    ) -> anyhow::Result<SignedRelayConfig> {
        let _publish = self.inner.relay_publish.lock().await;
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        // Wall-clock floor: a coordinator restored from an older backup still
        // publishes above what members already hold.
        let now = u64::try_from(Timestamp::now().as_second()).unwrap_or_default();
        let sequence = self
            .relay_config()
            .map_or(1, |current| current.sequence.saturating_add(1))
            .max(now);
        let record = sign_relay_config(sk, self.inner.network_id, sequence, policy)?;
        set_json(
            &self.inner.doc,
            self.inner.author,
            Bytes::from(RELAY_CONFIG_KEY),
            &record,
        )
        .await?;
        self.store_relay_config(record.clone());
        Ok(record)
    }

    pub fn apply_to_routes(
        &self,
        routes: &RoutingTable,
        acl: &AclEngine,
        policy: &tunnet_common::policy::PolicyBundle,
    ) {
        let members = self.snapshot_members();
        let peers: Vec<tunnet_common::PeerEntry> = members
            .iter()
            .filter(|m| m.status != "kicked")
            .map(|m| tunnet_common::PeerEntry {
                ip: m.ipv4,
                endpoint_id: m.endpoint_id.clone(),
                hostname: m.hostname.clone(),
                tags: m.tags.clone(),
                ssh_host_key: m.ssh_host_key.clone(),
            })
            .collect();
        let version = members.len() as u64;
        let dns = (**self.inner.dns.load()).clone();
        let peer_cidr = self
            .inner
            .genesis
            .read()
            .clone()
            .map(|g| g.address_plan.peer_cidr);
        routes.replace_network_with_plan(
            self.inner.network_id,
            &peers,
            &dns,
            &self.inner.network_name,
            &self.inner.self_endpoint_id,
            version,
            peer_cidr,
        );
        acl.replace_bundle(policy.clone());
        self.fire_change_hook();
        if let Ok(json) = serde_json::to_vec_pretty(&members) {
            let _ = tunnet_common::persistence::atomic_write(
                self.inner.paths.members_cache_file(),
                json,
            );
        }
        let all_peers: Vec<tunnet_common::PeerEntry> = routes
            .peers()
            .into_iter()
            .map(|peer| tunnet_common::PeerEntry {
                ip: peer.ip,
                endpoint_id: peer.endpoint_hex.clone(),
                hostname: peer.hostname.clone(),
                tags: peer.tags.clone(),
                ssh_host_key: peer.ssh_host_key.clone(),
            })
            .collect();
        if let Err(e) = crate::known_hosts::sync_known_hosts(
            &self.inner.paths.known_hosts_file(),
            &all_peers,
            &dns.suffix,
        ) {
            tracing::debug!(?e, "known_hosts sync skipped");
        }
    }

    /// Keep Grant AUTH seed dials in sync with verified membership.
    pub fn refresh_seed_peers(&self) {
        let mut seeds: Vec<String> = self
            .snapshot_members()
            .into_iter()
            .map(|m| m.endpoint_id)
            .filter(|id| id != &self.inner.self_endpoint_id)
            .collect();
        if let Some(coord) = &self.inner.coordinator_endpoint_id
            && coord != &self.inner.self_endpoint_id
            && !seeds.iter().any(|s| s == coord)
        {
            seeds.push(coord.clone());
        }
        seeds.sort();
        seeds.dedup();
        *self.inner.seed_peers.lock() = seeds;
    }

    pub fn set_dns(&self, dns: DnsConfig) {
        self.inner.dns.store(Arc::new(dns));
    }

    pub fn dns_config(&self) -> DnsConfig {
        (**self.inner.dns.load()).clone()
    }

    pub async fn apply_pending_kicks(&self) -> anyhow::Result<()> {
        let kick_path = self.inner.paths.pending_kick_file(self.inner.network_id);
        if !kick_path.exists() {
            return Ok(());
        }
        let kicks: Vec<String> = serde_json::from_slice(&std::fs::read(&kick_path)?)?;
        self.kick_peers(&kicks).await?;
        let _ = std::fs::remove_file(&kick_path);
        Ok(())
    }

    pub async fn sync_firewall_policy(&self) -> anyhow::Result<()> {
        let Some(suggested) = self.read_suggested_policy().await? else {
            return Ok(());
        };
        if let Ok(vk) = verifying_key_from_hex(&self.inner.coordinator_verifying_key) {
            if crate::direct::policy_docs::verify_policy_bundle(&vk, &suggested).is_err() {
                tracing::warn!("firewall policy signature invalid; ignoring");
                return Ok(());
            }
        } else {
            tracing::warn!("coordinator verifying key invalid; skipping policy signature check");
        }

        let rules =
            crate::direct::policy_docs::effective_suggested(&suggested, &self.inner.hostname);

        if self.inner.auto_accept_firewall {
            if let Some(fw) = &self.inner.firewall {
                fw.set_suggested(rules);
            }
            let _ = std::fs::remove_file(
                self.inner
                    .paths
                    .firewall_pending_file(self.inner.network_id),
            );
        } else {
            let pending = crate::direct::policy_docs::PendingSuggestion {
                received_at: Timestamp::now(),
                policy: suggested,
            };
            let json = serde_json::to_vec_pretty(&pending)?;
            let pending_path = self
                .inner
                .paths
                .firewall_pending_file(self.inner.network_id);
            if let Some(parent) = pending_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            tunnet_common::persistence::atomic_write(pending_path, json)?;
        }
        Ok(())
    }

    pub async fn read_suggested_policy(
        &self,
    ) -> anyhow::Result<Option<crate::direct::policy_docs::SuggestedPolicy>> {
        use crate::direct::policy_docs::POLICY_BUNDLE_KEY;

        let vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)?;
        let mut effective = None;
        for bytes in self.get_all_key_bytes(POLICY_BUNDLE_KEY.as_bytes()).await? {
            let Ok(candidate) =
                serde_json::from_slice::<crate::direct::policy_docs::PolicyBundleDoc>(&bytes)
            else {
                continue;
            };
            if crate::direct::policy_docs::verify_policy_bundle(&vk, &candidate).is_ok()
                && effective.as_ref().is_none_or(
                    |current: &crate::direct::policy_docs::PolicyBundleDoc| {
                        candidate.version > current.version
                    },
                )
            {
                effective = Some(candidate);
            }
        }
        Ok(effective)
    }

    async fn get_all_key_bytes(&self, key: &[u8]) -> anyhow::Result<Vec<Bytes>> {
        let stream = self
            .inner
            .doc
            .get_many(Query::all().key_exact(key))
            .await
            .context("get all key entries")?;
        tokio::pin!(stream);
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let entry = item?;
            if let Ok(bytes) = self.inner.blobs.get_bytes(entry.content_hash()).await {
                out.push(bytes);
            }
        }
        Ok(out)
    }

    pub async fn publish_firewall_policy(
        &self,
        global: Vec<crate::direct::firewall::FirewallRule>,
        by_hostname: HashMap<String, Vec<crate::direct::firewall::FirewallRule>>,
    ) -> anyhow::Result<()> {
        use crate::direct::policy_docs::{POLICY_BUNDLE_KEY, sign_policy_bundle};

        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };

        let now = Timestamp::now();
        let version = u64::try_from(now.as_second()).unwrap_or_default();
        let timestamp = now;
        let bundle = sign_policy_bundle(sk, version, timestamp, global, by_hostname)?;

        set_str(
            &self.inner.doc,
            self.inner.author,
            Bytes::from(POLICY_BUNDLE_KEY),
            &serde_json::to_string(&bundle)?,
        )
        .await?;
        Ok(())
    }

    pub async fn clear_firewall_policy(&self) -> anyhow::Result<()> {
        use crate::direct::policy_docs::POLICY_BUNDLE_KEY;

        set_str(
            &self.inner.doc,
            self.inner.author,
            Bytes::from(POLICY_BUNDLE_KEY),
            "",
        )
        .await?;
        if let Some(fw) = &self.inner.firewall {
            fw.clear_suggested();
        }
        Ok(())
    }

    pub async fn accept_docs(&self, conn: iroh::endpoint::Connection) {
        if let Err(e) = self.inner.docs.accept(conn).await {
            tracing::debug!(?e, "docs accept ended");
        }
    }

    pub async fn accept_gossip(&self, conn: iroh::endpoint::Connection) {
        if let Err(e) = self.inner.gossip.handle_connection(conn).await {
            tracing::debug!(?e, "gossip accept ended");
        }
    }
}

async fn set_str(doc: &Doc, author: AuthorId, key: Bytes, value: &str) -> anyhow::Result<()> {
    doc.set_bytes(author, key, Bytes::copy_from_slice(value.as_bytes()))
        .await
        .context("doc set_bytes")?;
    Ok(())
}

async fn set_json<T: Serialize>(
    doc: &Doc,
    author: AuthorId,
    key: Bytes,
    value: &T,
) -> anyhow::Result<()> {
    let json = serde_json::to_vec(value)?;
    doc.set_bytes(author, key, Bytes::from(json))
        .await
        .context("doc set_bytes")?;
    Ok(())
}

impl crate::direct::join::JoinPublisher for DocsMembership {
    fn snapshot(&self) -> crate::direct::authority::JoinSnapshot {
        crate::direct::authority::JoinSnapshot {
            members: self.snapshot_members(),
            revoked: self.revoked_snapshot(),
        }
    }

    async fn publish(
        &self,
        entry: MembershipEntry,
    ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
        self.publish_admission(entry).await
    }

    async fn recover(
        &self,
        entry: &MembershipEntry,
    ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
        self.recover_admission(entry).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(seed: u8) -> EndpointId {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        EndpointId::from_bytes(sk.verifying_key().as_bytes()).expect("verifying key")
    }

    #[test]
    fn peers_for_sync_drops_self_and_keeps_others() {
        let me = endpoint(1);
        let other = endpoint(2);
        let peers = peers_for_sync(
            vec![EndpointAddr::new(me), EndpointAddr::new(other)],
            &me.to_string(),
            &tunnet_common::EffectiveRelayPolicy::N0,
        );
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, other);
    }

    #[test]
    fn peers_for_sync_empty_when_ticket_is_only_self() {
        let me = endpoint(1);
        let peers = peers_for_sync(
            vec![EndpointAddr::new(me)],
            &me.to_string(),
            &tunnet_common::EffectiveRelayPolicy::N0,
        );
        assert!(peers.is_empty());
    }

    #[test]
    fn peers_for_sync_filters_disallowed_relays() {
        let me = endpoint(1);
        let other = endpoint(2);
        let allowed: iroh::RelayUrl = "https://allowed.example.com".parse().unwrap();
        let disallowed: iroh::RelayUrl = "https://n0.example.com".parse().unwrap();
        let ip: std::net::SocketAddr = "192.168.1.5:11204".parse().unwrap();
        let peer = EndpointAddr::new(other)
            .with_relay_url(allowed.clone())
            .with_relay_url(disallowed.clone())
            .with_ip_addr(ip);

        let custom = tunnet_common::EffectiveRelayPolicy::Custom(vec![
            tunnet_common::ConnectivityRelayConfig {
                url: allowed.to_string(),
                region: None,
                auth_token: None,
                metering: false,
            },
        ]);
        let peers = peers_for_sync(vec![peer.clone()], &me.to_string(), &custom);
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].relay_urls().cloned().collect::<Vec<_>>(),
            vec![allowed]
        );
        assert_eq!(peers[0].ip_addrs().copied().collect::<Vec<_>>(), vec![ip]);

        let disabled = peers_for_sync(
            vec![peer],
            &me.to_string(),
            &tunnet_common::EffectiveRelayPolicy::Disabled,
        );
        assert_eq!(disabled.len(), 1);
        assert_eq!(disabled[0].relay_urls().count(), 0);
        assert_eq!(
            disabled[0].ip_addrs().copied().collect::<Vec<_>>(),
            vec![ip]
        );
    }
}
