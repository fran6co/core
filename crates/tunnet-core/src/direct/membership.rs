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
use std::time::{Duration, SystemTime};

use anyhow::Context;
use arc_swap::ArcSwap;
use bytes::Bytes;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::StreamExt;
use iroh::protocol::ProtocolHandler;
use iroh::{EndpointAddr, EndpointId};
use iroh_blobs::Hash;
use iroh_blobs::store::fs::FsStore;
use iroh_docs::api::Doc;
use iroh_docs::api::protocol::{AddrInfoOptions, ShareMode};
use iroh_docs::engine::{LiveEvent, Origin, SyncEvent};
use iroh_docs::net::ConnectError;
use iroh_docs::protocol::Docs;
use iroh_docs::store::Query;
use iroh_docs::sync::Entry;
use iroh_docs::{AuthorId, DocTicket, NamespaceId};
use iroh_gossip::net::Gossip;
use jiff::Timestamp;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tunnet_common::DnsConfig;
use uuid::Uuid;

use crate::acl::AclEngine;
use crate::direct::admin::{canonical_endpoint_id, queue_kick};
use crate::direct::auth::AuthCache;
use crate::direct::authority::{DirectAuthority, JoinSnapshot};
use crate::direct::document_reader::{DocumentReader, MAX_CONTENT_LEN};
use crate::direct::effective_membership::{
    EPOCH_KEY, EffectiveMembership, EntryKey, EntryRejection, HeldMembership, LeftOutMember,
    MembershipDerivation, PEERS_PREFIX, REVOCATIONS_PREFIX, may_have_been_removed, parse_content,
    verify_metadata_entry,
};
use crate::direct::grants::{
    EpochRecord, Genesis, MEMBER_METADATA_SCHEMA_VERSION, MEMBER_SCHEMA_VERSION, MemberRole,
    NetworkGrant, Revocation, SignedMemberMetadata, SignedMemberRecord, grant_expiry, sign_epoch,
    sign_grant, sign_member_metadata, sign_member_record, sign_revocation, verify_genesis,
    verify_member_record, verify_revocation, verifying_key_from_hex,
};
use crate::direct::missing_content::ContentRequests;
use crate::direct::relay_docs::{
    KnownRelayConfig, RELAY_CONFIG_KEY, RelayConfigCell, SignedRelayConfig, persist_relay_config,
    sign_relay_config, verify_relay_config,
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

struct OpenedReplica {
    doc: Doc,
    created_ticket: Option<String>,
    namespace: String,
    /// Peers named in the ticket this node joined with.
    ticket_peers: Vec<EndpointAddr>,
}

/// Opens the local replica without syncing it. A new document is the
/// exception: there is nothing in it yet, and creating its ticket starts sync.
async fn open_membership_replica(
    docs: &Docs,
    direct: &DirectState,
    self_endpoint_id: &str,
    relay_policy: &tunnet_common::EffectiveRelayPolicy,
) -> anyhow::Result<OpenedReplica> {
    let opened = |doc: Doc, ticket_peers| OpenedReplica {
        namespace: doc.id().to_string(),
        doc,
        created_ticket: None,
        ticket_peers,
    };
    if let Some(ticket) = &direct.doc_ticket {
        let ticket = DocTicket::from_str(ticket).context("parse doc_ticket")?;
        let peers = peers_for_sync(ticket.nodes, self_endpoint_id, relay_policy);
        if peers.is_empty()
            && let Some(namespace) = &direct.namespace_id
        {
            let id = NamespaceId::from_str(namespace).context("parse namespace_id")?;
            if let Some(doc) = docs
                .open(id)
                .await
                .context("open namespace on unified docs engine")?
            {
                return Ok(opened(doc, peers));
            }
        }
        let doc = docs
            .import_namespace(ticket.capability)
            .await
            .context("import namespace from doc ticket")?;
        return Ok(opened(doc, peers));
    }

    if let Some(namespace) = &direct.namespace_id {
        let id = NamespaceId::from_str(namespace).context("parse namespace_id")?;
        let doc = docs
            .open(id)
            .await
            .context("open namespace on unified docs engine")?
            .context("namespace not found in unified docs store; re-join with a fresh invite")?;
        return Ok(opened(doc, Vec::new()));
    }

    if direct.coordinator {
        let doc = docs.create().await.context("create membership doc")?;
        let ticket = doc
            .share(ShareMode::Write, AddrInfoOptions::RelayAndAddresses)
            .await
            .context("share new doc")?;
        return Ok(OpenedReplica {
            created_ticket: Some(ticket.to_string()),
            ..opened(doc, Vec::new())
        });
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

/// Everything filed where membership is derived from.
fn membership_entries() -> [Query; 3] {
    [
        Query::all().key_exact(epoch_key()).build(),
        Query::all().key_prefix(REVOCATIONS_PREFIX).build(),
        Query::all().key_prefix(PEERS_PREFIX).build(),
    ]
}

fn decides_membership(key: &[u8]) -> bool {
    EntryKey::parse(key).is_ok_and(|key| !matches!(key, EntryKey::Metadata(_)))
}

fn key_and_hash(entry: &Entry) -> (Bytes, Hash) {
    let key = Bytes::copy_from_slice(entry.key());
    (key, entry.content_hash())
}

fn genesis_key() -> Bytes {
    Bytes::from("meta/genesis")
}

fn epoch_key() -> Bytes {
    Bytes::from(EPOCH_KEY)
}

fn meta_key(field: &str) -> Bytes {
    Bytes::from(format!("meta/{field}"))
}

fn record_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("{PEERS_PREFIX}{endpoint_id}/record"))
}

fn metadata_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("{PEERS_PREFIX}{endpoint_id}/metadata"))
}

fn revocation_key(endpoint_id: &str) -> Bytes {
    Bytes::from(format!("{REVOCATIONS_PREFIX}{endpoint_id}"))
}

#[derive(Debug, Clone)]
struct StoredMember {
    record: SignedMemberRecord,
    ssh_host_key: Option<String>,
}

impl StoredMember {
    fn entry(&self) -> MembershipEntry {
        MembershipEntry {
            endpoint_id: self.record.endpoint_id.clone(),
            hostname: self.record.hostname.clone(),
            ipv4: self.record.ipv4,
            tags: self.record.tags.clone(),
            joined_at: self.record.joined_at,
            coordinator: self.record.coordinator,
            status: self.record.status.clone(),
            ssh_host_key: self.ssh_host_key.clone(),
        }
    }
}

/// The namespace of the document that a ticket is for.
pub(crate) fn document_of_ticket(ticket: &str) -> anyhow::Result<String> {
    let ticket = DocTicket::from_str(ticket).context("parse doc_ticket")?;
    Ok(ticket.capability.id().to_string())
}

pub(crate) fn is_newer_self_record(
    candidate: &SignedMemberRecord,
    current: &SignedMemberRecord,
) -> bool {
    candidate.grant.network_epoch > current.grant.network_epoch
        || (candidate.grant.network_epoch == current.grant.network_epoch
            && candidate.sequence > current.sequence)
}

/// The sequence of a new statement, so that it wins over the one at `known` and
/// over any that the coordinator cannot read or has lost.
///
/// It is at least the time in seconds. Every statement took either that or one
/// more than the one before, so none is ahead of the clock for long.
fn next_sequence(known: u64) -> u64 {
    let now = u64::try_from(Timestamp::now().as_second()).unwrap_or_default();
    known.saturating_add(1).max(now)
}

fn persist_adopted_self_record(
    paths: &StatePaths,
    network_id: Uuid,
    record: &SignedMemberRecord,
) -> anyhow::Result<()> {
    if !paths.state_file().exists() || !paths.secrets_file().exists() {
        return Ok(());
    }
    let policy = crate::secret_store::SealPolicy::from_env_and_flag(false);
    crate::secret_store::change_agent(paths, policy, |saved| {
        let Some(direct) = saved.network_mut(network_id) else {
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
        Ok(())
    })
}

/// How long joins wait for the members to answer after a start.
pub const CATCH_UP_LIMIT: Duration = Duration::from_secs(30);

/// How long the coordinator waits for its members after a start.
#[derive(Debug, Clone, Copy)]
pub struct CatchUpLimits {
    /// Until joins go on.
    pub answers: Duration,
    /// For the content of what they have, from the first answer on.
    pub content: Duration,
}

impl Default for CatchUpLimits {
    fn default() -> Self {
        Self {
            answers: CATCH_UP_LIMIT,
            content: CATCH_UP_LIMIT,
        }
    }
}

/// Whether the coordinator may still lack what it signed itself. It cannot tell
/// an ordinary start from one on a backup, so after each it asks its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CatchUp {
    /// Until every member it knows of has completed a sync, or
    /// [`CATCH_UP_LIMIT`] has passed. One is not enough: it may be the very
    /// person who was removed.
    CatchingUp {
        /// The document is gone, so there is no telling who the members are.
        document_lost: bool,
    },
    /// The limit has passed, so joins go on. Members are not signed again until
    /// one of them has completed a sync and the content it announced is here, or
    /// [`CATCH_UP_LIMIT`] has passed since: until then, this node may hold only
    /// their old records, and signing those would replace the newer ones.
    OnlyJoins,
    /// Also what every other node is.
    #[default]
    Done,
}

/// How long after an [`Answer::Unclear`] the peer's own dial is surely over.
const CLASH_OF_DIALS: Duration = Duration::from_secs(3);

/// What a sync says about whether this node now has all entries of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Complete,
    /// This node dialled, and iroh-docs reported a failure to close. It does so
    /// if both held the same, but also if the peer turned the dial away because
    /// it was dialling itself, or refused it, or the connection broke. The first
    /// dial to end like this did so at the time given.
    Unclear(SystemTime),
}

impl Answer {
    /// The answer after `sync`, when `earlier` was the one before.
    ///
    /// Another unclear end counts if the peer had accepted this node's grant in
    /// between. So it is there, it takes part in the network, and nobody signed
    /// a newer epoch that it knows of.
    fn after(
        earlier: Option<Self>,
        sync: &SyncEvent,
        accepted_at: Option<SystemTime>,
    ) -> Option<Self> {
        let failed_to_close = ConnectError::Close {
            error: anyhow::anyhow!("already ended"),
        };
        match (&sync.result, earlier) {
            (Ok(_), _) | (_, Some(Self::Complete)) => Some(Self::Complete),
            (Err(error), earlier)
                if matches!(sync.origin, Origin::Connect(_))
                    && *error == failed_to_close.to_string() =>
            {
                Some(match earlier {
                    Some(Self::Unclear(ended))
                        if sync.started >= ended + CLASH_OF_DIALS
                            && accepted_at.is_some_and(|at| ended <= at && at <= sync.started) =>
                    {
                        Self::Complete
                    }
                    Some(unclear) => unclear,
                    None => Self::Unclear(sync.finished),
                })
            }
            (Err(_), earlier) => earlier,
        }
    }
}

/// How far a removal has got. Whoever it names is out in either case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Complete,
    /// The others get new records once this node has caught up with a member.
    RecordsFollow,
    /// The others get none, because that part could not be saved. Removing the
    /// same peer once more, after this node has caught up, makes up for it.
    RecordsNotQueued,
}

/// Live Direct membership document (iroh-docs) plus protocol handlers for accept.
#[derive(Clone)]
pub struct DocsMembership {
    inner: Arc<DocsInner>,
}

/// Keeps a rebuild from undoing what changed since it began to read. Rebuilds
/// are numbered as they start reading; zero means none.
///
/// Not a lock held while reading: iroh-docs never answers a query that is still
/// queued when it shuts down, and every later rebuild would then wait forever.
#[derive(Default)]
struct RebuildOrder {
    last_started: u64,
    last_applied: u64,
    /// Counts every change to what the node holds, by a rebuild or not.
    changes: u64,
}

/// What this node holds of the membership. All of it is behind one lock, so
/// that it changes together and no two threads can lock parts of it in a
/// different order.
#[derive(Default)]
struct AppliedMembership {
    order: RebuildOrder,
    epoch: u64,
    revoked: HashSet<String>,
    members: HashMap<String, StoredMember>,
    left_out: HashMap<String, LeftOutMember>,
    /// See [`EffectiveMembership::left_behind`].
    left_behind: HashMap<String, SignedMemberRecord>,
    catch_up: CatchUp,
    /// What the peers it synced with since it started have shown.
    answers: HashMap<String, Answer>,
    /// The signature of the grant that each peer accepted last, and when.
    accepted: HashMap<String, (String, SystemTime)>,
    /// Whose answer is [`Answer::Complete`], and since when.
    answered: HashMap<String, tokio::time::Instant>,
    /// The entries by this node's own author that it knows of. See
    /// [`DocsMembership::look_for_lost_entries`].
    own_entries: HashSet<(Bytes, Hash)>,
    /// Whether it is known to have been restored from a backup.
    is_restored: bool,
}

impl AppliedMembership {
    fn remove(&mut self, endpoint_id: String) {
        self.members.remove(&endpoint_id);
        self.left_out.remove(&endpoint_id);
        self.left_behind.remove(&endpoint_id);
        self.revoked.insert(endpoint_id);
    }

    /// The addresses of those admitted who are not members at the moment. A
    /// left out member holds its address once whoever kept it is gone.
    fn held_by_others(&self) -> Vec<(String, Ipv4Addr)> {
        let members: HashSet<Ipv4Addr> = self.members.values().map(|m| m.record.ipv4).collect();
        let left_out = self.left_out.values().map(|left_out| &left_out.record);
        left_out
            .filter(|record| !members.contains(&record.ipv4))
            .chain(self.left_behind.values())
            .map(|record| (record.endpoint_id.clone(), record.ipv4))
            .collect()
    }

    /// The record that counts for an endpoint, whether or not a clash left it out.
    fn record(&self, endpoint_id: &str) -> Option<&SignedMemberRecord> {
        let member = self.members.get(endpoint_id).map(|member| &member.record);
        member.or_else(|| {
            self.left_out
                .get(endpoint_id)
                .map(|left_out| &left_out.record)
        })
    }

    /// [`Self::record`] of every endpoint.
    fn records(&self) -> impl Iterator<Item = &SignedMemberRecord> {
        let members = self.members.values().map(|member| &member.record);
        members.chain(self.left_out.values().map(|left_out| &left_out.record))
    }

    fn record_mut(&mut self, endpoint_id: &str) -> Option<&mut SignedMemberRecord> {
        match self.members.get_mut(endpoint_id) {
            Some(member) => Some(&mut member.record),
            None => self
                .left_out
                .get_mut(endpoint_id)
                .map(|left_out| &mut left_out.record),
        }
    }
}

/// The highest epoch and the highest sequence among the records of one
/// endpoint, which need not be in the same record.
#[derive(Default)]
struct NewestRecord {
    epoch: u64,
    sequence: u64,
}

impl NewestRecord {
    fn include(&mut self, record: &SignedMemberRecord) {
        self.epoch = self.epoch.max(record.grant.network_epoch);
        self.sequence = self.sequence.max(record.sequence);
    }
}

/// Membership derived from the document, not applied yet.
struct ReadMembership {
    rebuild: u64,
    changes_at_start: u64,
    epoch: u64,
    revoked: HashSet<String>,
    members: HashMap<String, StoredMember>,
    left_out: HashMap<String, LeftOutMember>,
    left_behind: HashMap<String, SignedMemberRecord>,
}

struct DocsInner {
    docs: Docs,
    gossip: Gossip,
    doc: Doc,
    reader: DocumentReader,
    author: AuthorId,
    started: Timestamp,
    /// See [`CatchUpLimits::content`].
    content_limit: Duration,
    /// The coordinator's. Not used while a lock of this struct is held.
    authority: Option<DirectAuthority>,
    applied: Mutex<AppliedMembership>,
    /// Never locked while `applied` is: adopting a record writes it to disk.
    self_record: Mutex<SignedMemberRecord>,
    grant_tx: tokio::sync::watch::Sender<Option<NetworkGrant>>,
    network_id: Uuid,
    network_name: String,
    genesis: parking_lot::RwLock<Option<Genesis>>,
    topic_hash: String,
    coordinator_signing_key: Option<SigningKey>,
    endpoint_signing_key: SigningKey,
    coordinator_verifying_key: String,
    content_key: String,
    hostname: String,
    auto_accept_firewall: bool,
    self_endpoint_id: String,
    paths: StatePaths,
    firewall: Option<crate::direct::FirewallEngine>,
    dns: Arc<ArcSwap<DnsConfig>>,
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
    /// When the coordinator last had something for every peer to receive: as it
    /// started, or after a removal.
    published: tokio::sync::watch::Sender<SystemTime>,
    /// Peers that have completed a sync begun after `published`. They may still
    /// lack the content, which each asks for by itself until it has an answer:
    /// see [`crate::direct::missing_content`].
    reached: Mutex<HashSet<String>>,
    content_requests: Arc<ContentRequests>,
    /// See [`DocsMembership::sign_exclusively`].
    signing: tokio::sync::Mutex<()>,
    /// Ends every task and wait on the document at node shutdown.
    stopping: tokio_util::sync::CancellationToken,
}

#[cfg(test)]
thread_local! {
    /// The network that fails at the end of its start, on this thread.
    pub(crate) static FAILS_TO_SYNC: std::cell::Cell<Option<Uuid>> =
        const { std::cell::Cell::new(None) };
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
    /// Seeded with the persisted relay config; updated on every sync.
    pub relay_config: RelayConfigCell,
    /// Relay runtime to re-apply when the relay config changes.
    pub relay_runtime: Option<Arc<crate::direct::DirectRelayRuntime>>,
    /// The coordinator's.
    pub authority: Option<DirectAuthority>,
    pub catch_up_limits: CatchUpLimits,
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

    /// Called by node shutdown, before the document stops answering.
    pub(crate) fn stop(&self) {
        self.inner.stopping.cancel();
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
        self.inner.applied.lock().epoch
    }

    pub(crate) fn network_id(&self) -> Uuid {
        self.inner.network_id
    }

    /// Cancelled when the node stops.
    pub(crate) fn stopping(&self) -> tokio_util::sync::CancellationToken {
        self.inner.stopping.clone()
    }

    pub fn revoked_snapshot(&self) -> HashSet<String> {
        self.inner.applied.lock().revoked.clone()
    }

    /// Register a hook fired after live membership sync. Used to reconcile
    /// connection pools without polling.
    pub fn set_change_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.inner.change_hook.lock() = Some(hook);
    }

    fn fire_change_hook(&self) {
        // Released before the hook runs, which may do anything.
        let hook = self.inner.change_hook.lock().clone();
        if let Some(hook) = hook {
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
            .applied
            .lock()
            .members
            .values()
            .map(StoredMember::entry)
            .collect();
        v.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        v
    }

    /// Whether the endpoint is a member, on an address of its own or left out by
    /// a clash. The routes lack the second, and follow a removal only later.
    #[cfg(feature = "local_api")]
    pub(crate) fn is_member(&self, endpoint: &EndpointId) -> bool {
        self.current_record(&endpoint.to_string()).is_some()
    }

    /// See [`AppliedMembership::record`].
    fn current_record(&self, endpoint_id: &str) -> Option<SignedMemberRecord> {
        self.inner.applied.lock().record(endpoint_id).cloned()
    }

    /// Changes what the node holds without waiting for a rebuild, and keeps a
    /// rebuild that read the document earlier from undoing it.
    fn change_membership(&self, change: impl FnOnce(&mut AppliedMembership)) {
        let mut applied = self.inner.applied.lock();
        change(&mut applied);
        applied.order.changes += 1;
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

    /// Opens the document and derives membership from what the local store
    /// holds. Starts neither syncing nor a background task.
    async fn open(cfg: &DocsBootstrap<'_>) -> anyhow::Result<(Self, OpenedReplica)> {
        let direct = cfg.direct;
        cfg.paths.ensure_network_dirs(direct.network_id)?;

        let author = cfg.docs.author_default().await.context("default author")?;
        let relay_policy = cfg
            .relay_runtime
            .as_ref()
            .map(|rt| rt.status().policy)
            .unwrap_or(tunnet_common::EffectiveRelayPolicy::N0);
        let replica =
            open_membership_replica(&cfg.docs, direct, cfg.self_endpoint_id, &relay_policy).await?;
        let (grant_tx, _) = tokio::sync::watch::channel(Some(direct.self_record.grant.clone()));

        let membership = Self {
            inner: Arc::new(DocsInner {
                docs: cfg.docs.clone(),
                gossip: cfg.gossip.clone(),
                doc: replica.doc.clone(),
                reader: DocumentReader::new(replica.doc.clone(), cfg.blobs.clone()),
                author,
                started: Timestamp::now(),
                content_limit: cfg.catch_up_limits.content,
                authority: cfg.authority.clone(),
                applied: Mutex::new(AppliedMembership {
                    epoch: direct.network_epoch,
                    ..AppliedMembership::default()
                }),
                self_record: Mutex::new(direct.self_record.clone()),
                grant_tx,
                network_id: direct.network_id,
                network_name: direct.network_name.clone(),
                genesis: parking_lot::RwLock::new(Some(direct.genesis.clone())),
                topic_hash: direct.topic_hash.clone(),
                coordinator_signing_key: cfg.coordinator_signing_key.clone(),
                endpoint_signing_key: cfg.endpoint_signing_key.clone(),
                coordinator_verifying_key: cfg.coordinator_verifying_key.clone(),
                content_key: cfg.content_key.clone(),
                hostname: direct.hostname.clone(),
                auto_accept_firewall: direct.auto_accept_firewall,
                self_endpoint_id: cfg.self_endpoint_id.to_string(),
                paths: cfg.paths.clone(),
                firewall: cfg.firewall.clone(),
                dns: Arc::new(ArcSwap::from_pointee(cfg.dns.clone())),
                coordinator_endpoint_id: direct.coordinator_endpoint_id.clone(),
                change_hook: Mutex::new(None),
                relay_config: cfg.relay_config.clone(),
                relay_runtime: cfg.relay_runtime.clone(),
                relay_publish: tokio::sync::Mutex::new(()),
                published: tokio::sync::watch::Sender::new(SystemTime::now()),
                reached: Mutex::default(),
                content_requests: Arc::default(),
                signing: tokio::sync::Mutex::new(()),
                stopping: tokio_util::sync::CancellationToken::new(),
            }),
        };

        if replica.created_ticket.is_some() {
            membership.publish_genesis(&direct.genesis).await?;
        } else if direct.coordinator {
            let own = Query::author(author).build();
            let own = membership.inner.reader.entries(own).await?;
            let document_lost = own.is_empty();
            let mut is_restored = document_lost;
            if let Some(authority) = &cfg.authority {
                let written: Vec<u64> = own.iter().map(Entry::timestamp).collect();
                is_restored = authority
                    .start_catching_up(&written, membership.inner.started)
                    .await;
            }
            let mut applied = membership.inner.applied.lock();
            applied.own_entries.extend(own.iter().map(key_and_hash));
            applied.is_restored = is_restored;
            applied.catch_up = CatchUp::CatchingUp { document_lost };
        }
        membership.rebuild_from_doc().await?;
        // Publish the admitted self record unless the doc already holds a
        // valid record for this endpoint. This keeps self membership available
        // before first sync without overwriting a re-issued record on
        // coordinator restart. A member that was let in again may have only
        // its earlier record there.
        let filed = membership.current_record(cfg.self_endpoint_id);
        if filed.is_none_or(|filed| {
            !direct.coordinator && is_newer_self_record(&direct.self_record, &filed)
        }) {
            membership
                .write_member_record(&direct.self_record)
                .await
                .context("publish admitted self record")?;
            membership.rebuild_from_doc().await?;
        }
        let nobody_to_ask = CatchUp::CatchingUp {
            document_lost: false,
        };
        if membership.catch_up() == nobody_to_ask && membership.peers().is_empty() {
            Box::pin(membership.finish_catching_up()).await;
        }
        Ok((membership, replica))
    }

    /// Returns the membership, the ticket if the document is new, and the
    /// document's namespace. If it fails, nothing of it is running, but the
    /// caller has to take back the routes and the access of the members.
    pub async fn bootstrap(
        cfg: DocsBootstrap<'_>,
    ) -> anyhow::Result<(Self, Option<String>, String)> {
        let (membership, replica) = Self::open(&cfg).await?;
        if let Err(e) = membership.apply_pending_kicks().await {
            tracing::warn!(?e, "apply pending kicks");
        }
        let DocsBootstrap {
            routes,
            acl,
            auth,
            policy,
            catch_up_limits,
            ..
        } = cfg;
        membership.project_runtime(&auth, &routes, &acl, &policy);
        if let Err(e) = membership.sync_firewall_policy().await {
            tracing::debug!(?e, "initial firewall policy sync");
        }
        let events = replica.doc.subscribe().await.context("subscribe doc")?;

        // Weak, so an idle task keeps nothing alive; cancelled at shutdown,
        // so the membership is released without waiting for iroh-docs to end
        // the event stream.
        let bg = membership.downgrade();
        let cancel = membership.inner.stopping.clone();
        let content_requests = membership.content_requests();
        let background = tokio::spawn(async move {
            let mut kick_tick = tokio::time::interval(Duration::from_secs(5));
            let mut catch_up_limit = std::pin::pin!(tokio::time::sleep(catch_up_limits.answers));
            let mut limit_passed = false;
            let apply = async |bg: &Self, limit_passed| {
                bg.resync(&auth, &routes, &acl, &policy).await;
                // Before joins go on.
                if let Err(error) = bg.look_for_lost_entries().await {
                    tracing::warn!(?error, "look for entries lost with a backup");
                }
                bg.try_catch_up(limit_passed).await;
            };
            tokio::pin!(events);
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    // Before the events, which members can keep coming.
                    () = &mut catch_up_limit, if !limit_passed => {
                        limit_passed = true;
                        let Some(bg) = bg.upgrade() else { break };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            () = apply(&bg, limit_passed) => {}
                        }
                    }
                    ev = events.next() => {
                        if let Some(Ok(LiveEvent::SyncFinished(sync))) = &ev
                            && let Some(bg) = bg.upgrade()
                        {
                            if sync.result.is_ok() {
                                bg.note_sync(&sync.peer, sync.started);
                            }
                            bg.note_answer(sync);
                            // One that failed may have brought entries as well.
                            bg.inner.content_requests.ask(sync.peer);
                        }
                        match ev {
                            Some(Ok(LiveEvent::InsertLocal { .. }))
                            | Some(Ok(LiveEvent::InsertRemote { .. }))
                            | Some(Ok(LiveEvent::ContentReady { .. }))
                            | Some(Ok(LiveEvent::PendingContentReady))
                            | Some(Ok(LiveEvent::SyncFinished(_))) => {
                                let Some(bg) = bg.upgrade() else { break };
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    () = apply(&bg, limit_passed) => {}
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
                    () = content_requests.fetched() => {
                        let Some(bg) = bg.upgrade() else { break };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            () = apply(&bg, limit_passed) => {}
                        }
                    }
                    _ = kick_tick.tick() => {
                        let Some(bg) = bg.upgrade() else { break };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = async {
                                bg.try_catch_up(limit_passed).await;
                                bg.apply_pending_kicks().await
                            } => {}
                        }
                    }
                }
            }
        });

        // Last: the connection hook refuses to sync with a peer until
        // membership is projected, and nobody asks again.
        let syncing = replica.doc.start_sync(replica.ticket_peers).await;
        #[cfg(test)]
        let syncing = syncing.and_then(|()| {
            let fails = FAILS_TO_SYNC.get() == Some(membership.network_id());
            anyhow::ensure!(!fails, "made to fail by a test");
            Ok(())
        });
        if let Err(error) = syncing {
            // So that nothing projects this membership any more once this
            // returns.
            membership.stop();
            background.await.ok();
            return Err(error.context("start syncing the membership document"));
        }
        Ok((membership, replica.created_ticket, replica.namespace))
    }

    /// Applies what the document now says, here and to the rest of the node.
    async fn resync(
        &self,
        auth: &AuthCache,
        routes: &RoutingTable,
        acl: &AclEngine,
        policy: &tunnet_common::policy::PolicyBundle,
    ) {
        if let Err(e) = self.rebuild_from_doc().await {
            tracing::debug!(?e, "docs membership rebuild");
            return;
        }
        self.project_runtime(auth, routes, acl, policy);
        if let Err(e) = self.sync_firewall_policy().await {
            tracing::debug!(?e, "docs firewall policy sync");
        }
    }

    fn catch_up(&self) -> CatchUp {
        self.inner.applied.lock().catch_up
    }

    /// Whether joins wait for this node to catch up with its members.
    pub fn is_catching_up(&self) -> bool {
        matches!(self.catch_up(), CatchUp::CatchingUp { .. })
    }

    /// Whether this node signs whatever it is asked to, and has done what it put off.
    pub fn has_caught_up(&self) -> bool {
        self.catch_up() == CatchUp::Done
    }

    fn note_answer(&self, sync: &SyncEvent) {
        let peer = sync.peer.to_string();
        let current = self.current_grant().map(|grant| grant.sig);
        let applied = &mut *self.inner.applied.lock();
        let accepted = applied.accepted.get(&peer);
        let accepted_at = accepted
            .filter(|(grant, _)| current.as_ref() == Some(grant))
            .map(|(_, at)| *at);
        let earlier = applied.answers.get(&peer).copied();
        if let Some(answer) = Answer::after(earlier, sync, accepted_at) {
            if answer == Answer::Complete {
                let now = tokio::time::Instant::now();
                applied.answered.entry(peer.clone()).or_insert(now);
            }
            applied.answers.insert(peer, answer);
        }
    }

    /// `peer` has just accepted `grant` from this node.
    pub(crate) fn note_accepted(&self, peer: &str, grant: &NetworkGrant) {
        let accepted = (grant.sig.clone(), SystemTime::now());
        let accepts = &mut self.inner.applied.lock().accepted;
        accepts.insert(peer.to_string(), accepted);
    }

    /// Replaces a grant below the network epoch while this node catches up.
    /// Everyone refuses such a grant, so nobody with nothing new would count as
    /// having answered. Nothing is filed: the record waits for a repair.
    fn renew_outdated_grant(&self) {
        let epoch = self.network_epoch();
        if self.has_caught_up() {
            return;
        }
        self.inner.grant_tx.send_if_modified(|grant| {
            if grant
                .as_ref()
                .is_some_and(|grant| grant.network_epoch >= epoch)
            {
                return false;
            }
            let id = &self.inner.self_endpoint_id;
            match self.issue_grant(id, MemberRole::Coordinator, epoch) {
                Ok(renewed) => {
                    *grant = Some(renewed);
                    true
                }
                Err(error) => {
                    tracing::warn!(?error, "renew the coordinator's own grant");
                    false
                }
            }
        });
    }

    /// Moves on if enough members have answered, or `limit_passed`.
    async fn try_catch_up(&self, limit_passed: bool) {
        let document_lost = match self.catch_up() {
            CatchUp::CatchingUp { document_lost } => document_lost,
            CatchUp::OnlyJoins => false,
            CatchUp::Done => return,
        };
        let members = self.peers();
        let answered: Vec<_> = {
            let answered = &self.inner.applied.lock().answered;
            members
                .iter()
                .filter_map(|id| answered.get(id))
                .copied()
                .collect()
        };
        let heard_enough = limit_passed || (answered.len() == members.len() && !document_lost);
        // Nobody can withhold content for longer.
        let is_overdue = answered
            .iter()
            .any(|at| at.elapsed() >= self.inner.content_limit);
        let has_content =
            async || matches!(self.missing_content().await, Ok(missing) if missing.is_empty());
        if !answered.is_empty() && heard_enough && (is_overdue || has_content().await) {
            // Holds a rebuild, a repair and a removal, too much for the stack of
            // whoever starts a node.
            Box::pin(self.finish_catching_up()).await;
        } else if limit_passed {
            self.change_membership(|applied| applied.catch_up = CatchUp::OnlyJoins);
        }
    }

    /// Lets joins and removals sign again, after what the last ones left undone.
    async fn finish_catching_up(&self) {
        let finished = self.sign_exclusively(async {
            // More may have arrived since the last rebuild began.
            self.rebuild_from_doc().await?;
            if let Err(error) = self.repair().await {
                tracing::warn!(?error, "repair membership");
            }
            self.change_membership(|applied| applied.catch_up = CatchUp::Done);
            Ok(())
        });
        let finished = async {
            finished.await?;
            if let Some(authority) = &self.inner.authority {
                authority.finish_catching_up().await?;
            }
            self.apply_pending_kicks().await
        };
        if let Err(error) = finished.await {
            tracing::warn!(?error, "catch up with the members");
        }
    }

    pub async fn publish_genesis(&self, genesis: &Genesis) -> anyhow::Result<()> {
        let coord_vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;
        verify_genesis(&coord_vk, genesis)?;
        if genesis.network_id != self.inner.network_id {
            anyhow::bail!("genesis network_id mismatch");
        }
        self.set_json(genesis_key(), genesis).await?;

        self.publish_epoch(0).await?;
        self.inner.applied.lock().epoch = 0;

        self.set_str(meta_key("name"), &self.inner.network_name)
            .await?;
        *self.inner.genesis.write() = Some(genesis.clone());
        Ok(())
    }

    pub fn genesis(&self) -> Option<Genesis> {
        self.inner.genesis.read().clone()
    }

    fn issue_grant(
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

    async fn set_str(&self, key: Bytes, value: &str) -> anyhow::Result<()> {
        self.set_content(key, Bytes::copy_from_slice(value.as_bytes()))
            .await
    }

    async fn set_json<T: Serialize>(&self, key: Bytes, value: &T) -> anyhow::Result<()> {
        self.set_content(key, Bytes::from(serde_json::to_vec(value)?))
            .await
    }

    /// The only way this node writes to the document. Refuses what
    /// [`DocumentReader`] would skip on every other node.
    async fn set_content(&self, key: Bytes, content: Bytes) -> anyhow::Result<()> {
        anyhow::ensure!(
            content.len() as u64 <= MAX_CONTENT_LEN,
            "{} is {} bytes; a membership document entry holds at most {MAX_CONTENT_LEN}",
            key.escape_ascii(),
            content.len()
        );
        // First, so that nobody finds the entry before it is known.
        let entry = (key.clone(), Hash::new(&content));
        self.inner.applied.lock().own_entries.insert(entry);
        self.inner
            .doc
            .set_bytes(self.inner.author, key, content)
            .await
            .context("doc set_bytes")?;
        Ok(())
    }

    /// Finds out whether this node was restored from a backup: only it writes as
    /// its own author, so an entry of that author which it neither held when it
    /// started nor wrote since is one it had lost. Members cannot fake one.
    async fn look_for_lost_entries(&self) -> anyhow::Result<()> {
        let Some(authority) = &self.inner.authority else {
            return Ok(());
        };
        if self.inner.applied.lock().is_restored {
            return Ok(());
        }
        let own = Query::author(self.inner.author).build();
        let own = self.inner.reader.entries(own).await?;
        let has_lost = {
            let known = &self.inner.applied.lock().own_entries;
            own.iter()
                .any(|entry| !known.contains(&key_and_hash(entry)))
        };
        if has_lost {
            authority
                .distrust_invites_before(self.inner.started)
                .await?;
            self.inner.applied.lock().is_restored = true;
            tracing::warn!(
                network = %self.inner.network_name,
                "this coordinator lacked entries that it wrote itself, so it was restored from a \
                 backup; invites from before this start need approval from now on"
            );
        }
        Ok(())
    }

    async fn write_member_record(&self, record: &SignedMemberRecord) -> anyhow::Result<()> {
        self.set_json(record_key(&record.endpoint_id), record).await
    }

    /// Runs `change` while no other admission, removal or repair is under way, so that
    /// nothing is signed at an epoch that another change is ending.
    ///
    /// Ends with the node: iroh-docs never answers a request that is still
    /// queued when it shuts down, and whoever waits here would wait forever.
    async fn sign_exclusively<T>(
        &self,
        change: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let change = async {
            let _signing = self.inner.signing.lock().await;
            change.await
        };
        tokio::select! {
            biased;
            () = self.inner.stopping.cancelled() => anyhow::bail!("the node is stopping"),
            changed = change => changed,
        }
    }

    /// Coordinator admits a joiner: issue grant + signed member record.
    /// Runtime projections (AuthCache, routes) are rebuilt by the caller.
    pub async fn admit_peer(
        &self,
        entry: &MembershipEntry,
    ) -> anyhow::Result<(NetworkGrant, String, SignedMemberRecord)> {
        self.sign_exclusively(self.admit(entry)).await
    }

    async fn admit(
        &self,
        entry: &MembershipEntry,
    ) -> anyhow::Result<(NetworkGrant, String, SignedMemberRecord)> {
        let filed = Query::author(self.inner.author).key_exact(revocation_key(&entry.endpoint_id));
        self.apply_filed_revocations(filed).await?;
        self.join_snapshot().check_still_valid(entry)?;
        let newest = self.newest_record(&entry.endpoint_id).await?;
        let grant = self.issue_grant(
            &entry.endpoint_id,
            if entry.coordinator {
                MemberRole::Coordinator
            } else {
                MemberRole::Member
            },
            self.network_epoch().max(newest.epoch),
        )?;
        let sequence = next_sequence(newest.sequence);
        let record = self.build_record(entry, grant.clone(), sequence)?;
        self.write_member_record(&record).await?;
        self.change_membership(|applied| {
            applied.members.insert(
                entry.endpoint_id.clone(),
                StoredMember {
                    record: record.clone(),
                    ssh_host_key: entry.ssh_host_key.clone(),
                },
            );
            applied.left_out.remove(&entry.endpoint_id);
            applied.left_behind.remove(&entry.endpoint_id);
        });
        Ok((grant, self.inner.content_key.clone(), record))
    }

    /// What a new record for `endpoint_id` has to be above, whoever filed the
    /// ones it has. An interrupted removal leaves some above the network epoch.
    async fn newest_record(&self, endpoint_id: &str) -> anyhow::Result<NewestRecord> {
        let coordinator = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;
        let mut newest = NewestRecord::default();
        if let Some(held) = self.current_record(endpoint_id) {
            newest.include(&held);
        }
        self.inner
            .reader
            .visit_key(record_key(endpoint_id), |content| {
                let record: SignedMemberRecord = parse_content(content)?;
                if record.endpoint_id != endpoint_id {
                    return Err(EntryRejection::NamesAnotherEndpoint);
                }
                verify_member_record(&coordinator, &record, 0)
                    .map_err(EntryRejection::Unverified)?;
                newest.include(&record);
                Ok(())
            })
            .await?;
        Ok(newest)
    }

    fn join_snapshot(&self) -> JoinSnapshot {
        let own_address = self.inner.self_record.lock().ipv4;
        let applied = self.inner.applied.lock();
        let mut also_held = applied.held_by_others();
        also_held.push((self.inner.self_endpoint_id.clone(), own_address));
        JoinSnapshot {
            members: applied.members.values().map(StoredMember::entry).collect(),
            also_held,
            revoked: applied.revoked.clone(),
            catching_up: matches!(applied.catch_up, CatchUp::CatchingUp { .. }),
        }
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
        anyhow::ensure!(
            self.inner
                .applied
                .lock()
                .members
                .contains_key(&entry.endpoint_id),
            "member record not published yet"
        );
        self.publish_admission(entry.clone()).await
    }

    /// Rebuild AuthCache, routes, and ACL from authoritative membership.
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
        if !self.has_caught_up() {
            // They may refuse this node's outdated grant, and a sync with them
            // is what brings the new one.
            for peer in self.peers() {
                auth.insert(peer, network_id);
            }
        }
        self.evict_revoked_from_auth(auth);
        self.apply_to_routes(routes, acl, policy);
    }

    /// Publish endpoint-owned SSH metadata without coordinator authority.
    pub async fn set_ssh_host_key(&self, openssh_pubkey: &str) -> anyhow::Result<()> {
        let key = openssh_pubkey.trim();
        if key.is_empty() {
            anyhow::bail!("SSH host key is empty");
        }
        anyhow::ensure!(
            self.current_record(&self.inner.self_endpoint_id).is_some(),
            "cannot publish SSH metadata without current membership"
        );
        let mut last_sequence = 0;
        self.inner
            .reader
            .visit_key(metadata_key(&self.inner.self_endpoint_id), |content| {
                let record = verify_metadata_entry(
                    self.inner.network_id,
                    &self.inner.self_endpoint_id,
                    content,
                )?;
                last_sequence = last_sequence.max(record.sequence);
                Ok(())
            })
            .await
            .context("read current SSH metadata")?;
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
        self.set_json(metadata_key(&record.endpoint_id), &record)
            .await?;
        self.change_membership(|applied| {
            if let Some(member) = applied.members.get_mut(&record.endpoint_id) {
                member.ssh_host_key = Some(key.to_string());
            }
        });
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
        // Before the lock is released, so that an older grant is never sent last.
        self.inner.grant_tx.send_replace(Some(record.grant.clone()));
        drop(current);
        tracing::info!(
            network = %self.inner.network_name,
            epoch = record.grant.network_epoch,
            sequence = record.sequence,
            "adopted re-issued network grant"
        );
    }

    /// Coordinator revokes one peer: bumps epoch once and re-issues grants for
    /// all surviving members.
    pub async fn kick_peer(&self, endpoint_id: &str) -> anyhow::Result<Removal> {
        self.kick_peers(&[endpoint_id.to_string()]).await
    }

    /// Coordinator revokes a batch of peers with a single epoch bump: writes
    /// revocations, re-issues grants and member records at the new epoch for
    /// everyone else who is admitted (including the coordinator and members
    /// left out by an address clash), then publishes the new epoch record.
    /// Writes nothing unless every id is a full endpoint id.
    ///
    /// Until this node has caught up, only the revocations go out: they count
    /// whatever their epoch. The peers are queued for the rest.
    pub async fn kick_peers(&self, endpoint_ids: &[String]) -> anyhow::Result<Removal> {
        self.sign_exclusively(self.remove(endpoint_ids)).await
    }

    async fn remove(&self, endpoint_ids: &[String]) -> anyhow::Result<Removal> {
        let mut targets = endpoint_ids
            .iter()
            .map(|id| canonical_endpoint_id(id))
            .collect::<anyhow::Result<Vec<String>>>()?;
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return Ok(Removal::Complete);
        }

        if !self.has_caught_up() {
            // First, so that a stop in between loses nothing. If it fails, they
            // still have to get out.
            let mut removal = Removal::RecordsFollow;
            for endpoint_id in &targets {
                if let Err(error) =
                    queue_kick(&self.inner.paths, self.inner.network_id, endpoint_id)
                {
                    tracing::warn!(?error, peer = %endpoint_id, "queue the rest of a removal");
                    removal = Removal::RecordsNotQueued;
                }
            }
            // At the epoch it knows: a higher one would look like a removal
            // that repair has to finish.
            self.file_revocations(&targets, self.network_epoch())
                .await?;
            self.change_membership(|applied| {
                for endpoint_id in &targets {
                    applied.remove(endpoint_id.clone());
                }
            });
            return Ok(removal);
        }

        let new_epoch = self.network_epoch().saturating_add(1);
        let kicked_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
        self.file_revocations(&targets, new_epoch).await?;

        self.apply_filed_revocations(self.own_revocations()).await?;
        let survivors: Vec<SignedMemberRecord> = {
            let applied = self.inner.applied.lock();
            applied
                .records()
                .filter(|record| {
                    record.status != "kicked"
                        && !applied.revoked.contains(&record.endpoint_id)
                        && !kicked_set.contains(record.endpoint_id.as_str())
                })
                .cloned()
                .collect()
        };

        // Publish re-issued survivor records before bumping meta/epoch so
        // peers that sync records first already hold valid new-epoch grants.
        let mut reissued = Vec::with_capacity(survivors.len());
        for survivor in survivors {
            let record = self.reissue_record(survivor, new_epoch).await?;
            reissued.push(record);
        }

        self.publish_epoch(new_epoch).await?;

        let new_self_record = reissued
            .iter()
            .find(|record| record.endpoint_id == self.inner.self_endpoint_id)
            .cloned();
        self.change_membership(|applied| {
            applied.epoch = applied.epoch.max(new_epoch);
            for endpoint_id in targets {
                applied.remove(endpoint_id);
            }
            for record in reissued {
                if let Some(current) = applied.record_mut(&record.endpoint_id) {
                    *current = record;
                }
            }
        });
        if let Some(record) = new_self_record {
            self.adopt_self_record(&record);
        }
        self.expect_everyone_to_sync();
        Ok(Removal::Complete)
    }

    async fn file_revocations(&self, endpoint_ids: &[String], epoch: u64) -> anyhow::Result<()> {
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        for endpoint_id in endpoint_ids {
            let revocation = sign_revocation(
                sk,
                Revocation {
                    endpoint_id: endpoint_id.clone(),
                    network_epoch: epoch,
                    reason: "kicked".into(),
                    sig: String::new(),
                },
            )?;
            self.set_json(revocation_key(endpoint_id), &revocation)
                .await?;
        }
        Ok(())
    }

    /// Signs and publishes the successor of `record`, at `epoch`.
    async fn reissue_record(
        &self,
        record: SignedMemberRecord,
        epoch: u64,
    ) -> anyhow::Result<SignedMemberRecord> {
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        let grant = self.issue_grant(&record.endpoint_id, record.grant.role, epoch)?;
        let record = sign_member_record(
            sk,
            SignedMemberRecord {
                sequence: next_sequence(record.sequence),
                grant,
                ..record
            },
        )?;
        self.write_member_record(&record).await?;
        Ok(record)
    }

    async fn publish_epoch(&self, network_epoch: u64) -> anyhow::Result<()> {
        let Some(sk) = &self.inner.coordinator_signing_key else {
            anyhow::bail!("coordinator signing key not configured");
        };
        let epoch = EpochRecord {
            network_epoch,
            sig: String::new(),
        };
        let epoch = sign_epoch(sk, epoch)?;
        self.set_json(epoch_key(), &epoch).await
    }

    /// Completes what past removals left undone: signs a new record for
    /// everyone genuinely admitted whose newest one is below the epoch, and
    /// publishes the epoch of a removal that stopped half-way.
    ///
    /// Only once this node has caught up, and inside [`Self::sign_exclusively`].
    /// An epoch and the revocations that go with it arrive in any order, and
    /// without them this would bring back the people they removed.
    async fn repair(&self) -> anyhow::Result<()> {
        let unread = self.unread_revocations().await?;
        if unread > 0 {
            tracing::warn!(
                network = %self.inner.network_name,
                unread,
                "own revocations cannot be read; members left behind by a removal stay out"
            );
            return Ok(());
        }
        let coordinator = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;
        let genesis = self.genesis().context("missing genesis")?;
        let unfinished = self
            .derive_membership(&genesis, &coordinator)
            .await?
            .unfinished_removal();
        for peer in &unfinished.doubtful {
            tracing::warn!(
                network = %self.inner.network_name,
                %peer,
                "a member may have been removed: a removal by part of an id may have \
                 deleted theirs; they stay out until they are admitted again"
            );
        }
        if unfinished.left_behind.is_empty() && unfinished.epoch_is_published {
            return Ok(());
        }
        for record in unfinished.left_behind {
            let record = self.reissue_record(record, unfinished.epoch).await?;
            tracing::info!(
                network = %self.inner.network_name,
                peer = %record.endpoint_id,
                epoch = unfinished.epoch,
                "signed a new record for a member left behind by a removal"
            );
        }
        if !unfinished.epoch_is_published {
            self.publish_epoch(unfinished.epoch).await?;
        }
        self.rebuild_from_doc().await
    }

    /// The ids under which this node filed a revocation, readable or not. On the
    /// coordinator that alone proves a removal, since nobody else can write as
    /// its author.
    async fn filed_revocations(&self, query: impl Into<Query>) -> anyhow::Result<HashSet<String>> {
        let entries = self.inner.reader.entries(query).await?;
        let ids = entries
            .iter()
            .filter_map(|entry| match EntryKey::parse(entry.key()) {
                Ok(EntryKey::Revocation(id)) => Some(id.to_string()),
                _ => None,
            });
        Ok(ids.collect())
    }

    fn own_revocations(&self) -> Query {
        Query::author(self.inner.author)
            .key_prefix(REVOCATIONS_PREFIX)
            .build()
    }

    /// Removes those whose [`Self::filed_revocations`] arrived since the last
    /// rebuild. Only for the coordinator, before it signs.
    async fn apply_filed_revocations(&self, query: impl Into<Query>) -> anyhow::Result<()> {
        let filed = self.filed_revocations(query).await?;
        if !filed.is_empty() {
            self.change_membership(|applied| {
                for endpoint_id in filed {
                    applied.remove(endpoint_id);
                }
            });
        }
        Ok(())
    }

    /// How many entries that this node filed as a revocation do not prove one.
    /// Those of other authors do not count: any member can file one.
    async fn unread_revocations(&self) -> anyhow::Result<usize> {
        let coordinator = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;
        let mut unread = 0;
        self.inner
            .reader
            .visit(
                self.own_revocations(),
                |_| Ok(true),
                |_, content| {
                    let read = content.and_then(|content| {
                        let revocation: Revocation = parse_content(content)?;
                        verify_revocation(&coordinator, &revocation)
                            .map_err(EntryRejection::Unverified)
                    });
                    unread += usize::from(read.is_err());
                    read
                },
            )
            .await?;
        Ok(unread)
    }

    /// Derives membership from the document and applies it.
    pub async fn rebuild_from_doc(&self) -> anyhow::Result<()> {
        let started_before = self.inner.applied.lock().order.last_started;
        while !self.try_rebuild(started_before).await? {}
        Ok(())
    }

    /// Whether membership now reflects the document as it was when the rebuild
    /// numbered `started_before` was the latest to have started, or newer.
    ///
    /// What a rebuild applies depends on what the node held when it began, so
    /// it applies nothing if that has changed in the meantime.
    async fn try_rebuild(&self, started_before: u64) -> anyhow::Result<bool> {
        let read = self.read_membership().await?;
        Ok(self.apply_membership(read, started_before))
    }

    /// What a rebuild starts from.
    fn held(&self) -> HeldMembership {
        let applied = self.inner.applied.lock();
        HeldMembership {
            epoch: applied.epoch,
            revoked: applied.revoked.clone(),
            records: applied
                .records()
                .chain(applied.left_behind.values())
                .map(|record| (record.endpoint_id.clone(), record.clone()))
                .collect(),
        }
    }

    async fn derive_membership<'a>(
        &self,
        genesis: &'a Genesis,
        coordinator: &'a VerifyingKey,
    ) -> anyhow::Result<MembershipDerivation<'a>> {
        let mut derivation =
            MembershipDerivation::new(genesis, coordinator, Timestamp::now(), self.held());
        for query in membership_entries() {
            self.inner
                .reader
                .visit(
                    query,
                    |key| EntryKey::parse(key).map(|key| !matches!(key, EntryKey::Metadata(_))),
                    |key, content| derivation.add(key, content),
                )
                .await?;
        }
        if self.inner.coordinator_signing_key.is_some() {
            derivation.add_filed_revocations(self.filed_revocations(self.own_revocations()).await?);
        }
        Ok(derivation)
    }

    async fn read_membership(&self) -> anyhow::Result<ReadMembership> {
        let (rebuild, changes_at_start) = {
            let order = &mut self.inner.applied.lock().order;
            order.last_started += 1;
            (order.last_started, order.changes)
        };
        let coord_vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)
            .context("coordinator verifying key")?;

        let reader = &self.inner.reader;
        let network_id = self.inner.network_id;

        let local_genesis = self.inner.genesis.read().clone();
        let mut verified_genesis = None;
        reader
            .visit_key(genesis_key(), |content| {
                let candidate: Genesis = parse_content(content)?;
                verify_genesis(&coord_vk, &candidate).map_err(EntryRejection::Unverified)?;
                if candidate.network_id == network_id
                    && local_genesis
                        .as_ref()
                        .is_none_or(|local| local.address_plan == candidate.address_plan)
                {
                    verified_genesis.get_or_insert(candidate);
                    Ok(())
                } else {
                    Err(EntryRejection::AnotherNetwork)
                }
            })
            .await?;
        let genesis = verified_genesis
            .or(local_genesis)
            .context("missing valid genesis; recreate with `tunnet create`")?;
        *self.inner.genesis.write() = Some(genesis.clone());

        self.refresh_relay_config(&coord_vk).await?;

        let derivation = self.derive_membership(&genesis, &coord_vk).await?;
        let EffectiveMembership {
            epoch,
            revoked,
            records,
            left_out,
            left_behind,
            outdated,
        } = derivation.finish();
        for endpoint_id in &outdated {
            // Every removal leaves some behind, so these are not worth a warning.
            tracing::debug!(peer = %endpoint_id, "member record is below the network epoch");
        }

        // Read only for members: anyone can sign metadata for an endpoint they made up.
        let mut metadata: HashMap<String, SignedMemberMetadata> = HashMap::new();
        reader
            .visit(
                Query::all().key_prefix(PEERS_PREFIX),
                |key| {
                    Ok(matches!(
                        EntryKey::parse(key),
                        Ok(EntryKey::Metadata(id)) if records.contains_key(id)
                    ))
                },
                |key, content| {
                    let EntryKey::Metadata(endpoint_id) = EntryKey::parse(key)? else {
                        return Err(EntryRejection::UnrecognizedKey);
                    };
                    let candidate = verify_metadata_entry(network_id, endpoint_id, content?)?;
                    if metadata
                        .get(endpoint_id)
                        .is_none_or(|current| candidate.sequence > current.sequence)
                    {
                        metadata.insert(endpoint_id.to_string(), candidate);
                    }
                    Ok(())
                },
            )
            .await?;

        let members = records
            .into_iter()
            .map(|(endpoint_id, record)| {
                let ssh_host_key = metadata.remove(&endpoint_id).map(|m| m.ssh_host_key);
                let member = StoredMember {
                    record,
                    ssh_host_key,
                };
                (endpoint_id, member)
            })
            .collect();
        Ok(ReadMembership {
            rebuild,
            changes_at_start,
            epoch,
            revoked,
            members,
            left_out,
            left_behind,
        })
    }

    /// See [`Self::try_rebuild`].
    fn apply_membership(&self, read: ReadMembership, started_before: u64) -> bool {
        let mut applied = self.inner.applied.lock();
        if applied.order.changes != read.changes_at_start {
            return applied.order.last_applied > started_before;
        }
        applied.order.changes += 1;
        applied.order.last_applied = read.rebuild;
        applied.members = read.members;
        applied.revoked = read.revoked;
        applied.left_behind = read.left_behind;
        if read.epoch > 0 {
            applied.epoch = read.epoch;
        }
        let known_clashes = std::mem::replace(&mut applied.left_out, read.left_out.clone());
        let own_record = applied.record(&self.inner.self_endpoint_id).cloned();
        drop(applied);
        self.log_new_clashes(&known_clashes, &read.left_out);
        if let Some(record) = own_record {
            self.adopt_self_record(&record);
        }
        self.renew_outdated_grant();
        true
    }

    fn log_new_clashes(
        &self,
        known: &HashMap<String, LeftOutMember>,
        left_out: &HashMap<String, LeftOutMember>,
    ) {
        for (endpoint_id, member) in left_out {
            if known.get(endpoint_id).is_some_and(|known| {
                known.address_kept_by == member.address_kept_by
                    && known.record.ipv4 == member.record.ipv4
            }) {
                continue;
            }
            tracing::warn!(
                network = %self.inner.network_name,
                address = %member.record.ipv4,
                kept = %member.address_kept_by,
                left_out = %endpoint_id,
                "two members hold one address; one of them is left out"
            );
        }
    }

    /// What this node knows about the network relay config.
    pub fn known_relay_config(&self) -> KnownRelayConfig {
        self.inner.relay_config.read().clone()
    }

    /// Newest verified network relay config (synced or last persisted).
    pub fn relay_config(&self) -> Option<SignedRelayConfig> {
        self.inner.relay_config.read().signed().cloned()
    }

    async fn refresh_relay_config(&self, vk: &VerifyingKey) -> anyhow::Result<()> {
        let mut known = self.inner.relay_config.read().clone();
        let mut newer = None;
        self.inner
            .reader
            .visit_key(RELAY_CONFIG_KEY, |content| {
                let record: SignedRelayConfig = parse_content(content)?;
                verify_relay_config(vk, self.inner.network_id, &record)
                    .map_err(EntryRejection::Unverified)?;
                if known.is_superseded_by(&record) {
                    known = KnownRelayConfig::Signed(record.clone());
                    newer = Some(record);
                }
                Ok(())
            })
            .await?;
        if let Some(record) = newer {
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
        let sequence = next_sequence(self.relay_config().map_or(0, |current| current.sequence));
        let record = sign_relay_config(sk, self.inner.network_id, sequence, policy)?;
        self.set_json(Bytes::from(RELAY_CONFIG_KEY), &record)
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

    /// The endpoints this node keeps itself authenticated with: everyone
    /// admitted, whether or not a clash left them out. While it catches up, also
    /// those whom only a repair makes members again.
    pub fn peers(&self) -> Vec<String> {
        let mut peers: HashSet<String> = {
            let applied = self.inner.applied.lock();
            let admitted = applied.records().map(|record| record.endpoint_id.clone());
            let mut peers: HashSet<String> = admitted.collect();
            if applied.catch_up != CatchUp::Done {
                let left_behind = applied.left_behind.keys();
                let repairable =
                    left_behind.filter(|id| !may_have_been_removed(&applied.revoked, id));
                peers.extend(repairable.cloned());
            }
            peers
        };
        peers.extend(self.inner.coordinator_endpoint_id.clone());
        peers.remove(&self.inner.self_endpoint_id);
        peers.into_iter().collect()
    }

    fn expect_everyone_to_sync(&self) {
        let mut reached = self.inner.reached.lock();
        reached.clear();
        self.inner.published.send_replace(SystemTime::now());
    }

    /// Changes whenever [`Self::awaits_sync`] holds for every peer again.
    pub(crate) fn subscribe_published(&self) -> tokio::sync::watch::Receiver<SystemTime> {
        self.inner.published.subscribe()
    }

    /// Whether this node is the coordinator and `peer` may lack something it
    /// published.
    pub(crate) fn awaits_sync(&self, peer: &str) -> bool {
        self.inner.coordinator_signing_key.is_some() && !self.inner.reached.lock().contains(peer)
    }

    /// A sync with `peer` that began at `started` has completed.
    fn note_sync(&self, peer: &EndpointId, started: SystemTime) {
        let mut reached = self.inner.reached.lock();
        let published = *self.inner.published.borrow();
        // Otherwise a clock set back would have every peer synced over and
        // over until it catches up.
        let clock_was_set_back = SystemTime::now() < published;
        if started >= published || clock_was_set_back {
            reached.insert(peer.to_string());
        }
    }

    pub(super) fn content_requests(&self) -> Arc<ContentRequests> {
        self.inner.content_requests.clone()
    }

    pub(super) fn coordinator(&self) -> Option<EndpointId> {
        self.inner.coordinator_endpoint_id.as_ref()?.parse().ok()
    }

    pub(super) fn blobs(&self) -> FsStore {
        self.inner.reader.blobs().clone()
    }

    /// Content that decides who is a member, and that this node holds only the
    /// entries of.
    pub(super) async fn missing_content(&self) -> anyhow::Result<Vec<iroh_blobs::Hash>> {
        self.inner
            .reader
            .missing(membership_entries(), decides_membership)
            .await
    }

    /// Syncs the document with `peers`. iroh-docs adds the few it remembers,
    /// and never tries again those that do not answer.
    pub(crate) async fn sync_with(&self, peers: Vec<EndpointId>) -> anyhow::Result<()> {
        let peers = peers.into_iter().map(EndpointAddr::new).collect();
        self.inner.doc.start_sync(peers).await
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
        // A removal while this node catches up adds to the queue.
        self.sign_exclusively(async {
            let kicks: Vec<String> = serde_json::from_slice(&std::fs::read(&kick_path)?)?;
            let (kicks, invalid): (Vec<String>, Vec<String>) = kicks
                .into_iter()
                .partition(|id| canonical_endpoint_id(id).is_ok());
            if !self.has_caught_up() {
                let revoked = self.revoked_snapshot();
                if kicks.iter().all(|id| revoked.contains(id)) {
                    return Ok(());
                }
            }
            for peer in invalid {
                tracing::warn!(%peer, "dropping a queued removal that names no full endpoint id");
            }
            if self.remove(&kicks).await? == Removal::Complete {
                let _ = std::fs::remove_file(&kick_path);
            }
            Ok(())
        })
        .await?;
        // Gives an address that a removal freed to the member left out of it.
        self.rebuild_from_doc().await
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
                let _ = tunnet_common::persistence::create_private_dir_all(parent);
            }
            tunnet_common::persistence::atomic_write(pending_path, json)?;
        }
        Ok(())
    }

    pub async fn read_suggested_policy(
        &self,
    ) -> anyhow::Result<Option<crate::direct::policy_docs::SuggestedPolicy>> {
        use crate::direct::policy_docs::{
            POLICY_BUNDLE_KEY, PolicyBundleDoc, verify_policy_bundle,
        };

        let vk = verifying_key_from_hex(&self.inner.coordinator_verifying_key)?;
        let mut effective: Option<PolicyBundleDoc> = None;
        self.inner
            .reader
            .visit_key(POLICY_BUNDLE_KEY, |content| {
                let candidate: PolicyBundleDoc = parse_content(content)?;
                verify_policy_bundle(&vk, &candidate).map_err(EntryRejection::Unverified)?;
                if effective
                    .as_ref()
                    .is_none_or(|current| candidate.version > current.version)
                {
                    effective = Some(candidate);
                }
                Ok(())
            })
            .await?;
        Ok(effective)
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

        self.set_str(
            Bytes::from(POLICY_BUNDLE_KEY),
            &serde_json::to_string(&bundle)?,
        )
        .await?;
        Ok(())
    }

    pub async fn clear_firewall_policy(&self) -> anyhow::Result<()> {
        use crate::direct::policy_docs::POLICY_BUNDLE_KEY;

        self.set_str(Bytes::from(POLICY_BUNDLE_KEY), "").await?;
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

impl crate::direct::join::JoinPublisher for DocsMembership {
    fn snapshot(&self) -> JoinSnapshot {
        self.join_snapshot()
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
    use iroh::Endpoint;
    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::protocol::Router;
    use iroh_blobs::BlobsProtocol;

    use super::*;
    use crate::acl::SelfIdentity;
    use crate::direct::addrplan::{allocate_peer_ip, select_peer_cidr};
    use crate::direct::authority::JoinDecision;
    use crate::direct::grants::{
        GENESIS_SCHEMA_VERSION, generate_coordinator_keypair, sign_genesis,
    };
    use crate::direct::join::{JoinPublisher, JoinResponse, resolve_once};
    use crate::direct::missing_content::fetch_missing_content;
    use crate::identity::AgentIdentity;

    /// A coordinator whose membership was only opened: it has no background
    /// task, so nothing but the test changes what it holds.
    struct OpenedCoordinator {
        _state_dir: tempfile::TempDir,
        endpoint: Endpoint,
        lookup: MemoryLookup,
        docs: DocsMembership,
        genesis: Genesis,
    }

    impl OpenedCoordinator {
        async fn new() -> Self {
            Self::open_following(None).await
        }

        /// Takes `coordinator` for the one to ask, as any other member would.
        async fn open_following(coordinator: Option<EndpointId>) -> Self {
            let state_dir = tempfile::tempdir().unwrap();
            let paths = StatePaths::from_dir(state_dir.path().to_path_buf());
            paths.ensure().unwrap();
            let identity = AgentIdentity::generate();
            let self_id = identity.endpoint_id_hex();
            let (sk, vk) = generate_coordinator_keypair();
            let now = Timestamp::now();
            let network_id = Uuid::new_v4();
            let genesis = Genesis {
                schema_version: GENESIS_SCHEMA_VERSION,
                network_id,
                network_name: "home".into(),
                coordinator_endpoint_id: self_id.clone(),
                coordinator_verifying_key: hex::encode(vk.to_bytes()),
                address_plan: select_peer_cidr(&[], &[]).unwrap(),
                created_at: now,
                sig: String::new(),
            };
            let genesis = sign_genesis(&sk, genesis).unwrap();
            let grant = NetworkGrant {
                network_id,
                endpoint_id: self_id.clone(),
                role: MemberRole::Coordinator,
                network_epoch: 0,
                issued_at: now,
                expires_at: grant_expiry(now).unwrap(),
                content_key: String::new(),
                sig: String::new(),
            };
            let self_record = SignedMemberRecord {
                schema_version: MEMBER_SCHEMA_VERSION,
                network_id,
                endpoint_id: self_id.clone(),
                hostname: "coordinator".into(),
                ipv4: address(&genesis, 1),
                tags: vec![],
                status: default_active(),
                sequence: 1,
                joined_at: now,
                grant: sign_grant(&sk, grant).unwrap(),
                endpoint_sig: String::new(),
                coordinator: true,
            };
            let direct = DirectState {
                network_name: genesis.network_name.clone(),
                join_secret: String::new(),
                topic_hash: String::new(),
                network_id,
                coordinator: true,
                open: false,
                hostname: "coordinator".into(),
                coordinator_endpoint_id: Some(
                    coordinator.map_or_else(|| self_id.clone(), |id| id.to_string()),
                ),
                coordinator_verifying_key: Some(genesis.coordinator_verifying_key.clone()),
                network_epoch: 0,
                genesis: genesis.clone(),
                self_record: sign_member_record(&sk, self_record).unwrap(),
                doc_ticket: None,
                namespace_id: None,
                coordinator_signing_key: None,
                network_grant: None,
                content_key: None,
                auto_accept_firewall: false,
                created_at: now,
            };

            let lookup = MemoryLookup::new();
            let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
                .secret_key(iroh::SecretKey::from_bytes(&identity.secret_bytes))
                .address_lookup(lookup.clone())
                .bind()
                .await
                .unwrap();
            let blobs_dir = paths.blobs_dir();
            std::fs::create_dir_all(&blobs_dir).unwrap();
            let blobs = FsStore::load(&blobs_dir).await.unwrap();
            let gossip = Gossip::builder().spawn(endpoint.clone());
            let docs = Docs::memory()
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
                Default::default(),
            );
            let (docs, _) = DocsMembership::open(&DocsBootstrap {
                docs,
                gossip,
                paths: &paths,
                direct: &direct,
                self_endpoint_id: &self_id,
                coordinator_signing_key: Some(sk),
                endpoint_signing_key: identity.signing_key.clone(),
                coordinator_verifying_key: genesis.coordinator_verifying_key.clone(),
                content_key: String::new(),
                blobs,
                routes,
                acl,
                auth: AuthCache::new(),
                policy: Default::default(),
                firewall: None,
                dns: DnsConfig::default(),
                relay_config: Arc::new(parking_lot::RwLock::new(KnownRelayConfig::Unpublished)),
                relay_runtime: None,
                authority: None,
                catch_up_limits: CatchUpLimits::default(),
            })
            .await
            .unwrap();
            Self {
                _state_dir: state_dir,
                endpoint,
                lookup,
                docs,
                genesis,
            }
        }

        async fn admit(&self, hostname: &str, host: u32) -> String {
            let endpoint_id = AgentIdentity::generate().endpoint_id_hex();
            self.admit_endpoint(&endpoint_id, hostname, host).await;
            endpoint_id
        }

        async fn admit_endpoint(&self, endpoint_id: &str, hostname: &str, host: u32) {
            let mut entry = entry(&self.genesis, endpoint_id, host);
            entry.hostname = hostname.into();
            self.docs.admit_peer(&entry).await.unwrap();
        }

        fn authority(&self) -> DirectAuthority {
            let paths = &self.docs.inner.paths;
            let genesis = self.genesis.clone();
            DirectAuthority::load(paths, genesis.network_id, genesis, String::new()).unwrap()
        }

        /// The address that someone with a new one-time invite is given.
        async fn decide(&self, authority: &DirectAuthority, endpoint_id: &str) -> Ipv4Addr {
            let secret = one_time_invite(authority).await;
            let decision = authority
                .decide(endpoint_id, "h".into(), &secret, &self.docs.snapshot())
                .await;
            let JoinDecision::Admit { entry, .. } = decision else {
                panic!("{decision:?}");
            };
            entry.ipv4
        }

        /// Someone whom an empty network would give the address of `host`.
        fn newcomer_preferring(&self, host: u32) -> String {
            let genesis = &self.genesis;
            let free = HashSet::new();
            std::iter::repeat_with(|| AgentIdentity::generate().endpoint_id_hex())
                .find(|id| {
                    let preferred =
                        allocate_peer_ip(&genesis.address_plan, &genesis.network_id, id, &free);
                    preferred.unwrap() == address(genesis, host)
                })
                .unwrap()
        }

        /// Files a record that was signed without regard to who holds the
        /// address, by v0.10.5 or before this coordinator was restored.
        async fn file_record(&self, endpoint_id: &str, host: u32) {
            let docs = &self.docs;
            let entry = entry(&self.genesis, endpoint_id, host);
            let grant = docs.issue_grant(endpoint_id, MemberRole::Member, docs.network_epoch());
            let record = docs.build_record(&entry, grant.unwrap(), 1).unwrap();
            docs.write_member_record(&record).await.unwrap();
            docs.rebuild_from_doc().await.unwrap();
        }

        fn is_member(&self, endpoint_id: &str) -> bool {
            self.docs
                .inner
                .applied
                .lock()
                .members
                .contains_key(endpoint_id)
        }
    }

    /// Runs on its own thread and runtime, because threads that wait for each
    /// other would also keep a runtime from ending and a timeout from firing.
    fn within_a_minute(what: &str, test: impl AsyncFnOnce() + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        let running = std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(8)
                .enable_all()
                .build()
                .unwrap()
                .block_on(test());
            done.send(()).unwrap();
        });
        match finished.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(()) => running.join().unwrap(),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("{what} never ended"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::panic::resume_unwind(running.join().unwrap_err())
            }
        }
    }

    #[test]
    fn rebuilds_and_removals_do_not_wait_for_each_other_forever() {
        within_a_minute("rebuilds during removals", async || {
            let coordinator = OpenedCoordinator::new().await;
            let removals = 50;
            let stop = tokio_util::sync::CancellationToken::new();
            let mut rebuilding = tokio::task::JoinSet::new();
            for _ in 0..4 {
                let docs = coordinator.docs.clone();
                let stop = stop.clone();
                rebuilding.spawn(async move {
                    while !stop.is_cancelled() {
                        docs.rebuild_from_doc().await.unwrap();
                    }
                });
            }
            // A rebuild spends nearly all its time in the document. These only
            // do what it does before that, so that they meet every removal.
            for _ in 0..3 {
                let docs = coordinator.docs.clone();
                let stop = stop.clone();
                rebuilding.spawn(async move {
                    while !stop.is_cancelled() {
                        docs.held();
                        tokio::task::yield_now().await;
                    }
                });
            }
            for seed in 0..removals {
                let docs = coordinator.docs.clone();
                let target = endpoint(seed).to_string();
                tokio::spawn(async move { docs.kick_peer(&target).await })
                    .await
                    .unwrap()
                    .unwrap();
            }
            stop.cancel();
            while let Some(ended) = rebuilding.join_next().await {
                ended.unwrap();
            }
            assert_eq!(coordinator.docs.network_epoch(), u64::from(removals));
        });
    }

    #[tokio::test]
    async fn an_older_rebuild_does_not_undo_a_repair() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = coordinator.admit("alice", 2).await;
        docs.publish_epoch(1).await.unwrap();
        docs.rebuild_from_doc().await.unwrap();
        assert!(!coordinator.is_member(&alice));
        let older = docs.read_membership().await.unwrap();

        docs.repair().await.unwrap();
        docs.apply_membership(older, 0);

        assert!(coordinator.is_member(&alice));
        assert_eq!(docs.network_epoch(), 1);
    }

    #[tokio::test]
    async fn missing_content_needs_no_other_sync_when_the_first_attempt_fails() {
        let node = OpenedCoordinator::new().await;
        let content = b"a statement about someone";
        let peer_dir = tempfile::tempdir().unwrap();
        let peer_blobs = FsStore::load(peer_dir.path()).await.unwrap();
        let hash = peer_blobs.add_bytes(&content[..]).await.unwrap().hash;
        let peer = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .unwrap();
        let router = Router::builder(peer.clone())
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&peer_blobs, None))
            .spawn();
        node.admit_endpoint(&peer.id().to_string(), "peer", 2).await;
        let inner = &node.docs.inner;
        inner
            .doc
            .set_hash(
                inner.author,
                format!("{REVOCATIONS_PREFIX}{}", endpoint(7)),
                hash,
                content.len() as u64,
            )
            .await
            .unwrap();
        assert_eq!(node.docs.missing_content().await.unwrap(), [hash]);

        // What one completed sync leaves behind.
        inner.content_requests.ask(peer.id());
        let give_an_address_later = async {
            // Not needed to pass: it lets the first attempt fail.
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            assert!(!node.docs.blobs().has(hash).await.unwrap());
            node.lookup.add_endpoint_info(peer.addr());
            inner.content_requests.fetched().await;
        };
        tokio::select! {
            () = fetch_missing_content(node.endpoint.clone(), node.docs.downgrade()) => {
                panic!("stopped fetching while the membership is in use")
            }
            fetched = tokio::time::timeout(
                std::time::Duration::from_secs(90),
                give_an_address_later,
            ) => fetched.expect("the content must be fetched"),
        }

        assert!(node.docs.missing_content().await.unwrap().is_empty());
        router.shutdown().await.unwrap();
    }

    /// Resets the first request on a connection that stays open, as iroh-blobs
    /// does when its store is busy, and serves every later connection.
    #[derive(Debug, Clone)]
    struct FailsOnce {
        blobs: BlobsProtocol,
        failed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl ProtocolHandler for FailsOnce {
        async fn accept(
            &self,
            conn: iroh::endpoint::Connection,
        ) -> Result<(), iroh::protocol::AcceptError> {
            if self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return self.blobs.accept(conn).await;
            }
            let (mut send, _recv) = conn.accept_bi().await?;
            send.reset(3u32.into()).unwrap();
            conn.closed().await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_coordinator_that_fails_to_answer_is_asked_again() {
        let content = b"a statement about someone";
        let dir = tempfile::tempdir().unwrap();
        let blobs = FsStore::load(dir.path()).await.unwrap();
        let hash = blobs.add_bytes(&content[..]).await.unwrap().hash;
        let failed = Arc::<std::sync::atomic::AtomicBool>::default();
        let coordinator = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .unwrap();
        let fails_once = FailsOnce {
            blobs: BlobsProtocol::new(&blobs, None),
            failed: failed.clone(),
        };
        let router = Router::builder(coordinator.clone())
            .accept(iroh_blobs::ALPN, fails_once)
            .spawn();
        let node = OpenedCoordinator::open_following(Some(coordinator.id())).await;
        node.lookup.add_endpoint_info(coordinator.addr());
        let inner = &node.docs.inner;
        let key = format!("{REVOCATIONS_PREFIX}{}", endpoint(7));
        inner
            .doc
            .set_hash(inner.author, key, hash, content.len() as u64)
            .await
            .unwrap();

        // What one completed sync leaves behind.
        inner.content_requests.ask(coordinator.id());
        tokio::select! {
            () = fetch_missing_content(node.endpoint.clone(), node.docs.downgrade()) => {
                panic!("stopped fetching while the membership is in use")
            }
            fetched = tokio::time::timeout(
                std::time::Duration::from_secs(90),
                inner.content_requests.fetched(),
            ) => fetched.expect("the content must be fetched"),
        }

        assert!(failed.load(std::sync::atomic::Ordering::SeqCst));
        assert!(node.docs.blobs().has(hash).await.unwrap());
        router.shutdown().await.unwrap();
    }

    fn address(genesis: &Genesis, host: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(genesis.address_plan.peer_cidr.network()) + host)
    }

    fn entry(genesis: &Genesis, endpoint_id: &str, host: u32) -> MembershipEntry {
        MembershipEntry {
            endpoint_id: endpoint_id.into(),
            hostname: "h".into(),
            ipv4: address(genesis, host),
            tags: vec![],
            joined_at: Timestamp::now(),
            coordinator: false,
            status: default_active(),
            ssh_host_key: None,
        }
    }

    async fn one_time_invite(authority: &DirectAuthority) -> String {
        let expires = jiff::Span::new().hours(1);
        let invite = authority.issue_invite("c", false, false, expires).await;
        invite.unwrap().invite_secret
    }

    /// What a removal leaves of someone who was falsely revoked meanwhile.
    #[tokio::test]
    async fn those_left_behind_by_a_removal_keep_their_addresses() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let authority = coordinator.authority();
        let alice = coordinator.admit("alice", 2).await;
        docs.publish_epoch(1).await.unwrap();
        docs.rebuild_from_doc().await.unwrap();
        assert!(docs.snapshot_members().is_empty());

        for host in [1, 2] {
            let newcomer = coordinator.newcomer_preferring(host);
            let given = coordinator.decide(&authority, &newcomer).await;
            assert_ne!(given, address(&coordinator.genesis, host));
        }

        // The entry is replaced by one whose content has not arrived.
        let unread = iroh_blobs::Hash::new("not arrived");
        let inner = &docs.inner;
        inner
            .doc
            .set_hash(inner.author, record_key(&alice), unread, 100)
            .await
            .unwrap();
        for _ in 0..2 {
            docs.rebuild_from_doc().await.unwrap();
        }
        let newcomer = coordinator.newcomer_preferring(2);
        let alices = address(&coordinator.genesis, 2);
        assert_ne!(coordinator.decide(&authority, &newcomer).await, alices);
        assert_eq!(coordinator.decide(&authority, &alice).await, alices);
    }

    /// Whoever has something open for them must not take this for a removal.
    #[tokio::test]
    async fn those_left_behind_by_a_removal_have_no_route_but_stay_authenticated() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let network = coordinator.genesis.network_id;
        let alice = coordinator.admit("alice", 2).await;
        let (auth, routes) = (AuthCache::new(), RoutingTable::new());
        let own = SelfIdentity {
            endpoint_hex: docs.inner.self_endpoint_id.clone(),
            ip: address(&coordinator.genesis, 1),
            tags: vec![],
            network: "home".into(),
        };
        let acl = AclEngine::new(own, routes.clone(), Default::default());
        let state = || {
            docs.project_runtime(&auth, &routes, &acl, &Default::default());
            let route = routes.lookup_endpoint_in(network, &alice);
            (auth.contains_network(&alice, network), route.is_some())
        };
        assert_eq!(state(), (true, true));

        docs.publish_epoch(1).await.unwrap();
        docs.rebuild_from_doc().await.unwrap();
        assert_eq!(state(), (true, false));

        docs.kick_peer(&alice).await.unwrap();
        assert_eq!(state(), (false, false));
    }

    #[tokio::test]
    async fn the_address_of_a_coordinator_that_is_no_member_is_not_given_out() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        docs.kick_peer(&docs.inner.self_endpoint_id).await.unwrap();
        assert!(docs.snapshot_members().is_empty());

        let newcomer = coordinator.newcomer_preferring(1);
        let given = coordinator
            .decide(&coordinator.authority(), &newcomer)
            .await;

        assert_ne!(given, address(&coordinator.genesis, 1));
    }

    #[tokio::test]
    async fn a_left_out_member_holds_its_address_only_once_nobody_else_does() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let bob = coordinator.admit("bob", 2).await;
        let [second, third] = [7, 8].map(|seed| endpoint(seed).to_string());
        coordinator.file_record(&second, 2).await;
        coordinator.file_record(&third, 2).await;
        let shared = address(&coordinator.genesis, 2);
        let authority = coordinator.authority();
        assert_ne!(coordinator.decide(&authority, &third).await, shared);

        // Bob is gone, but no rebuild has given his address to the other yet.
        docs.kick_peer(&bob).await.unwrap();
        assert!(!coordinator.is_member(&second));
        let newcomer = coordinator.newcomer_preferring(2);
        assert_ne!(coordinator.decide(&authority, &newcomer).await, shared);

        docs.rebuild_from_doc().await.unwrap();
        assert!(coordinator.is_member(&second));
    }

    /// Changes the membership between a decision and its publication.
    struct ChangedMeanwhile<'a, C> {
        docs: &'a DocsMembership,
        change: Mutex<Option<C>>,
    }

    impl<C: Future<Output = ()> + Send> JoinPublisher for ChangedMeanwhile<'_, C> {
        fn snapshot(&self) -> JoinSnapshot {
            self.docs.snapshot()
        }

        async fn publish(
            &self,
            entry: MembershipEntry,
        ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
            let change = self.change.lock().take();
            if let Some(change) = change {
                change.await;
            }
            self.docs.publish(entry).await
        }

        async fn recover(
            &self,
            entry: &MembershipEntry,
        ) -> anyhow::Result<crate::direct::join::JoinAdmission> {
            self.docs.recover(entry).await
        }
    }

    async fn join_while(
        coordinator: &OpenedCoordinator,
        authority: &DirectAuthority,
        endpoint_id: &str,
        change: impl Future<Output = ()> + Send,
    ) -> JoinResponse {
        let secret = one_time_invite(authority).await;
        let publisher = ChangedMeanwhile {
            docs: &coordinator.docs,
            change: Mutex::new(Some(change)),
        };
        resolve_once(endpoint_id, "h".into(), &secret, authority, &publisher).await
    }

    #[tokio::test]
    async fn an_address_taken_since_the_decision_is_not_published() {
        let coordinator = OpenedCoordinator::new().await;
        let authority = coordinator.authority();
        let newcomer = coordinator.newcomer_preferring(2);
        let other = endpoint(7).to_string();

        let joined = join_while(&coordinator, &authority, &newcomer, async {
            coordinator.file_record(&other, 2).await;
        })
        .await;

        let given = joined.admission.expect("a new decision").ipv4;
        assert_ne!(given, address(&coordinator.genesis, 2));
        coordinator.docs.rebuild_from_doc().await.unwrap();
        assert!(coordinator.is_member(&newcomer));
        assert!(coordinator.is_member(&other));
        assert_eq!(coordinator.decide(&authority, &newcomer).await, given);
    }

    #[tokio::test]
    async fn someone_removed_since_the_decision_is_refused_as_removed() {
        let coordinator = OpenedCoordinator::new().await;
        let authority = coordinator.authority();
        let newcomer = coordinator.newcomer_preferring(2);

        let joined = join_while(&coordinator, &authority, &newcomer, async {
            coordinator.docs.kick_peer(&newcomer).await.unwrap();
        })
        .await;

        assert_eq!(joined.reason.as_deref(), Some("revoked"));
        assert!(!coordinator.is_member(&newcomer));
        // The address reserved for them is free again.
        let next = coordinator.newcomer_preferring(2);
        let given = coordinator.decide(&authority, &next).await;
        assert_eq!(given, address(&coordinator.genesis, 2));
    }

    /// Files a revocation whose content this node lacks, as it learns of one
    /// from its members once it was restored from a backup.
    async fn announce_revocation(docs: &DocsMembership, author: AuthorId, id: &str) {
        let content = iroh_blobs::Hash::new("not arrived");
        let doc = &docs.inner.doc;
        doc.set_hash(author, revocation_key(id), content, 100)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn someone_whose_removal_cannot_be_read_is_not_let_in() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let authority = coordinator.authority();
        let [removed, other] = [7, 8].map(|seed| endpoint(seed).to_string());
        announce_revocation(docs, docs.inner.author, &removed).await;
        // Anyone can file one, so theirs must not keep anybody out.
        let member = docs.docs_protocol().author_create().await.unwrap();
        announce_revocation(docs, member, &other).await;
        docs.rebuild_from_doc().await.unwrap();

        let refused = join_while(&coordinator, &authority, &removed, async {}).await;
        assert_eq!(refused.reason.as_deref(), Some("revoked"));
        assert!(!coordinator.is_member(&removed));
        let joined = join_while(&coordinator, &authority, &other, async {}).await;
        assert!(joined.admission.is_some());
    }

    #[tokio::test]
    async fn someone_whose_removal_arrives_since_the_decision_is_not_let_in() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let removed = endpoint(7).to_string();

        let refused = join_while(&coordinator, &coordinator.authority(), &removed, async {
            announce_revocation(docs, docs.inner.author, &removed).await;
        })
        .await;

        assert_eq!(refused.reason.as_deref(), Some("revoked"));
        assert!(!coordinator.is_member(&removed));
    }

    #[tokio::test]
    async fn a_removal_signs_nobody_whose_own_removal_has_just_arrived() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = coordinator.admit("alice", 2).await;
        let bob = coordinator.admit("bob", 3).await;
        // No rebuild has seen it yet.
        announce_revocation(docs, docs.inner.author, &bob).await;

        docs.kick_peer(&alice).await.unwrap();

        assert!(!coordinator.is_member(&bob));
        assert_eq!(docs.newest_record(&bob).await.unwrap().epoch, 0);
        docs.rebuild_from_doc().await.unwrap();
        assert!(!coordinator.is_member(&bob));
    }

    #[tokio::test]
    async fn a_removal_by_part_of_an_id_that_cannot_be_read_calls_for_approval() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let doubtful = endpoint(7).to_string();
        announce_revocation(docs, docs.inner.author, &doubtful[..6]).await;
        docs.rebuild_from_doc().await.unwrap();

        let authority = coordinator.authority();
        let asked = join_while(&coordinator, &authority, &doubtful, async {}).await;

        assert_eq!(asked.reason.as_deref(), Some("pending_approval"));
        assert!(!coordinator.is_member(&doubtful));
    }

    #[tokio::test]
    async fn someone_who_joins_since_the_decision_gets_another_address() {
        let coordinator = OpenedCoordinator::new().await;
        let authority = coordinator.authority();
        let [first, second] = [(); 2].map(|()| coordinator.newcomer_preferring(2));

        let joined = join_while(&coordinator, &authority, &first, async {
            let meanwhile = join_while(&coordinator, &authority, &second, async {}).await;
            assert!(meanwhile.admission.is_some());
        })
        .await;

        assert!(joined.admission.is_some());
        coordinator.docs.rebuild_from_doc().await.unwrap();
        assert!(coordinator.is_member(&first));
        assert!(coordinator.is_member(&second));
    }

    #[tokio::test]
    async fn an_older_rebuild_does_not_undo_an_admission() {
        let coordinator = OpenedCoordinator::new().await;
        let older = coordinator.docs.read_membership().await.unwrap();

        let alice = coordinator.admit("alice", 2).await;
        coordinator.docs.apply_membership(older, 0);

        assert!(coordinator.is_member(&alice));
        coordinator.docs.rebuild_from_doc().await.unwrap();
        assert!(coordinator.is_member(&alice));
    }

    #[tokio::test]
    async fn a_peer_is_reached_by_a_sync_that_began_after_the_last_removal() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let peer = endpoint(7);
        let awaits_sync = || docs.awaits_sync(&peer.to_string());
        assert!(awaits_sync());
        let before_removal = SystemTime::now();
        docs.note_sync(&peer, before_removal);
        assert!(!awaits_sync());

        let alice = coordinator.admit("alice", 2).await;
        assert!(!awaits_sync());
        docs.kick_peer(&alice).await.unwrap();
        assert!(awaits_sync());
        docs.note_sync(&peer, before_removal);
        assert!(awaits_sync());
        docs.note_sync(&peer, SystemTime::now());
        assert!(!awaits_sync());
    }

    #[tokio::test]
    async fn waiting_for_another_change_ends_when_the_node_stops() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = endpoint(7).to_string();
        let never_ends = docs.sign_exclusively(std::future::pending::<anyhow::Result<()>>());
        let mut never_ends = std::pin::pin!(never_ends);
        assert!(futures_util::poll!(&mut never_ends).is_pending());
        let mut removal = std::pin::pin!(docs.kick_peer(&alice));
        assert!(futures_util::poll!(&mut removal).is_pending());

        docs.stop();

        assert!(removal.await.is_err());
        assert!(never_ends.await.is_err());
    }

    #[tokio::test]
    async fn an_older_rebuild_does_not_undo_a_removal() {
        let coordinator = OpenedCoordinator::new().await;
        let alice = coordinator.admit("alice", 2).await;
        let bob = coordinator.admit("bob", 3).await;
        let older = coordinator.docs.read_membership().await.unwrap();

        coordinator.docs.kick_peer(&alice).await.unwrap();
        coordinator.docs.apply_membership(older, 0);

        assert!(!coordinator.is_member(&alice));
        assert!(coordinator.docs.revoked_snapshot().contains(&alice));
        let bobs = coordinator.docs.current_record(&bob).unwrap();
        assert_eq!(bobs.grant.network_epoch, 1);
    }

    /// A sync that this node dialled at `started`, and that took a second.
    fn dialled(started: u64, result: Result<(), ConnectError>) -> SyncEvent {
        let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        SyncEvent {
            peer: endpoint(7),
            origin: Origin::Connect(iroh_docs::engine::SyncReason::DirectJoin),
            started: at(started),
            finished: at(started + 1),
            result: match result {
                Ok(()) => {
                    let nothing = r#"{"entries_received":0,"entries_sent":0}"#;
                    Ok(serde_json::from_str(nothing).unwrap())
                }
                Err(error) => Err(error.to_string()),
            },
        }
    }

    #[test]
    fn a_dial_that_fails_to_close_counts_once_the_peers_own_dial_is_over() {
        let error = || anyhow::anyhow!("closed stream");
        let to_close = || Err(ConnectError::Close { error: error() });
        let to_connect = || Err(ConnectError::Connect { error: error() });
        let answer = |syncs: Vec<SyncEvent>| {
            let next = |earlier, sync: &SyncEvent| {
                Answer::after(earlier, sync, Some(accepted_just_before(sync)))
            };
            syncs.iter().fold(None, next)
        };

        assert_eq!(answer(vec![dialled(0, to_connect())]), None);
        assert_eq!(answer(vec![dialled(0, Ok(()))]), Some(Answer::Complete));
        let unclear = answer(vec![dialled(0, to_close())]);
        assert!(matches!(unclear, Some(Answer::Unclear(_))));
        // The peer may still turn these away for the same reason.
        let soon = answer(vec![dialled(0, to_close()), dialled(1, to_close())]);
        assert_eq!(soon, unclear);
        let failed = answer(vec![dialled(0, to_close()), dialled(9, to_connect())]);
        assert_eq!(failed, unclear);
        let settled = answer(vec![
            dialled(0, to_close()),
            dialled(1, to_close()),
            dialled(4, to_close()),
        ]);
        assert_eq!(settled, Some(Answer::Complete));

        // The peer refused, or its last acceptance is from before the first dial.
        let second = dialled(9, to_close());
        assert_eq!(Answer::after(unclear, &second, None), unclear);
        let before = accepted_just_before(&dialled(0, to_close()));
        assert_eq!(Answer::after(unclear, &second, Some(before)), unclear);
    }

    fn accepted_just_before(sync: &SyncEvent) -> SystemTime {
        sync.started - Duration::from_millis(1)
    }

    impl OpenedCoordinator {
        /// As if it had just started on a document that it had before.
        fn start_catching_up(&self) {
            self.docs.inner.applied.lock().catch_up = CatchUp::CatchingUp {
                document_lost: false,
            };
        }

        /// Files a record as a sync does before its content is downloaded.
        /// Returns the content.
        async fn announce_record(&self, endpoint_id: &str, host: u32) -> Vec<u8> {
            let docs = &self.docs;
            let entry = entry(&self.genesis, endpoint_id, host);
            let grant = docs.issue_grant(endpoint_id, MemberRole::Member, docs.network_epoch());
            let sequence = next_sequence(0) + 1;
            let record = docs.build_record(&entry, grant.unwrap(), sequence).unwrap();
            let content = serde_json::to_vec(&record).unwrap();
            let (hash, len) = (Hash::new(&content), content.len() as u64);
            let (doc, author) = (&docs.inner.doc, docs.inner.author);
            doc.set_hash(author, record_key(endpoint_id), hash, len)
                .await
                .unwrap();
            docs.rebuild_from_doc().await.unwrap();
            content
        }

        async fn filed_record(&self, endpoint_id: &str) -> Hash {
            let own = Query::author(self.docs.inner.author).key_exact(record_key(endpoint_id));
            let entry = self.docs.inner.doc.get_one(own).await.unwrap();
            entry.unwrap().content_hash()
        }
    }

    /// Dave was given another address since the backup, and erin has joined.
    #[tokio::test]
    async fn a_removal_waits_for_the_records_that_a_sync_announced() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = coordinator.admit("alice", 2).await;
        let dave = endpoint(7).to_string();
        coordinator.admit_endpoint(&dave, "dave", 3).await;
        coordinator.start_catching_up();
        docs.kick_peer(&alice).await.unwrap();
        let erin = endpoint(8).to_string();
        let mut late = Vec::new();
        for (endpoint_id, host) in [(&dave, 9), (&erin, 10)] {
            late.push(coordinator.announce_record(endpoint_id, host).await);
        }
        let announced = coordinator.filed_record(&dave).await;

        docs.note_answer(&dialled(0, Ok(())));
        docs.try_catch_up(true).await;

        assert_eq!(
            coordinator.filed_record(&dave).await,
            announced,
            "signed dave from an old record"
        );
        assert!(!docs.is_catching_up(), "joins go on after the limit");
        for content in late {
            docs.blobs().add_bytes(content).await.unwrap();
        }
        docs.try_catch_up(true).await;
        assert!(docs.has_caught_up());
        for (endpoint_id, host) in [(&dave, 9), (&erin, 10)] {
            let record = docs.current_record(endpoint_id).unwrap();
            assert_eq!(record.grant.network_epoch, 1);
            assert_eq!(record.ipv4, address(&coordinator.genesis, host));
        }
    }

    #[tokio::test]
    async fn a_removal_is_queued_before_anything_of_it_is_filed() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = coordinator.admit("alice", 2).await;
        coordinator.start_catching_up();

        // The node stops as the document is about to be written.
        {
            let mut removal = std::pin::pin!(docs.kick_peer(&alice));
            assert!(futures_util::poll!(&mut removal).is_pending());
        }

        let queue = docs.inner.paths.pending_kick_file(docs.inner.network_id);
        let queued = std::fs::read_to_string(queue).unwrap_or_default();
        assert!(queued.contains(&alice), "forgot the removal: {queued:?}");
    }

    /// She has left, but her daemon still runs for another network.
    #[tokio::test]
    async fn a_peer_that_refuses_this_node_has_not_answered() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let erin = endpoint(7).to_string();
        coordinator.admit_endpoint(&erin, "erin", 2).await;
        coordinator.start_catching_up();

        // What iroh-docs makes of a refused connection.
        for started in [0, 9, 18] {
            let error = anyhow::anyhow!("connection lost");
            docs.note_answer(&dialled(started, Err(ConnectError::Close { error })));
        }
        docs.try_catch_up(true).await;

        assert!(!docs.has_caught_up(), "took a refusal for an answer");
    }

    #[tokio::test]
    async fn the_answer_of_someone_removed_uses_up_no_time_of_the_next() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let [alice, dave] = [8, 7].map(endpoint);
        coordinator
            .admit_endpoint(&alice.to_string(), "alice", 2)
            .await;
        coordinator
            .admit_endpoint(&dave.to_string(), "dave", 3)
            .await;
        coordinator.start_catching_up();
        docs.note_answer(&SyncEvent {
            peer: alice,
            ..dialled(0, Ok(()))
        });
        docs.try_catch_up(false).await;
        docs.kick_peer(&alice.to_string()).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(CATCH_UP_LIMIT).await;
        tokio::time::resume();

        // Dave was given another address since the backup.
        let late = coordinator.announce_record(&dave.to_string(), 9).await;
        let announced = coordinator.filed_record(&dave.to_string()).await;
        docs.note_answer(&dialled(0, Ok(())));
        docs.try_catch_up(true).await;

        assert_eq!(
            coordinator.filed_record(&dave.to_string()).await,
            announced,
            "signed dave from an old record"
        );
        docs.blobs().add_bytes(late).await.unwrap();
        docs.try_catch_up(true).await;
        let record = docs.current_record(&dave.to_string()).unwrap();
        assert_eq!(record.ipv4, address(&coordinator.genesis, 9));
        assert_eq!(record.grant.network_epoch, 1);
    }

    #[tokio::test]
    async fn content_that_never_arrives_holds_up_a_removal_only_until_the_limit() {
        let coordinator = OpenedCoordinator::new().await;
        let docs = &coordinator.docs;
        let alice = coordinator.admit("alice", 2).await;
        let dave = endpoint(7).to_string();
        coordinator.admit_endpoint(&dave, "dave", 3).await;
        coordinator.start_catching_up();
        docs.kick_peer(&alice).await.unwrap();
        let member = docs.docs_protocol().author_create().await.unwrap();
        announce_revocation(docs, member, "junk").await;
        docs.note_answer(&dialled(0, Ok(())));
        docs.try_catch_up(true).await;
        assert!(!docs.has_caught_up());

        tokio::time::pause();
        tokio::time::advance(CATCH_UP_LIMIT).await;
        tokio::time::resume();
        docs.try_catch_up(true).await;

        assert!(docs.has_caught_up());
        assert_eq!(docs.current_record(&dave).unwrap().grant.network_epoch, 1);
    }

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
