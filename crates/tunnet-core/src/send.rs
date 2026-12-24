//! P2P file transfer via iroh-blobs + Tunnet offer ALPN.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use futures_util::StreamExt;
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh_blobs::api::blobs::{BlobStatus, EncodedItem};
use iroh_blobs::format::collection::Collection;
use iroh_blobs::hashseq::HashSeq;
use iroh_blobs::protocol::ChunkRanges;
use iroh_blobs::provider::events::EventSender;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::{BlobFormat, Hash, HashAndFormat};
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tunnet_common::local_api::LocalEvent;
use tunnet_common::send::{
    ConsentDecision, SEND_ALPN, SendBlobFormat, SendConsentMode, SendWireMsg, TransferDecision,
    TransferDone, TransferOffer,
};
use tunnet_common::upload::{SendContent, SendFileRequest};
use tunnet_common::ws::ClientMsg;
use uuid::Uuid;

use crate::acl::AclEngine;
use crate::blob_store::MAX_LIST_BYTES;
use crate::iroh_pool::ConnPool;
use crate::routing::RoutingTable;
use crate::transport_auth::TransportAuth;

mod content;
mod disk;
mod fetching;
#[cfg(unix)]
mod half_imported;
mod inbox;
mod incoming;
#[cfg(feature = "managed")]
mod old_transfers;
mod partial;
mod received_name;
mod reports;
mod serving;
mod tasks;
mod upload;

use content::{Download, Held, TransferContent};
use disk::{DiskLedger, LookAtDisk, disk_space};
use fetching::fetch;
#[cfg(unix)]
pub(crate) use half_imported::remove_half_imported_files;
pub use inbox::{InboxError, InboxPolicy, ProcessRights};
use incoming::{IncomingSpace, most_content, most_download};
#[cfg(feature = "managed")]
pub(crate) use old_transfers::delete_old_transfers;
use partial::Partial;
pub use received_name::UnsafeName;
use received_name::{NameRules, check_received_name, shortened};
use reports::Reports;
pub use tasks::TransferTasks;
use upload::StagedUpload;
pub use upload::{UploadArea, UploadError};

/// The most files and directories that a transfer creates: as many files as the
/// longest list has.
const MOST_CREATED: usize = MAX_LIST_BYTES as usize / size_of::<Hash>() - 1;
/// The most that the names of the files in a directory may take: a million paths
/// of about 130 bytes.
const MAX_NAMES_BYTES: u64 = 128 * 1024 * 1024;
const PROGRESS_THROTTLE: Duration = Duration::from_secs(1);
const WRITE_BUFFER_BYTES: usize = 1024 * 1024;
/// How long a sender may take to accept the blob connection, and then to send
/// each piece of new data.
const DOWNLOAD_STALL_LIMIT: Duration = Duration::from_secs(60);
/// How long the receiver waits for the sender to take one of its answers, a
/// refusal included.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// Why an accepted transfer failed. The message is sent to the peer, so local
/// details such as paths belong in the source.
#[derive(Debug, thiserror::Error)]
enum ReceiveError {
    #[error("could not answer the offer")]
    Answer(#[source] anyhow::Error),
    #[error("the offer has an invalid hash")]
    InvalidHash,
    #[error("could not download the transfer")]
    Download(#[source] anyhow::Error),
    #[error("the sender sent more than it offered")]
    MoreThanOffered,
    #[error("the directory has too many files, or too long names")]
    TooManyFiles,
    #[error("another large directory of this sender is still arriving; try again later")]
    Busy,
    #[error("not enough free disk space for the transfer")]
    DiskFull,
    #[error("the download stalled: no new data arrived for too long")]
    Stalled,
    #[error("unsafe file name {name:?}: {reason}")]
    UnsafeName { name: String, reason: UnsafeName },
    #[error("could not save the transfer")]
    Save(#[source] anyhow::Error),
    #[error("the sender was removed from the network")]
    Removed,
    #[error("the transfer was interrupted")]
    Interrupted,
}

/// The store cannot read what it takes for complete. A power cut can damage
/// files like that, because their content is not written through to the disk.
#[derive(Debug, thiserror::Error)]
#[error("read the blob store: {0}")]
struct Unreadable(String);

impl Unreadable {
    fn new(error: impl std::fmt::Display) -> Self {
        Self(error.to_string())
    }
}

impl ReceiveError {
    fn is_damage(&self) -> bool {
        match self {
            Self::Download(error) | Self::Save(error) => error.is::<Unreadable>(),
            _ => false,
        }
    }

    /// Whether another try may go on with what has arrived.
    fn leaves_hope(&self) -> bool {
        match self {
            Self::InvalidHash | Self::MoreThanOffered | Self::TooManyFiles | Self::DiskFull => {
                false
            }
            Self::Answer(_)
            | Self::Busy
            | Self::Download(_)
            | Self::Stalled
            | Self::UnsafeName { .. }
            | Self::Save(_)
            | Self::Removed
            | Self::Interrupted => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStatus {
    Offered,
    Pending,
    Transferring,
    Completed,
    Failed,
    Rejected,
}

impl TransferStatus {
    pub fn is_final(self) -> bool {
        match self {
            Self::Offered | Self::Pending | Self::Transferring => false,
            Self::Completed | Self::Failed | Self::Rejected => true,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offered => "offered",
            Self::Pending => "pending",
            Self::Transferring => "transferring",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferRecord {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub peer_endpoint_id: String,
    pub peer_hostname: Option<String>,
    pub file_name: String,
    pub size: u64,
    pub hash: String,
    pub format: SendBlobFormat,
    pub is_directory: bool,
    pub status: TransferStatus,
    pub percent: f32,
    pub bytes_transferred: u64,
    pub message: Option<String>,
    pub error: Option<String>,
    pub inbox_path: Option<String>,
    pub started_at: jiff::Timestamp,
    pub completed_at: Option<jiff::Timestamp>,
    /// Whether to tell the control plane more about it. False if the report of
    /// the offer was dropped.
    reported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SendConfig {
    pub consent: SendConsentMode,
    /// `None` for the default inbox of the [`InboxPolicy`].
    pub inbox: Option<PathBuf>,
    pub pin_blobs: bool,
}

impl SendConfig {
    fn set(&mut self, consent: Option<SendConsentMode>, pin_blobs: Option<bool>) {
        self.consent = consent.unwrap_or(self.consent);
        self.pin_blobs = pin_blobs.unwrap_or(self.pin_blobs);
    }
}

/// New values for some of the send settings. `None` keeps the current one.
#[derive(Debug, Clone, Default)]
pub struct SendConfigChange {
    pub consent: Option<SendConsentMode>,
    pub inbox: Option<PathBuf>,
    pub pin_blobs: Option<bool>,
}

#[derive(Clone)]
pub struct SendManager {
    inner: Arc<SendInner>,
}

struct SendInner {
    /// The store of `content`.
    store: FsStore,
    content: Arc<TransferContent>,
    /// The content of the documents, which peers ask for in the same way.
    documents: Mutex<Option<iroh_blobs::api::Store>>,
    pool: ConnPool,
    routes: RoutingTable,
    acl: AclEngine,
    /// Membership gate for inbound offer/blob connections (never L3/L4 policy).
    transport: Mutex<TransportAuth>,
    self_endpoint_id: String,
    content_key: Mutex<Option<String>>,
    config: Mutex<SendConfig>,
    inbox_policy: InboxPolicy,
    /// [`DOWNLOAD_STALL_LIMIT`], except in tests.
    download_stall_limit: Mutex<Duration>,
    store_dir: PathBuf,
    /// The disk of `store_dir`, which uploads are kept on as well.
    disk: Arc<DiskLedger>,
    /// The disk of the inbox, if it is another one.
    inbox_disk: Arc<DiskLedger>,
    disk_space: Mutex<LookAtDisk>,
    transfers: Mutex<HashMap<String, TransferRecord>>,
    /// Pending inbound offers waiting for prompt consent.
    pending: Mutex<HashMap<String, PendingOffer>>,
    reports: Reports,
    events_tx: Mutex<Option<tokio::sync::broadcast::Sender<LocalEvent>>>,
}

struct PendingOffer {
    offer: TransferOffer,
    peer: EndpointId,
    send: SendStream,
    recv: RecvStream,
}

/// A transfer that is being received. Dropping it ends the transfer as failed.
struct RunningTransfer {
    mgr: SendManager,
    transfer_id: String,
    disarmed: bool,
}

impl RunningTransfer {
    fn start(mgr: SendManager, transfer_id: String) -> Self {
        mgr.start_transferring(&transfer_id);
        Self {
            mgr,
            transfer_id,
            disarmed: false,
        }
    }

    /// Call this right before recording the end: from then on, the id may belong
    /// to another transfer.
    fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for RunningTransfer {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let reason = ReceiveError::Interrupted.to_string();
        self.mgr.fail(&self.transfer_id, reason.clone(), reason);
    }
}

impl SendManager {
    /// Keeps the content of transfers in `store_dir`.
    pub async fn open(
        store_dir: PathBuf,
        pool: ConnPool,
        routes: RoutingTable,
        acl: AclEngine,
        self_endpoint_id: String,
        mut config: SendConfig,
        inbox_policy: InboxPolicy,
    ) -> anyhow::Result<Self> {
        let content = TransferContent::open(&store_dir).await?;
        let store = content.store().clone();
        #[cfg(unix)]
        remove_half_imported_files(&store, &store_dir, &inbox_policy);
        let checked = match config.inbox.clone() {
            Some(inbox) => inbox_policy.choose(inbox).map(|inbox| config.inbox = inbox),
            None => inbox_policy.prepare_again(None).map(drop),
        };
        if let Err(error) = checked {
            tracing::warn!(%error, "cannot use the inbox; transfers will fail until it is fixed");
        }
        let transport = TransportAuth::managed(&routes);
        let mgr = Self {
            inner: Arc::new(SendInner {
                store,
                content,
                documents: Mutex::new(None),
                pool,
                routes,
                acl,
                transport: Mutex::new(transport),
                self_endpoint_id,
                content_key: Mutex::new(None),
                config: Mutex::new(config),
                inbox_policy,
                download_stall_limit: Mutex::new(DOWNLOAD_STALL_LIMIT),
                store_dir,
                disk: Arc::default(),
                inbox_disk: Arc::default(),
                disk_space: Mutex::new(disk_space),
                transfers: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
                reports: Reports::start(),
                events_tx: Mutex::new(None),
            }),
        };
        Ok(mgr)
    }

    pub fn set_client_tx(&self, tx: mpsc::Sender<ClientMsg>) {
        self.inner.reports.set_client_tx(tx);
    }

    pub fn set_transport_auth(&self, transport: TransportAuth) {
        *self.inner.transport.lock() = transport;
    }

    pub fn set_events_tx(&self, tx: tokio::sync::broadcast::Sender<LocalEvent>) {
        *self.inner.events_tx.lock() = Some(tx);
    }

    /// Also serves the content of the documents, from `store`.
    pub fn serve_documents(&self, store: iroh_blobs::api::Store) {
        *self.inner.documents.lock() = Some(store);
    }

    /// Closes the stores that this serves from.
    pub async fn shutdown(&self) {
        let documents = self.inner.documents.lock().take();
        if let Some(documents) = documents {
            documents.shutdown().await.ok();
        }
        self.inner.content.close().await;
    }

    pub fn config(&self) -> SendConfig {
        self.inner.config.lock().clone()
    }

    /// The inbox in force, whether or not it can be used.
    pub fn inbox_path(&self) -> PathBuf {
        self.config()
            .inbox
            .unwrap_or_else(|| self.inner.inbox_policy.default_inbox().to_path_buf())
    }

    /// Applies the whole change, or nothing if the new inbox cannot be used.
    pub fn change_config(&self, change: SendConfigChange) -> Result<(), InboxError> {
        let inbox = change
            .inbox
            .map(|inbox| self.inner.inbox_policy.choose(inbox))
            .transpose()?;
        let mut config = self.inner.config.lock();
        config.set(change.consent, change.pin_blobs);
        if let Some(inbox) = inbox {
            config.inbox = inbox;
        }
        Ok(())
    }

    /// Applies a change from the control plane, which never learns of a refusal.
    ///
    /// If only the inbox cannot be used, the rest applies all the same. The
    /// exception is a consent that accepts more: whoever sent it meant those
    /// files for that inbox, and not for the one in force.
    pub fn follow_control_plane(&self, change: SendConfigChange) -> Result<(), InboxError> {
        let SendConfigChange {
            consent, pin_blobs, ..
        } = change;
        self.change_config(change).inspect_err(|_| {
            let mut config = self.inner.config.lock();
            if consent.is_none_or(|consent| consent >= config.consent) {
                config.set(consent, pin_blobs);
            }
        })
    }

    pub fn set_content_key(&self, key: Option<String>) {
        *self.inner.content_key.lock() = key;
    }

    fn content_key(&self) -> Option<String> {
        self.inner.content_key.lock().clone()
    }

    pub fn list_active(&self) -> Vec<TransferRecord> {
        self.inner
            .transfers
            .lock()
            .values()
            .filter(|t| !t.status.is_final())
            .cloned()
            .collect()
    }

    pub fn list_history(&self) -> Vec<TransferRecord> {
        let mut v: Vec<_> = self
            .inner
            .transfers
            .lock()
            .values()
            .filter(|t| t.status.is_final())
            .cloned()
            .collect();
        v.sort_by_key(|transfer| std::cmp::Reverse(transfer.started_at));
        v
    }

    pub fn list_pending(&self) -> Vec<TransferRecord> {
        self.inner
            .transfers
            .lock()
            .values()
            .filter(|t| t.status == TransferStatus::Pending)
            .cloned()
            .collect()
    }

    fn emit_local(&self, event: LocalEvent) {
        if let Some(tx) = self.inner.events_tx.lock().as_ref() {
            let _ = tx.send(event);
        }
    }

    fn upsert(&self, record: TransferRecord) {
        self.inner
            .transfers
            .lock()
            .insert(record.transfer_id.clone(), record);
    }

    /// Files an offer and reports it, unless its id belongs to a transfer that
    /// has not ended: the sender chose the id.
    fn register_offer(&self, mut record: TransferRecord, report: ClientMsg) -> bool {
        let mut transfers = self.inner.transfers.lock();
        let id = &record.transfer_id;
        if transfers.get(id).is_some_and(|t| !t.status.is_final()) {
            return false;
        }
        record.reported = self.inner.reports.send_if_it_fits(report);
        if !record.reported {
            tracing::warn!(peer = %record.peer_endpoint_id, "too many reports wait; the control plane will not hear of an offer");
        }
        transfers.insert(id.clone(), record);
        true
    }

    fn start_transferring(&self, id: &str) {
        let mut transfers = self.inner.transfers.lock();
        if let Some(t) = transfers.get_mut(id)
            && !t.status.is_final()
        {
            t.status = TransferStatus::Transferring;
        }
    }

    /// Tells the control plane that a file it asked for was never offered.
    pub fn report_unsent(&self, transfer_id: String, error: String) {
        let report = ClientMsg::TransferFailed {
            transfer_id,
            error,
            rejected: false,
        };
        if !self.inner.reports.send_if_it_fits(report) {
            tracing::warn!(
                "too many reports wait; the control plane will not hear of a file that was not sent"
            );
        }
    }

    /// Records that a transfer completed. `reported` goes to the control plane.
    fn complete(&self, id: &str, inbox_path: Option<String>, reported: ClientMsg) {
        self.end(id, TransferStatus::Completed, None, inbox_path, reported);
    }

    /// Records why a transfer failed. The control plane only gets `reported`.
    fn fail(&self, id: &str, error: String, reported: String) {
        let report = ClientMsg::TransferFailed {
            transfer_id: id.into(),
            error: reported,
            rejected: false,
        };
        self.end(id, TransferStatus::Failed, Some(error), None, report);
    }

    /// Records why a transfer was refused. The control plane only gets `reported`.
    fn reject(&self, id: &str, error: Option<String>, reported: String) {
        let report = ClientMsg::TransferFailed {
            transfer_id: id.into(),
            error: reported,
            rejected: true,
        };
        self.end(id, TransferStatus::Rejected, error, None, report);
    }

    /// Records how a transfer ended, and reports it if the control plane knows
    /// about it. Only its first end counts.
    fn end(
        &self,
        id: &str,
        status: TransferStatus,
        error: Option<String>,
        inbox_path: Option<String>,
        report: ClientMsg,
    ) {
        let reported = {
            let mut transfers = self.inner.transfers.lock();
            let Some(t) = transfers.get_mut(id).filter(|t| !t.status.is_final()) else {
                return;
            };
            t.status = status;
            t.error = error;
            t.inbox_path = inbox_path;
            t.completed_at = Some(jiff::Timestamp::now());
            if status == TransferStatus::Completed {
                t.percent = 100.0;
            }
            t.reported
        };
        if reported {
            self.inner.reports.send(report);
        }
    }

    /// Returns whether to report the progress.
    fn update_progress(&self, id: &str, bytes: u64, total: u64) -> bool {
        let mut guard = self.inner.transfers.lock();
        let Some(t) = guard.get_mut(id) else {
            return false;
        };
        t.bytes_transferred = bytes;
        if total > 0 {
            t.percent = (bytes as f32 / total as f32) * 100.0;
        }
        t.reported
    }

    /// Resolve target hostname / IP / endpoint id / `tag:foo` to peer endpoint ids.
    pub fn resolve_targets(
        &self,
        target: &str,
    ) -> anyhow::Result<Vec<Arc<crate::routing::PeerInfo>>> {
        if let Some(tag) = target.strip_prefix("tag:") {
            let tag = tag.trim();
            if tag.is_empty() {
                bail!("empty tag");
            }
            let peers: Vec<_> = self
                .inner
                .routes
                .peers()
                .into_iter()
                .filter(|p| p.tags.iter().any(|t| t == tag))
                .collect();
            if peers.is_empty() {
                bail!("no peers with tag `{tag}`");
            }
            return Ok(peers);
        }
        let peer = if let Ok(ip) = target.parse::<std::net::Ipv4Addr>() {
            self.inner.routes.lookup_ip(&ip)
        } else {
            self.inner
                .routes
                .lookup_hostname(target)
                .or_else(|| self.inner.routes.lookup_endpoint(target))
        }
        .with_context(|| format!("peer not found: {target}"))?;
        Ok(vec![peer])
    }

    /// Import path, offer to target(s), serve via blobs ALPN.
    ///
    /// When `transfer_id` is `Some`, it is used for the first (or only) peer so
    /// control-plane / dashboard IDs stay aligned. Extra multicast peers get new UUIDs.
    pub async fn send_file(
        &self,
        path: &Path,
        target: &str,
        message: Option<String>,
    ) -> anyhow::Result<Vec<TransferRecord>> {
        self.send_file_with_id(path, target, message, None).await
    }

    pub async fn send_file_with_id(
        &self,
        path: &Path,
        target: &str,
        message: Option<String>,
        transfer_id: Option<String>,
    ) -> anyhow::Result<Vec<TransferRecord>> {
        let peers = self.resolve_targets(target)?;
        let imported = self.import_path(path).await?;
        self.offer(peers, imported, message, transfer_id).await
    }

    async fn offer(
        &self,
        peers: Vec<Arc<crate::routing::PeerInfo>>,
        imported: ImportedBlob,
        message: Option<String>,
        transfer_id: Option<String>,
    ) -> anyhow::Result<Vec<TransferRecord>> {
        let content = self.inner.content.offer(imported.content);
        let HashAndFormat { hash, format } = content.content();
        let format = match format {
            BlobFormat::Raw => SendBlobFormat::Blob,
            BlobFormat::HashSeq => SendBlobFormat::HashSeq,
        };
        let mut records = Vec::new();
        for (i, peer) in peers.into_iter().enumerate() {
            let transfer_id = if i == 0 {
                transfer_id
                    .clone()
                    .unwrap_or_else(|| Uuid::new_v4().to_string())
            } else {
                Uuid::new_v4().to_string()
            };
            let record = TransferRecord {
                transfer_id: transfer_id.clone(),
                direction: TransferDirection::Outbound,
                peer_endpoint_id: peer.endpoint_hex.clone(),
                peer_hostname: Some(peer.hostname.clone()),
                file_name: imported.file_name.clone(),
                size: imported.size,
                hash: hash.to_hex(),
                format,
                is_directory: imported.is_directory,
                status: TransferStatus::Offered,
                percent: 0.0,
                bytes_transferred: 0,
                message: message.clone(),
                error: None,
                inbox_path: None,
                started_at: jiff::Timestamp::now(),
                completed_at: None,
                reported: true,
            };
            self.upsert(record.clone());
            self.emit_local(LocalEvent::TransferCreated {
                id: transfer_id.clone(),
            });
            self.inner.reports.send(ClientMsg::TransferOffer {
                transfer_id: transfer_id.clone(),
                sender_endpoint_id: self.inner.self_endpoint_id.clone(),
                receiver_endpoint_id: Some(peer.endpoint_hex.clone()),
                file_name: imported.file_name.clone(),
                size: imported.size,
                blake3_hash: hash.to_hex(),
                status: "offered".into(),
                message: message.clone(),
            });

            let mgr = self.clone();
            let peer_id: EndpointId = peer
                .endpoint_hex
                .parse()
                .context("parse peer endpoint id")?;
            let offer = TransferOffer {
                transfer_id: transfer_id.clone(),
                hash: hash.to_hex(),
                format,
                file_name: imported.file_name.clone(),
                size: imported.size,
                sender_endpoint_id: self.inner.self_endpoint_id.clone(),
                message: message.clone(),
                is_directory: imported.is_directory,
            };
            let tid = transfer_id.clone();
            let content = content.clone();
            tokio::spawn(async move {
                // The peer can ask for it until this has ended.
                let _content = content;
                if let Err(e) = mgr.run_outbound(peer_id, offer).await {
                    tracing::warn!(?e, "outbound transfer failed");
                    mgr.fail(&tid, e.to_string(), e.to_string());
                }
            });
            records.push(record);
        }
        Ok(records)
    }

    async fn run_outbound(&self, peer: EndpointId, offer: TransferOffer) -> anyhow::Result<()> {
        let transfer_id = offer.transfer_id.clone();
        let conn = self.inner.pool.get_alpn(peer, SEND_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.context("open_bi send")?;
        write_wire(&mut send, &SendWireMsg::Offer(offer)).await?;
        let decision = match read_wire(&mut recv).await? {
            SendWireMsg::Decision(d) => d,
            _ => bail!("the receiver did not answer with a decision"),
        };
        if !decision.accepted {
            let reason = decision.reason;
            let reported = reason.clone().unwrap_or_else(|| "rejected".into());
            self.reject(&transfer_id, reason, reported);
            return Ok(());
        }

        self.start_transferring(&transfer_id);
        // Wait for Done from receiver.
        match read_wire(&mut recv).await {
            Ok(SendWireMsg::Done(done)) => {
                if done.status == "completed" {
                    let report = ClientMsg::TransferComplete {
                        transfer_id: transfer_id.clone(),
                        inbox_path: None,
                        duration_ms: None,
                    };
                    self.complete(&transfer_id, done.inbox_path, report);
                    self.emit_local(LocalEvent::TransferCompleted { id: transfer_id });
                } else {
                    let error = done.error.unwrap_or_else(|| "failed".into());
                    self.fail(&transfer_id, error.clone(), error);
                }
            }
            Ok(_) => bail!("the receiver did not say how the transfer ended"),
            Err(e) => self.fail(&transfer_id, e.to_string(), e.to_string()),
        }
        Ok(())
    }

    /// Handle inbound SEND_ALPN connection (offer stream).
    pub async fn handle_offer_connection(&self, conn: Connection) {
        let peer_hex = format!("{}", conn.remote_id());
        if !self.is_member(&peer_hex) {
            tracing::debug!(%peer_hex, "send offer from non-member; closing");
            conn.close(1u32.into(), b"not_member");
            return;
        }
        let (send, mut recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(?e, "send accept_bi closed");
                return;
            }
        };
        let offer = match read_wire(&mut recv).await {
            Ok(SendWireMsg::Offer(o)) => o,
            Ok(_) => {
                tracing::warn!("the first message of a sender was not an offer");
                return;
            }
            Err(e) => {
                tracing::warn!(?e, "read offer failed");
                return;
            }
        };

        let peer: EndpointId = match peer_hex.parse() {
            Ok(p) => p,
            Err(_) => return,
        };
        let hostname = self
            .inner
            .routes
            .lookup_endpoint(&peer_hex)
            .map(|p| p.hostname.clone());

        let record = TransferRecord {
            transfer_id: offer.transfer_id.clone(),
            direction: TransferDirection::Inbound,
            peer_endpoint_id: peer_hex.clone(),
            peer_hostname: hostname,
            file_name: offer.file_name.clone(),
            size: offer.size,
            hash: offer.hash.clone(),
            format: offer.format,
            is_directory: offer.is_directory,
            status: TransferStatus::Pending,
            percent: 0.0,
            bytes_transferred: 0,
            message: offer.message.clone(),
            error: None,
            inbox_path: None,
            started_at: jiff::Timestamp::now(),
            completed_at: None,
            reported: false,
        };
        let report = ClientMsg::TransferOffer {
            transfer_id: offer.transfer_id.clone(),
            sender_endpoint_id: offer.sender_endpoint_id.clone(),
            receiver_endpoint_id: Some(self.inner.self_endpoint_id.clone()),
            file_name: offer.file_name.clone(),
            size: offer.size,
            blake3_hash: offer.hash.clone(),
            status: "pending".into(),
            message: offer.message.clone(),
        };
        if !self.register_offer(record, report) {
            let reason = "a transfer with this id is still in progress";
            deliver(send, refusal(offer.transfer_id, reason.into())).await;
            return;
        }
        self.emit_local(LocalEvent::TransferCreated {
            id: offer.transfer_id.clone(),
        });

        let consent = self.decide_consent(&peer_hex);
        match consent {
            ConsentDecision::Accept => {
                let offer = PendingOffer {
                    offer,
                    peer,
                    send,
                    recv,
                };
                if let Err(e) = self.receive(offer).await {
                    tracing::warn!(?e, "accept offer failed");
                }
            }
            ConsentDecision::Deny => {
                let reason = "denied by consent policy";
                self.reject(&offer.transfer_id, Some("denied".into()), reason.into());
                deliver(send, refusal(offer.transfer_id, reason.into())).await;
            }
            ConsentDecision::Prompt => {
                self.inner.pending.lock().insert(
                    offer.transfer_id.clone(),
                    PendingOffer {
                        offer,
                        peer,
                        send,
                        recv,
                    },
                );
            }
        }
    }

    fn decide_consent(&self, peer_hex: &str) -> ConsentDecision {
        let mode = self.inner.config.lock().consent;
        mode.decide(self.peer_shares_tag(peer_hex))
    }

    /// True when this machine and the peer share at least one mesh tag.
    pub fn peer_shares_tag(&self, peer_hex: &str) -> bool {
        let self_tags = self.inner.acl.self_id.load().tags.clone();
        if self_tags.is_empty() {
            return false;
        }
        let Some(peer) = self.inner.routes.lookup_endpoint(peer_hex) else {
            return false;
        };
        peer.tags.iter().any(|t| self_tags.contains(t))
    }

    pub async fn accept_pending(&self, transfer_id: &str) -> anyhow::Result<TransferRecord> {
        // On its own task: a Local API client that disconnects drops this future.
        tokio::spawn(self.accept(transfer_id)?)
            .await
            .context("transfer task")??;
        self.inner
            .transfers
            .lock()
            .get(transfer_id)
            .cloned()
            .context("transfer missing after accept")
    }

    pub async fn reject_pending(
        &self,
        transfer_id: &str,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        self.refuse(transfer_id, reason)?.await;
        Ok(())
    }

    /// Accepts a pending offer: nobody can decide on it again. The returned
    /// future receives the transfer. Dropping it ends the transfer as failed and
    /// deletes what has been saved.
    fn accept(
        &self,
        transfer_id: &str,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + Send + use<>> {
        Ok(self.receive(self.take_offer(transfer_id)?))
    }

    /// Refuses a pending offer, which ends the transfer. The returned future
    /// tells its sender, which takes at most [`ANSWER_TIMEOUT`].
    fn refuse(
        &self,
        transfer_id: &str,
        reason: Option<String>,
    ) -> anyhow::Result<impl Future<Output = ()> + Send + use<>> {
        let pending = self.take_offer(transfer_id)?;
        let reason = reason.unwrap_or_else(|| "rejected".into());
        self.reject(transfer_id, Some(reason.clone()), reason.clone());
        let answer = refusal(transfer_id.into(), reason);
        Ok(deliver(pending.send, answer))
    }

    fn take_offer(&self, transfer_id: &str) -> anyhow::Result<PendingOffer> {
        self.inner
            .pending
            .lock()
            .remove(transfer_id)
            .with_context(|| format!("no pending transfer `{transfer_id}`"))
    }

    fn receive(
        &self,
        pending: PendingOffer,
    ) -> impl Future<Output = anyhow::Result<()>> + Send + use<> {
        let mgr = self.clone();
        let running = RunningTransfer::start(mgr.clone(), pending.offer.transfer_id.clone());
        async move { mgr.receive_and_answer(pending, running).await }
    }

    async fn receive_and_answer(
        &self,
        pending: PendingOffer,
        running: RunningTransfer,
    ) -> anyhow::Result<()> {
        let PendingOffer {
            offer,
            peer,
            mut send,
            recv: _recv,
        } = pending;
        let transfer_id = offer.transfer_id.clone();
        let started = Instant::now();
        // Dropping what is received undoes it. Nothing may wait between the end
        // of the save and its record, or a saved file could end as failed.
        let received = tokio::select! {
            biased;
            () = self.removal_of(peer) => Err(ReceiveError::Removed),
            received = self.receive_transfer(&offer, peer, &mut send) => received,
        };
        match received {
            Ok((inbox, download)) => {
                let inbox_str = inbox.display().to_string();
                let report = ClientMsg::TransferComplete {
                    transfer_id: transfer_id.clone(),
                    inbox_path: Some(inbox_str.clone()),
                    duration_ms: Some(started.elapsed().as_millis() as u64),
                };
                running.disarm();
                self.complete(&transfer_id, Some(inbox_str.clone()), report);
                self.emit_local(LocalEvent::TransferCompleted {
                    id: transfer_id.clone(),
                });
                download.finish();
                let done = TransferDone {
                    transfer_id,
                    status: "completed".into(),
                    error: None,
                    inbox_path: Some(inbox_str),
                };
                deliver(send, SendWireMsg::Done(done)).await;
                Ok(())
            }
            Err(e) => {
                // A sender that took no answer, or only part of one, can get no other.
                let sender_listens = !matches!(e, ReceiveError::Answer(_) | ReceiveError::Removed);
                let peer_reason = e.to_string();
                let e = anyhow::Error::from(e);
                running.disarm();
                self.fail(&transfer_id, format!("{e:#}"), peer_reason.clone());
                if sender_listens {
                    let done = TransferDone {
                        transfer_id,
                        status: "failed".into(),
                        error: Some(peer_reason),
                        inbox_path: None,
                    };
                    deliver(send, SendWireMsg::Done(done)).await;
                }
                Err(e)
            }
        }
    }

    fn is_member(&self, peer_hex: &str) -> bool {
        self.inner.transport.lock().allows(peer_hex)
    }

    /// Returns once `peer` is not a member of the network.
    async fn removal_of(&self, peer: EndpointId) {
        let members = self.inner.transport.lock().clone();
        members.removal_of(&peer.to_string()).await;
    }

    /// Accepts the offer, then downloads it and saves it to the inbox. The
    /// download is still to be finished.
    async fn receive_transfer(
        &self,
        offer: &TransferOffer,
        peer: EndpointId,
        send: &mut SendStream,
    ) -> Result<(PathBuf, Download), ReceiveError> {
        let transfer_id = &offer.transfer_id;
        let accepted = SendWireMsg::Decision(TransferDecision {
            transfer_id: transfer_id.clone(),
            accepted: true,
            reason: None,
        });
        tokio::time::timeout(ANSWER_TIMEOUT, write_wire(send, &accepted))
            .await
            .unwrap_or_else(|e| Err(e.into()))
            .map_err(ReceiveError::Answer)?;

        let hash = parse_hash(&offer.hash).ok_or(ReceiveError::InvalidHash)?;
        let format = match offer.format {
            SendBlobFormat::Blob => BlobFormat::Raw,
            SendBlobFormat::HashSeq => BlobFormat::HashSeq,
        };
        let content = HashAndFormat { hash, format };
        let download = self.inner.content.download(peer, content).await;
        let mut download = download.map_err(ReceiveError::Save)?;
        match self.download_and_save(offer, peer, &download).await {
            Ok(inbox) => Ok((inbox, download)),
            Err(error) => {
                if error.is_damage() {
                    // Another try has to download it again.
                    download.finish();
                } else if matches!(error, ReceiveError::Busy) {
                    download.refuse();
                } else if !error.leaves_hope() {
                    download.give_up();
                }
                Err(error)
            }
        }
    }

    async fn download_and_save(
        &self,
        offer: &TransferOffer,
        peer: EndpointId,
        download: &Download,
    ) -> Result<PathBuf, ReceiveError> {
        let HashAndFormat { hash, format } = download.content();
        let mut space = self
            .download_from_peer(peer, hash, format, offer.size, &offer.transfer_id)
            .await?;
        space.all_arrived(self.content_size(offer, hash).await?)?;

        let pin = self.inner.config.lock().pin_blobs;
        if pin {
            download.pin().await.map_err(ReceiveError::Save)?;
        }
        self.export_to_inbox(offer, hash).await
    }

    /// Returns the space that the transfer still needs to be saved.
    async fn download_from_peer(
        &self,
        peer: EndpointId,
        hash: Hash,
        format: BlobFormat,
        total: u64,
        transfer_id: &str,
    ) -> Result<IncomingSpace, ReceiveError> {
        // A disk that is slow to tell what has arrived before is not the sender's
        // fault, so only what follows is timed.
        let content = HashAndFormat { hash, format };
        let take_list = |bytes| self.inner.content.take_list(peer, content, bytes);
        if format.is_hash_seq() {
            // Before the list is read, if it is here already.
            let stored = self.inner.content.stored_bytes(hash).await;
            take_list(stored.map_err(ReceiveError::Download)?)?;
        }
        let remote = self.inner.store.remote();
        let local = remote
            .local(content)
            .await
            .map_err(|e| ReceiveError::Download(Unreadable::new(e).into()))?;
        let mut space = IncomingSpace::new(&self.inner, &self.inbox_path(), total);
        if local.is_complete() {
            return Ok(space);
        }
        space.expect(total.saturating_sub(local.local_bytes()))?;
        let most = most_download(format, total);

        let stall_limit = *self.inner.download_stall_limit.lock();
        // On its own task: a dial dropped half-way blocks the pool's later dials to this peer.
        let pool = self.inner.pool.clone();
        let dial = tokio::spawn(async move { pool.get_alpn(peer, iroh_blobs::ALPN).await });
        let conn = tokio::time::timeout(stall_limit, dial)
            .await
            .map_err(|_| ReceiveError::Stalled)?
            .unwrap_or_else(|e| Err(e.into()))
            .context("connect blobs ALPN")
            .map_err(ReceiveError::Download)?;

        let (progress, mut arrived) = mpsc::channel(32);
        let store = &self.inner.content;
        let mut fetching = std::pin::pin!(fetch(store, conn, local.missing(), progress, take_list));
        let mut fetched = None;
        let mut deadline = tokio::time::Instant::now() + stall_limit;
        let mut received = 0;
        let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
        let mut last_pct = -1.0f32;
        loop {
            let bytes = tokio::select! {
                biased;
                Some(bytes) = arrived.recv() => bytes,
                result = &mut fetching, if fetched.is_none() => {
                    fetched = Some(result);
                    continue;
                }
                () = tokio::time::sleep_until(deadline), if fetched.is_none() => {
                    return Err(ReceiveError::Stalled);
                }
                else => break,
            };
            if bytes > most {
                return Err(ReceiveError::MoreThanOffered);
            }
            let reported = self.update_progress(transfer_id, bytes, total);
            let pct = if total > 0 {
                (bytes as f32 / total as f32) * 100.0
            } else {
                0.0
            };
            if last_emit.elapsed() >= PROGRESS_THROTTLE || (pct - last_pct).abs() >= 1.0 {
                last_emit = Instant::now();
                last_pct = pct;
                self.emit_local(LocalEvent::TransferProgress {
                    id: transfer_id.to_string(),
                    bytes,
                });
                if reported {
                    self.inner.reports.send_now(ClientMsg::TransferProgress {
                        transfer_id: transfer_id.to_string(),
                        percent: pct,
                        bytes_transferred: bytes,
                        bytes_total: Some(total),
                    });
                }
            }
            if bytes > received {
                space.spend(bytes - received)?;
                received = bytes;
                deadline = tokio::time::Instant::now() + stall_limit;
            }
        }
        let fetched = fetched.context("the download was dropped");
        fetched
            .and_then(|result| result)
            .map_err(|error| error.downcast().unwrap_or_else(ReceiveError::Download))?;
        Ok(space)
    }

    async fn export_to_inbox(
        &self,
        offer: &TransferOffer,
        hash: Hash,
    ) -> Result<PathBuf, ReceiveError> {
        let safe_name = sanitize_file_name(&offer.file_name);
        ensure_safe_name(&safe_name)?;
        if is_collection(offer) {
            self.check_names(hash).await?;
            let collection = Collection::load(hash, self.inner.store.as_ref())
                .await
                .map_err(|e| ReceiveError::Save(Unreadable::new(e).into()))?;
            for (name, _) in collection.iter() {
                ensure_safe_name(name)?;
            }
            if count_created(collection.iter().map(|(name, _)| name.as_str())) > MOST_CREATED {
                return Err(ReceiveError::TooManyFiles);
            }
            let inbox = self.prepare_inbox()?;
            self.save_collection(&collection, &inbox, &safe_name)
                .await
                .map_err(ReceiveError::Save)
        } else {
            let inbox = self.prepare_inbox()?;
            self.save_blob(hash, &inbox, &safe_name)
                .await
                .map_err(ReceiveError::Save)
        }
    }

    /// Checks the names of a directory before all of them are held in memory.
    async fn check_names(&self, list: Hash) -> Result<(), ReceiveError> {
        let unreadable = |e| ReceiveError::Save(Unreadable::new(e).into());
        let store = &self.inner.store;
        let list = store.get_bytes(list).await.map_err(unreadable)?;
        // The first in the list is that of the names.
        let Some(names) = HashSeq::new(list).and_then(|list| list.get(0)) else {
            return Err(ReceiveError::Save(anyhow::anyhow!("the list has no names")));
        };
        let stored = self.inner.content.stored_bytes(names).await;
        if stored.map_err(ReceiveError::Save)? > MAX_NAMES_BYTES {
            return Err(ReceiveError::TooManyFiles);
        }
        let names = store.get_bytes(names).await.map_err(unreadable)?;
        if count_names(&names) > MOST_CREATED as u64 {
            return Err(ReceiveError::TooManyFiles);
        }
        Ok(())
    }

    /// The size of all files of a transfer, if it is what `offer` said. The
    /// download does not tell: files may have been here before, or be listed more
    /// than once.
    async fn content_size(&self, offer: &TransferOffer, hash: Hash) -> Result<u64, ReceiveError> {
        let store = &self.inner.store;
        let files = if is_collection(offer) {
            // A file can be offered as a directory too.
            let stored = self.inner.content.stored_bytes(hash).await;
            if stored.map_err(ReceiveError::Save)? > MAX_LIST_BYTES {
                return Err(ReceiveError::TooManyFiles);
            }
            let listing = store.get_bytes(hash).await;
            let listing = listing.map_err(|e| anyhow::Error::from(Unreadable::new(e)));
            let listing = listing.and_then(|hashes| Ok(HashSeq::try_from(hashes)?));
            // The first is that of the names.
            listing
                .map_err(ReceiveError::Save)?
                .into_iter()
                .skip(1)
                .collect()
        } else {
            vec![hash]
        };
        let mut size = 0_u64;
        for file in &files {
            let status = store.blobs().status(*file).await;
            match status.map_err(|e| ReceiveError::Save(e.into()))? {
                BlobStatus::Complete { size: file } => size = size.saturating_add(file),
                BlobStatus::Partial { .. } | BlobStatus::NotFound => {
                    let error = anyhow::anyhow!("the store does not have the whole transfer");
                    return Err(ReceiveError::Save(error));
                }
            }
        }
        if size > most_content(offer.size, files.len() as u64) {
            return Err(ReceiveError::MoreThanOffered);
        }
        Ok(size)
    }

    /// Checks the inbox again: it may have changed since it was set.
    fn prepare_inbox(&self) -> Result<PathBuf, ReceiveError> {
        let inbox = self.config().inbox;
        self.inner
            .inbox_policy
            .prepare_again(inbox.as_deref())
            .context("cannot use the inbox")
            .map_err(ReceiveError::Save)
    }

    async fn save_collection(
        &self,
        collection: &Collection,
        inbox: &Path,
        safe_name: &str,
    ) -> anyhow::Result<PathBuf> {
        let (dest_dir, ()) = create_unique(&inbox.join(safe_name), |dir| {
            self.inner.inbox_policy.create_dir(dir)
        })
        .with_context(|| format!("create {:?} in {}", shortened(safe_name), inbox.display()))?;
        let partial = Partial::directory(dest_dir);
        self.write_collection(collection, partial.path()).await?;
        Ok(partial.keep())
    }

    async fn save_blob(
        &self,
        hash: Hash,
        inbox: &Path,
        safe_name: &str,
    ) -> anyhow::Result<PathBuf> {
        let (target, file) = create_unique(&inbox.join(safe_name), |file| {
            self.inner.inbox_policy.create_file(file)
        })
        .with_context(|| format!("create {:?} in {}", shortened(safe_name), inbox.display()))?;
        let partial = Partial::file(target);
        self.write_blob(hash, file).await?;
        Ok(partial.keep())
    }

    async fn write_collection(
        &self,
        collection: &Collection,
        dest_dir: &Path,
    ) -> anyhow::Result<()> {
        let policy = &self.inner.inbox_policy;
        for (name, hash) in collection.iter() {
            let (parents, file_name) = name.rsplit_once('/').unwrap_or(("", name));
            let mut dir = dest_dir.to_path_buf();
            for parent in parents.split_terminator('/') {
                dir.push(parent);
                match policy.create_dir(&dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    created => {
                        created.with_context(|| format!("create {:?}", shortened(parents)))?
                    }
                }
            }
            let file = policy
                .create_file(&dir.join(file_name))
                .with_context(|| format!("create {:?}", shortened(name)))?;
            self.write_blob(*hash, file)
                .await
                .with_context(|| format!("write {:?}", shortened(name)))?;
        }
        Ok(())
    }

    /// Writes through the open file: the store's own export opens its target by
    /// path and truncates whatever it finds there.
    async fn write_blob(&self, hash: Hash, file: File) -> anyhow::Result<()> {
        let file = tokio::fs::File::from_std(file);
        let mut file = tokio::io::BufWriter::with_capacity(WRITE_BUFFER_BYTES, file);
        if let Some(key) = self.content_key() {
            let enc = self
                .inner
                .store
                .get_bytes(hash)
                .await
                .map_err(Unreadable::new)?;
            let plain = crate::direct::grants::decrypt_content(&key, &enc)?;
            file.write_all(&plain).await?;
        } else {
            let mut items = self
                .inner
                .store
                .export_bao(hash, ChunkRanges::all())
                .stream();
            loop {
                match items.next().await {
                    Some(EncodedItem::Leaf(leaf)) => file.write_all(&leaf.data).await?,
                    Some(EncodedItem::Size(_) | EncodedItem::Parent(_)) => {}
                    Some(EncodedItem::Done) => break,
                    Some(EncodedItem::Error(e)) => bail!(Unreadable::new(e)),
                    None => bail!(Unreadable::new("it does not have the whole blob")),
                }
            }
        }
        file.flush().await?;
        Ok(())
    }

    async fn import_path(&self, path: &Path) -> anyhow::Result<ImportedBlob> {
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        let file_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into());
        let content_key = self.content_key();

        let content = &self.inner.content;
        if meta.is_dir() {
            let mut files = Vec::new();
            let mut size = 0u64;
            let key = content_key.as_deref();
            collect_dir(path, path, content, &mut files, &mut size, key).await?;
            self.import_directory(files, file_name, size).await
        } else {
            let scratch = std::env::temp_dir();
            Ok(ImportedBlob {
                content: add_file(content, path, content_key.as_deref(), &scratch).await?,
                file_name,
                size: meta.len(),
                is_directory: false,
            })
        }
    }

    async fn import_directory(
        &self,
        files: Vec<(String, Held)>,
        file_name: String,
        size: u64,
    ) -> anyhow::Result<ImportedBlob> {
        Ok(ImportedBlob {
            content: self.inner.content.import_directory(files).await?,
            file_name,
            size,
            is_directory: true,
        })
    }

    /// Offers a complete upload to its target.
    async fn send_upload(
        &self,
        upload: StagedUpload,
        request: SendFileRequest,
    ) -> Result<Vec<TransferRecord>, UploadError> {
        let imported = self
            .import_upload(upload, request.name, request.content)
            .await?;
        let peers = self
            .resolve_targets(&request.target)
            .map_err(UploadError::Target)?;
        self.offer(peers, imported, request.message, None)
            .await
            .map_err(UploadError::Daemon)
    }

    async fn import_upload(
        &self,
        mut upload: StagedUpload,
        file_name: String,
        content: SendContent,
    ) -> Result<ImportedBlob, UploadError> {
        let content_key = self.content_key();
        let names = std::mem::take(&mut upload.names);
        let import = async |index| -> Result<Held, UploadError> {
            let path = upload.file_path(index);
            let content = &self.inner.content;
            let added = add_file(content, &path, content_key.as_deref(), upload.dir())
                .await
                .map_err(UploadError::Daemon)?;
            let _ = tokio::fs::remove_file(&path).await;
            Ok(added)
        };
        match content {
            SendContent::File { size } => Ok(ImportedBlob {
                content: import(0).await?,
                file_name,
                size,
                is_directory: false,
            }),
            SendContent::Directory { .. } => {
                let mut files = Vec::with_capacity(names.len());
                let mut total_size = 0;
                for (name, file) in names {
                    files.push((name.0, import(file.index).await?));
                    total_size += file.size;
                }
                self.import_directory(files, file_name, total_size)
                    .await
                    .map_err(UploadError::Daemon)
            }
        }
    }

    /// Serve an inbound blobs ALPN connection (membership-gated).
    pub async fn handle_blobs_connection(&self, conn: Connection) {
        let peer_hex = format!("{}", conn.remote_id());
        if !self.is_member(&peer_hex) {
            tracing::debug!(%peer_hex, "blobs ALPN from non-member; closing");
            conn.close(1u32.into(), b"not_member");
            return;
        }
        self.serve(conn, EventSender::DEFAULT).await;
    }

    /// Direct-mode docs bootstrap: blobs must sync before ACL/AuthCache exist.
    /// Content is still encrypted with the per-network content key.
    pub async fn handle_blobs_connection_bootstrap(&self, conn: Connection) {
        self.serve(conn, EventSender::DEFAULT).await;
    }
}

/// Whether a transfer is saved as a directory.
fn is_collection(offer: &TransferOffer) -> bool {
    offer.is_directory || offer.format == SendBlobFormat::HashSeq
}

struct ImportedBlob {
    content: Held,
    file_name: String,
    size: u64,
    is_directory: bool,
}

async fn collect_dir(
    root: &Path,
    dir: &Path,
    content: &TransferContent,
    files: &mut Vec<(String, Held)>,
    total_size: &mut u64,
    content_key: Option<&str>,
) -> anyhow::Result<()> {
    let mut rd = tokio::fs::read_dir(dir).await?;
    while let Some(entry) = rd.next_entry().await? {
        let path = entry.path();
        let ft = entry.file_type().await?;
        if ft.is_dir() {
            Box::pin(collect_dir(
                root,
                &path,
                content,
                files,
                total_size,
                content_key,
            ))
            .await?;
        } else if ft.is_file() {
            let rel = slash_separated(path.strip_prefix(root).unwrap_or(&path));
            if files.len() == MOST_CREATED {
                bail!(ReceiveError::TooManyFiles);
            }
            let meta = entry.metadata().await?;
            *total_size += meta.len();
            let file = add_file(content, &path, content_key, &std::env::temp_dir()).await?;
            files.push((rel, file));
        }
    }
    Ok(())
}

/// Adds a file to the store, encrypted if there is a key. The encrypted copy is
/// kept in `scratch` meanwhile.
async fn add_file(
    content: &TransferContent,
    path: &Path,
    content_key: Option<&str>,
    scratch: &Path,
) -> anyhow::Result<Held> {
    let Some(key) = content_key else {
        return content.import(path).await;
    };
    let plain = tokio::fs::read(path).await?;
    let enc = crate::direct::grants::encrypt_content(key, &plain)?;
    let tmp = scratch.join(format!("tunnet-send-{}", Uuid::new_v4()));
    tokio::fs::write(&tmp, &enc).await?;
    let added = content.import(&tmp).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    added
}

/// Joins the components of a relative path with `/`, whatever separator the
/// platform uses. A backslash is a separator on Windows only.
fn slash_separated(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn sanitize_file_name(name: &str) -> String {
    let name = name.trim().trim_start_matches(['/', '\\']);
    if name.is_empty() || name == "." || name == ".." {
        return "file".into();
    }
    name.replace(['/', '\\', '\0'], "_")
}

fn ensure_safe_name(name: &str) -> Result<(), ReceiveError> {
    check_received_name(name, NameRules::LOCAL).map_err(|reason| ReceiveError::UnsafeName {
        name: shortened(name),
        reason,
    })
}

/// How many files and directories a directory with files of these names consists
/// of. Stops counting above [`MOST_CREATED`].
fn count_created<'a>(names: impl Iterator<Item = &'a str>) -> usize {
    // Each by its name and the number of the one it is in.
    let mut directories: HashMap<(usize, &str), usize> = HashMap::new();
    let mut files = 0;
    for name in names {
        files += 1;
        let mut within = 0;
        let (parents, _) = name.rsplit_once('/').unwrap_or_default();
        for directory in parents.split_terminator('/') {
            let number = directories.len() + 1;
            within = *directories.entry((within, directory)).or_insert(number);
            if files + directories.len() > MOST_CREATED {
                return files + directories.len();
            }
        }
    }
    files + directories.len()
}

/// How many names the names of a directory say they are: seven bits in each byte
/// after the header, the lowest first. To decode them takes 24 bytes for each,
/// before the library compares their number with that of the files.
fn count_names(names: &[u8]) -> u64 {
    let mut count = 0;
    let after_header = names.iter().skip(Collection::HEADER.len());
    for (index, byte) in after_header.take(9).enumerate() {
        count |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return count;
        }
    }
    u64::MAX
}

/// `Hash::from_str` also accepts base32, and panics on input of another length.
fn parse_hash(hex_hash: &str) -> Option<Hash> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(hex_hash, &mut bytes).ok()?;
    Some(Hash::from_bytes(bytes))
}

/// Creates `path`, or the first variant of it that is free. `create` must fail
/// with `AlreadyExists` if anything has the name, even a dangling link, so that
/// nothing can take the name between looking and creating.
fn create_unique<T>(
    path: &Path,
    create: impl Fn(&Path) -> std::io::Result<T>,
) -> std::io::Result<(PathBuf, T)> {
    for candidate in candidate_paths(path) {
        match create(&candidate) {
            Ok(created) => return Ok((candidate, created)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

/// `photo.jpg`, `photo-1.jpg`, `photo-2.jpg`, and finally a random variant.
fn candidate_paths(path: &Path) -> impl Iterator<Item = PathBuf> {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let suffixes = (1..10_000)
        .map(|i| i.to_string())
        .chain(std::iter::once_with(|| Uuid::new_v4().to_string()));
    std::iter::once(path.to_path_buf())
        .chain(suffixes.map(move |suffix| path.with_file_name(format!("{stem}-{suffix}{ext}"))))
}

async fn write_wire(send: &mut SendStream, msg: &SendWireMsg) -> anyhow::Result<()> {
    let bytes = msg.encode()?;
    let len = u32::try_from(bytes.len()).context("send frame too large")?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

fn refusal(transfer_id: String, reason: String) -> SendWireMsg {
    SendWireMsg::Decision(TransferDecision {
        transfer_id,
        accepted: false,
        reason: Some(reason),
    })
}

/// Sends the last answer and waits until the peer has it: dropping the last
/// handle to a connection closes it at once and discards unacknowledged data.
async fn deliver(mut send: SendStream, answer: SendWireMsg) {
    let delivery = async {
        write_wire(&mut send, &answer).await?;
        send.finish()?;
        send.stopped().await?;
        anyhow::Ok(())
    };
    match tokio::time::timeout(ANSWER_TIMEOUT, delivery).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!(?e, "deliver the last answer"),
        Err(_) => tracing::debug!("the sender did not take the last answer in time"),
    }
}

async fn read_wire(recv: &mut RecvStream) -> anyhow::Result<SendWireMsg> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .context("read send frame len")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 1024 * 1024 {
        bail!("send frame too large ({len})");
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut buf)
            .await
            .context("read send frame body")?;
    }
    SendWireMsg::decode(&buf)
}

#[cfg(test)]
mod tests;
