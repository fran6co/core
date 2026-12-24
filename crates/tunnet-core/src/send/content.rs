//! The content of transfers, and how long it stays.
//!
//! It has a store of its own, apart from that of the documents of a Direct
//! network: a mistake here can cost a transfer, but never the membership.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::Context;
use futures_util::StreamExt;
use iroh::EndpointId;
use iroh_blobs::api::TempTag;
use iroh_blobs::format::collection::Collection;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::InlineOptions;
use iroh_blobs::{BlobFormat, Hash, HashAndFormat};
use parking_lot::Mutex;
use tokio::sync::{Notify, RwLock, RwLockWriteGuard};

use super::{MAX_NAMES_BYTES, MOST_CREATED, ReceiveError, count_created};
use crate::blob_store::{CollectedStore, MAX_LIST_BYTES, PIN_PREFIX};

/// How long what a failed download has brought stays, for another try.
const RETENTION: Duration = Duration::from_secs(60 * 60);
/// How long it stays if there is no use in another try. The store may still be
/// writing it when a download is given up.
const SETTLE_TIME: Duration = Duration::from_secs(60);
const EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// How often to look whether all imports have paused.
const PAUSE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// How long imports that overlap can put off a deletion, besides the last one.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// Each peer has at most one unfinished directory with a longer list than this,
/// about a thousand files. A deletion reads all of them, one after the other.
const SHORT_LIST_BYTES: u64 = 32 * 1024;

const PARTIAL_PREFIX: &str = "partial-";

pub(super) struct TransferContent {
    store: CollectedStore,
    /// Shared while content is taken into use, exclusive while some is deleted.
    /// The store would not notice that it is about to delete what an import has
    /// just brought again.
    pub(super) taking: RwLock<()>,
    released: Arc<Notify>,
    offered: Mutex<HashMap<HashAndFormat, Weak<Held>>>,
    /// What each peer has begun to bring. Each has a tag that outlasts a crash.
    unfinished: Mutex<HashMap<Brought, Unfinished>>,
    /// While a deletion runs, tags for the files that arrive. It may have looked
    /// at the store before.
    pub(super) arrived_meanwhile: Mutex<Option<Vec<TempTag>>>,
    /// [`RETENTION`], except in tests.
    pub(super) retention: Mutex<Duration>,
}

/// Content and who brings it. Several peers may bring the same.
type Brought = (EndpointId, HashAndFormat);

struct Unfinished {
    /// How many downloads run.
    running: usize,
    /// When to give up on what was brought, once none runs.
    until: Instant,
    has_long_list: bool,
}

impl Unfinished {
    fn has_expired(&self) -> bool {
        self.running == 0 && self.until <= Instant::now()
    }
}

/// Content that is in use, so it is not deleted.
pub(super) struct Held {
    tag: Option<TempTag>,
    content: HashAndFormat,
    released: Arc<Notify>,
}

impl Held {
    pub(super) fn content(&self) -> HashAndFormat {
        self.content
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // First, or it would still count as in use.
        self.tag = None;
        self.released.notify_one();
    }
}

impl TransferContent {
    pub(super) async fn open(dir: &Path) -> anyhow::Result<Arc<Self>> {
        // The database gives back little of its space, so no file is kept in it.
        let store = CollectedStore::open(dir, InlineOptions::NO_INLINE).await?;
        let mut unfinished = HashMap::new();
        let mut tags = store.store().tags().list_prefix(PARTIAL_PREFIX).await?;
        while let Some(tag) = tags.next().await {
            let tag = tag?;
            let content = tag.hash_and_format();
            let name = String::from_utf8_lossy(tag.name.as_ref());
            let from = name.strip_prefix(PARTIAL_PREFIX);
            let from = from.and_then(|name| name.split('-').next()?.parse().ok());
            let Some(from) = from else {
                // It would stay for good.
                store.store().tags().delete(&tag.name).await?;
                continue;
            };
            let begun = Unfinished {
                running: 0,
                until: Instant::now() + RETENTION,
                has_long_list: content.format.is_hash_seq(),
            };
            unfinished.insert((from, content), begun);
        }
        let released = Arc::new(Notify::new());
        // For what was in use when the node last stopped.
        released.notify_one();
        let content = Arc::new(Self {
            store,
            taking: RwLock::new(()),
            released: released.clone(),
            offered: Mutex::default(),
            unfinished: Mutex::new(unfinished),
            arrived_meanwhile: Mutex::new(None),
            retention: Mutex::new(RETENTION),
        });
        tokio::spawn(delete_what_is_released(Arc::downgrade(&content), released));
        Ok(content)
    }

    pub(super) fn store(&self) -> &FsStore {
        self.store.store()
    }

    pub(super) async fn close(&self) {
        self.store.close().await;
    }

    fn held(&self, tag: TempTag) -> Held {
        Held {
            content: tag.hash_and_format(),
            tag: Some(tag),
            released: self.released.clone(),
        }
    }

    pub(super) async fn import(&self, path: &Path) -> anyhow::Result<Held> {
        let _taking = self.taking.read().await;
        let added = self.store().add_path(path).temp_tag().await;
        let tag = added.map_err(|e| anyhow::anyhow!("add {}: {e}", path.display()))?;
        Ok(self.held(tag))
    }

    /// Adds the list of a directory whose `files` were imported before.
    pub(super) async fn import_directory(
        &self,
        files: Vec<(String, Held)>,
    ) -> anyhow::Result<Held> {
        let names = files.iter().map(|(name, _)| name.as_str());
        let names_bytes: usize = names.clone().map(str::len).sum();
        if names_bytes as u64 > MAX_NAMES_BYTES || count_created(names) > MOST_CREATED {
            return Err(ReceiveError::TooManyFiles.into());
        }
        let list: Collection = files
            .iter()
            .map(|(name, file)| (name.clone(), file.content.hash))
            .collect();
        let _taking = self.taking.read().await;
        let added = list.store(self.store().as_ref()).await;
        let tag = added.map_err(|e| anyhow::anyhow!("store collection: {e}"))?;
        Ok(self.held(tag))
    }

    /// Content to offer to peers. Everyone who offers the same shares it.
    pub(super) fn offer(&self, held: Held) -> Arc<Held> {
        let mut offered = self.offered.lock();
        if let Some(same) = offered.get(&held.content).and_then(Weak::upgrade) {
            return same;
        }
        let held = Arc::new(held);
        offered.retain(|_, held| held.strong_count() > 0);
        offered.insert(held.content, Arc::downgrade(&held));
        held
    }

    /// The offers of `hash`. A peer that downloads it may need it for longer than
    /// the transfer lasts here.
    pub(super) fn offers_of(&self, hash: Hash) -> Vec<Arc<Held>> {
        let offered = self.offered.lock();
        [BlobFormat::Raw, BlobFormat::HashSeq]
            .into_iter()
            .filter_map(|format| offered.get(&HashAndFormat { hash, format })?.upgrade())
            .collect()
    }

    /// Takes content into use that `from` is about to bring, or that is here
    /// already.
    pub(super) async fn download(
        self: &Arc<Self>,
        from: EndpointId,
        content: HashAndFormat,
    ) -> anyhow::Result<Download> {
        let _taking = self.taking.read().await;
        let held = self.held(self.store().tags().temp_tag(content).await?);
        let brought = (from, content);
        {
            let mut unfinished = self.unfinished.lock();
            let begun = unfinished.entry(brought).or_insert(Unfinished {
                running: 0,
                until: Instant::now(),
                has_long_list: false,
            });
            begun.running += 1;
        }
        let download = Download {
            all: self.clone(),
            brought,
            keep: Some(*self.retention.lock()),
            held,
        };
        // Outlasts a crash.
        let tag = partial_tag(brought);
        self.store().tags().set(tag, content).await?;
        Ok(download)
    }

    /// How much of some content is here, or a little more.
    pub(super) async fn stored_bytes(&self, hash: Hash) -> anyhow::Result<u64> {
        self.store.stored_bytes(hash).await
    }

    /// Notes how long the list of a directory is, before it arrives or is read.
    /// A long one takes the place of what the same peer failed to bring before,
    /// and is refused while the peer still brings another one. No peer has any
    /// effect on what others bring.
    pub(super) fn take_list(
        &self,
        from: EndpointId,
        directory: HashAndFormat,
        list_bytes: u64,
    ) -> Result<(), ReceiveError> {
        if list_bytes > MAX_LIST_BYTES {
            return Err(ReceiveError::TooManyFiles);
        }
        if list_bytes <= SHORT_LIST_BYTES {
            return Ok(());
        }
        let mut unfinished = self.unfinished.lock();
        let own = unfinished.iter_mut().filter(|((by, _), _)| *by == from);
        let mut failed = Vec::new();
        for ((_, content), begun) in own {
            if !begun.has_long_list {
                continue;
            }
            let itself = usize::from(*content == directory);
            if begun.running > itself {
                return Err(ReceiveError::Busy);
            }
            if begun.running == 0 {
                failed.push(begun);
            }
        }
        let soon = Instant::now() + SETTLE_TIME.min(*self.retention.lock());
        for begun in failed {
            begun.until = begun.until.min(soon);
        }
        if let Some(begun) = unfinished.get_mut(&(from, directory)) {
            begun.has_long_list = true;
        }
        Ok(())
    }

    /// Keeps a file that has just arrived until no deletion can take it for
    /// unneeded. `tag` is from before it was stored.
    pub(super) fn note_arrival(&self, tag: TempTag) {
        if let Some(tags) = self.arrived_meanwhile.lock().as_mut() {
            tags.push(tag);
        }
    }

    async fn drop_expired(&self) -> anyhow::Result<()> {
        let expired: Vec<_> = {
            let mut unfinished = self.unfinished.lock();
            let expired = unfinished.extract_if(|_, one| one.has_expired());
            expired.map(|(brought, _)| brought).collect()
        };
        for brought in expired {
            self.store().tags().delete(partial_tag(brought)).await?;
        }
        Ok(())
    }

    async fn wait_for_pause(&self) -> RwLockWriteGuard<'_, ()> {
        let patient_until = tokio::time::Instant::now() + LONGEST_WAIT;
        while tokio::time::Instant::now() < patient_until {
            if let Ok(nobody_takes) = self.taking.try_write() {
                return nobody_takes;
            }
            tokio::time::sleep(PAUSE_CHECK_INTERVAL).await;
        }
        // This holds up every new transfer until the running imports have ended.
        self.taking.write().await
    }

    /// Deletes what nobody uses, whenever no content is being taken into use.
    pub(super) async fn delete_unused(&self) -> anyhow::Result<()> {
        let mut after = None;
        loop {
            let _nobody_takes = self.wait_for_pause().await;
            self.drop_expired().await?;
            *self.arrived_meanwhile.lock() = Some(Vec::new());
            let deleted = self.store.delete_unneeded(HashSet::new(), after).await;
            *self.arrived_meanwhile.lock() = None;
            after = deleted?;
            if after.is_none() {
                return Ok(());
            }
        }
    }
}

impl Drop for TransferContent {
    fn drop(&mut self) {
        self.released.notify_one();
    }
}

async fn delete_what_is_released(content: Weak<TransferContent>, released: Arc<Notify>) {
    loop {
        tokio::select! {
            () = released.notified() => {}
            () = tokio::time::sleep(EXPIRY_CHECK_INTERVAL) => {
                let Some(content) = content.upgrade() else { return };
                if !content.unfinished.lock().values().any(Unfinished::has_expired) {
                    continue;
                }
            }
        }
        let Some(content) = content.upgrade() else {
            return;
        };
        if let Err(error) = content.delete_unused().await
            && !content.store.is_closed()
        {
            tracing::warn!(error = %format_args!("{error:#}"), "cannot delete the content of ended transfers");
        }
    }
}

/// Content that is being downloaded. Unless [`Self::finish`] is called, what has
/// arrived stays for another try.
pub(super) struct Download {
    all: Arc<TransferContent>,
    brought: Brought,
    /// How long the content stays after this. `None` if this changes nothing.
    keep: Option<Duration>,
    // Last, so that it is released after the rest is noted.
    held: Held,
}

impl Download {
    pub(super) fn content(&self) -> HashAndFormat {
        self.held.content
    }

    /// Another try would fail as well, or is worth less than the space.
    pub(super) fn give_up(&mut self) {
        self.keep = self.keep.map(|keep| keep.min(SETTLE_TIME));
    }

    /// The download was refused before anything arrived. What an earlier one has
    /// brought stays as long as before.
    pub(super) fn refuse(&mut self) {
        self.keep = None;
    }

    /// Keeps the content for good.
    pub(super) async fn pin(&self) -> anyhow::Result<()> {
        let content = self.held.content;
        let tag = tag_name(PIN_PREFIX, content);
        let pinned = self.all.store().tags().set(tag, content).await;
        pinned.context("pin the content of a transfer")
    }

    /// The transfer needs its content no more.
    pub(super) fn finish(mut self) {
        self.keep = Some(Duration::ZERO);
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        let mut unfinished = self.all.unfinished.lock();
        if let Some(begun) = unfinished.get_mut(&self.brought) {
            begun.running -= 1;
            if let Some(keep) = self.keep {
                begun.until = Instant::now() + keep;
            }
        }
    }
}

fn partial_tag((from, content): Brought) -> String {
    tag_name(&format!("{PARTIAL_PREFIX}{from}-"), content)
}

/// Named after the content, because a peer chooses the id of its transfer and
/// could take over the tag of another one.
fn tag_name(prefix: &str, content: HashAndFormat) -> String {
    let format = match content.format {
        BlobFormat::Raw => "file",
        BlobFormat::HashSeq => "directory",
    };
    format!("{prefix}{format}-{}", content.hash.to_hex())
}
