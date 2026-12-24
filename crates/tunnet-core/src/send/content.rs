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
use iroh_blobs::api::TempTag;
use iroh_blobs::format::collection::Collection;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::InlineOptions;
use iroh_blobs::{BlobFormat, Hash, HashAndFormat};
use parking_lot::Mutex;
use tokio::sync::{Notify, RwLock, RwLockWriteGuard};

use super::ReceiveError;
use crate::blob_store::{CollectedStore, PIN_PREFIX};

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

const PARTIAL_PREFIX: &str = "partial-";

pub(super) struct TransferContent {
    store: CollectedStore,
    /// Shared while content is taken into use, exclusive while some is deleted.
    /// The store would not notice that it is about to delete what an import has
    /// just brought again.
    pub(super) taking: RwLock<()>,
    released: Arc<Notify>,
    offered: Mutex<HashMap<HashAndFormat, Weak<Held>>>,
    /// When to give up on what failed downloads have brought.
    partial: Mutex<HashMap<HashAndFormat, Instant>>,
    /// [`RETENTION`], except in tests.
    pub(super) retention: Mutex<Duration>,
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
        let mut partial = HashMap::new();
        let mut tags = store.store().tags().list_prefix(PARTIAL_PREFIX).await?;
        while let Some(tag) = tags.next().await {
            partial.insert(tag?.hash_and_format(), Instant::now() + RETENTION);
        }
        let released = Arc::new(Notify::new());
        // For what was in use when the node last stopped.
        released.notify_one();
        let content = Arc::new(Self {
            store,
            taking: RwLock::new(()),
            released: released.clone(),
            offered: Mutex::default(),
            partial: Mutex::new(partial),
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

    /// Takes content into use that is about to arrive, or is here already.
    pub(super) async fn download(
        self: &Arc<Self>,
        content: HashAndFormat,
    ) -> anyhow::Result<Download> {
        let held = {
            let _taking = self.taking.read().await;
            self.held(self.store().tags().temp_tag(content).await?)
        };
        // Outlasts a crash.
        let tag = tag_name(PARTIAL_PREFIX, content);
        self.store().tags().set(tag, content).await?;
        self.partial.lock().remove(&content);
        Ok(Download {
            keep: Some(*self.retention.lock()),
            all: self.clone(),
            held,
        })
    }

    /// Notes how long the list of an unfinished directory is.
    pub(super) fn take_list(&self, _: HashAndFormat, _: u64) -> Result<(), ReceiveError> {
        Ok(())
    }

    async fn drop_expired(&self) -> anyhow::Result<()> {
        let now = Instant::now();
        let expired: Vec<_> = {
            let mut partial = self.partial.lock();
            let expired = partial.extract_if(|_, until| *until <= now);
            expired.map(|(content, _)| content).collect()
        };
        for content in expired {
            let tag = tag_name(PARTIAL_PREFIX, content);
            self.store().tags().delete(tag).await?;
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
        self.drop_expired().await?;
        let mut after = None;
        loop {
            let _nobody_takes = self.wait_for_pause().await;
            after = self.store.delete_unneeded(HashSet::new(), after).await?;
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
                let now = Instant::now();
                let Some(content) = content.upgrade() else { return };
                if content.partial.lock().values().all(|until| *until > now) {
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
    held: Held,
    /// `None` once it is finished.
    keep: Option<Duration>,
}

impl Download {
    pub(super) fn content(&self) -> HashAndFormat {
        self.held.content
    }

    /// Another try would fail as well, or is worth less than the space.
    pub(super) fn give_up(&mut self) {
        self.keep = self.keep.map(|keep| keep.min(SETTLE_TIME));
    }

    /// Keeps the content for good.
    pub(super) async fn pin(&self) -> anyhow::Result<()> {
        let content = self.held.content;
        let tag = tag_name(PIN_PREFIX, content);
        let pinned = self.all.store().tags().set(tag, content).await;
        pinned.context("pin the content of a transfer")
    }

    /// The transfer needs its content no more.
    pub(super) async fn finish(mut self) {
        self.keep = None;
        let tag = tag_name(PARTIAL_PREFIX, self.held.content);
        if let Err(error) = self.all.store().tags().delete(tag).await {
            tracing::debug!(%error, "cannot release the content of a transfer");
        }
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        if let Some(keep) = self.keep {
            let until = Instant::now() + keep;
            self.all.partial.lock().insert(self.held.content, until);
        }
    }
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
