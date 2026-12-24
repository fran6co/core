//! The only way membership code reads content from the shared document.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use futures_util::StreamExt;
use iroh_blobs::Hash;
use iroh_blobs::api::blobs::BlobStatus;
use iroh_blobs::store::fs::FsStore;
use iroh_docs::api::Doc;
use iroh_docs::store::Query;
use iroh_docs::sync::Entry;
use parking_lot::Mutex;

use super::effective_membership::EntryRejection;

/// Largest content of one entry that a node publishes or reads.
pub(super) const MAX_CONTENT_LEN: u64 = 256 * 1024;

pub(super) struct DocumentReader {
    doc: Doc,
    blobs: FsStore,
    skip_log: SkipLog,
}

impl DocumentReader {
    pub(super) fn new(doc: Doc, blobs: FsStore) -> Self {
        Self {
            doc,
            blobs,
            skip_log: SkipLog::default(),
        }
    }

    /// Hands the content of each entry whose key `select` accepts to `visit`,
    /// one at a time, or the reason it was not loaded. Entries that either
    /// rejects are skipped and logged; an error means a store as a whole
    /// could not be queried.
    pub(super) async fn visit(
        &self,
        query: impl Into<Query>,
        select: impl Fn(&[u8]) -> Result<bool, EntryRejection>,
        mut visit: impl FnMut(&[u8], Result<&[u8], EntryRejection>) -> Result<(), EntryRejection>,
    ) -> anyhow::Result<()> {
        let entries = self
            .doc
            .get_many(query)
            .await
            .context("query membership document")?;
        tokio::pin!(entries);
        while let Some(entry) = entries.next().await {
            let entry = entry.context("read membership document entry")?;
            let outcome = match select(entry.key()) {
                Ok(true) => match self.content(&entry).await? {
                    Ok(content) => visit(entry.key(), Ok(&content)),
                    Err(rejection) => visit(entry.key(), Err(rejection)),
                },
                Ok(false) => continue,
                Err(rejection) => Err(rejection),
            };
            if let Err(rejection) = outcome {
                self.log_skipped(entry.key(), &rejection);
            }
        }
        Ok(())
    }

    /// [`Self::visit`] every author's entry for one key.
    pub(super) async fn visit_key(
        &self,
        key: impl AsRef<[u8]>,
        mut visit: impl FnMut(&[u8]) -> Result<(), EntryRejection>,
    ) -> anyhow::Result<()> {
        self.visit(
            Query::all().key_exact(key),
            |_| Ok(true),
            |_, content| visit(content?),
        )
        .await
    }

    /// The key and the content's hash of each entry matching `query`, whether or
    /// not the content can be read.
    pub(super) async fn entries(
        &self,
        query: impl Into<Query>,
    ) -> anyhow::Result<Vec<(Bytes, Hash)>> {
        let entries = self
            .doc
            .get_many(query)
            .await
            .context("query membership document")?;
        tokio::pin!(entries);
        let mut found = Vec::new();
        while let Some(entry) = entries.next().await {
            let entry = entry.context("read membership document entry")?;
            let key = Bytes::copy_from_slice(entry.key());
            found.push((key, entry.content_hash()));
        }
        Ok(found)
    }

    /// The content that entries matching `queries` lack, if `select` accepts
    /// their key.
    pub(super) async fn missing(
        &self,
        queries: impl IntoIterator<Item = Query>,
        select: impl Fn(&[u8]) -> bool,
    ) -> anyhow::Result<Vec<Hash>> {
        let mut missing = HashSet::new();
        for query in queries {
            let entries = self
                .doc
                .get_many(query)
                .await
                .context("query membership document")?;
            tokio::pin!(entries);
            while let Some(entry) = entries.next().await {
                let entry = entry.context("read membership document entry")?;
                // An honest writer states the real length.
                if select(entry.key())
                    && entry.content_len() <= MAX_CONTENT_LEN
                    && matches!(self.content(&entry).await?, Err(EntryRejection::NotArrived))
                {
                    missing.insert(entry.content_hash());
                }
            }
        }
        Ok(missing.into_iter().collect())
    }

    pub(super) fn blobs(&self) -> &FsStore {
        &self.blobs
    }

    /// The length claimed by the entry is its writer's choice, so only the size
    /// known to the blob store counts.
    async fn content(&self, entry: &Entry) -> anyhow::Result<Result<Bytes, EntryRejection>> {
        let hash = entry.content_hash();
        let status = self
            .blobs
            .status(hash)
            .await
            .context("query membership entry content")?;
        match status {
            BlobStatus::Complete { size } if size > MAX_CONTENT_LEN => {
                Ok(Err(EntryRejection::Oversized))
            }
            BlobStatus::Complete { .. } => {
                // Any member can have junk stored here, and a power loss can
                // damage it, so one bad blob must not stop the others.
                let content = self.blobs.get_bytes(hash).await.map_err(|error| {
                    tracing::debug!(%hash, %error, "membership entry content is unreadable");
                    EntryRejection::Unreadable
                });
                Ok(content)
            }
            // The docs event for its arrival triggers another read.
            BlobStatus::NotFound | BlobStatus::Partial { .. } => {
                Ok(Err(EntryRejection::NotArrived))
            }
        }
    }

    fn log_skipped(&self, key: &[u8], rejection: &EntryRejection) {
        if matches!(rejection, EntryRejection::NotArrived) {
            let key = &key[..key.len().min(MAX_LOGGED_KEY)];
            tracing::debug!(key = %key.escape_ascii(), "membership entry content has not arrived yet");
            return;
        }
        if let Some(suppressed) = self.skip_log.admit(Instant::now()) {
            let key = &key[..key.len().min(MAX_LOGGED_KEY)];
            tracing::warn!(
                key = %key.escape_ascii(),
                reason = %rejection,
                suppressed,
                "skipping membership entry"
            );
        }
    }
}

const MAX_LOGGED_KEY: usize = 160;
const SKIP_LOG_WINDOW: Duration = Duration::from_secs(60);
const SKIP_LOG_BURST: u32 = 10;

/// Any member can cause skipped entries, and every rebuild meets them again.
#[derive(Default)]
struct SkipLog(Mutex<SkipLogState>);

#[derive(Default)]
struct SkipLogState {
    window_start: Option<Instant>,
    logged: u32,
    suppressed: u64,
}

impl SkipLog {
    /// Whether to log now, with the number of lines suppressed since the last one.
    fn admit(&self, now: Instant) -> Option<u64> {
        let mut state = self.0.lock();
        if state
            .window_start
            .is_none_or(|start| now.duration_since(start) >= SKIP_LOG_WINDOW)
        {
            state.window_start = Some(now);
            state.logged = 0;
        }
        if state.logged == SKIP_LOG_BURST {
            state.suppressed += 1;
            return None;
        }
        state.logged += 1;
        Some(std::mem::take(&mut state.suppressed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_log_is_limited_per_window_and_counts_what_it_drops() {
        let log = SkipLog::default();
        let start = Instant::now();
        for _ in 0..SKIP_LOG_BURST {
            assert_eq!(log.admit(start), Some(0));
        }
        assert_eq!(log.admit(start), None);
        assert_eq!(log.admit(start), None);
        assert_eq!(log.admit(start + SKIP_LOG_WINDOW), Some(2));
        assert_eq!(log.admit(start + SKIP_LOG_WINDOW), Some(0));
    }
}
