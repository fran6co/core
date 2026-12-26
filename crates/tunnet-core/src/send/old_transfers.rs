//! Cleans the store that transfers shared with documents up to v0.10.5, on a
//! node that has no documents.

use std::collections::HashSet;
use std::path::Path;

use iroh_blobs::store::fs::options::InlineOptions;

use super::InboxPolicy;
use crate::blob_store::CollectedStore;
use crate::state::StatePaths;

pub(crate) async fn delete_old_transfers(paths: &StatePaths, policy: &InboxPolicy) {
    let dir = paths.blobs_dir();
    if !dir.join("blobs.db").exists() {
        return;
    }
    if paths.docs_root_dir().exists() {
        tracing::info!(dir = %dir.display(), "leaving the files of old transfers beside the content of documents");
        return;
    }
    if let Err(error) = delete_from(&dir, policy).await {
        tracing::warn!(error = %format_args!("{error:#}"), "cannot delete the files of old transfers");
    }
}

async fn delete_from(dir: &Path, policy: &InboxPolicy) -> anyhow::Result<()> {
    let collected = CollectedStore::open(dir, InlineOptions::default()).await?;
    #[cfg(unix)]
    super::remove_half_imported_files(collected.store(), dir, policy);
    #[cfg(not(unix))]
    let _ = policy;
    let deleted = collected.delete_old_transfers(HashSet::new()).await;
    collected.close().await;
    deleted
}

#[cfg(test)]
mod tests {
    use super::super::ProcessRights;
    use super::*;

    /// Deletes the old transfers of a node that stored one file, and returns
    /// whether that is left.
    async fn is_left(prepare: impl FnOnce(&StatePaths)) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().join("state"));
        let open = async || {
            let dir = paths.blobs_dir();
            let opened = CollectedStore::open(&dir, InlineOptions::default()).await;
            opened.unwrap()
        };
        let store = open().await;
        let sent = store.store().add_bytes(vec![b's'; 100_000]).await.unwrap();
        store.close().await;
        prepare(&paths);

        let policy = InboxPolicy::new(ProcessRights::Ordinary, &paths);
        delete_old_transfers(&paths, &policy).await;

        let store = open().await;
        let is_left = store.store().has(sent.hash).await.unwrap();
        store.close().await;
        is_left
    }

    #[tokio::test]
    async fn old_transfers_go_unless_there_are_documents() {
        assert!(!is_left(|_| {}).await);
        let with_documents = |paths: &StatePaths| {
            std::fs::create_dir(paths.docs_root_dir()).unwrap();
        };
        assert!(is_left(with_documents).await);
    }
}
