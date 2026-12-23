//! Opens the store that holds transferred files and membership content.

use std::io;
use std::path::Path;

use anyhow::Context;
use iroh_blobs::store::fs::FsStore;

/// Where the store writes a file until it is complete. It never removes what a
/// failed or interrupted import leaves there.
const TEMP_DIR: &str = "temp";

pub(crate) async fn open(dir: &Path) -> anyhow::Result<FsStore> {
    std::fs::create_dir_all(dir).with_context(|| format!("mkdir blobs {}", dir.display()))?;
    let store = FsStore::load(dir)
        .await
        .map_err(|e| anyhow::anyhow!("open blob store: {e}"))?;
    // Only now: the store is locked, so no other process can be importing.
    if let Err(error) = clear_temp_files(&dir.join(TEMP_DIR)) {
        tracing::warn!(%error, dir = %dir.display(), "cannot remove half imported files");
    }
    Ok(store)
}

fn clear_temp_files(temp: &Path) -> io::Result<()> {
    if !std::fs::symlink_metadata(temp)?.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(temp)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        if let Err(error) = std::fs::remove_file(entry.path()) {
            tracing::warn!(%error, file = %entry.path().display(), "cannot remove a half imported file");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn another_process_does_not_remove_files_that_are_being_imported() {
        let dir = tempfile::tempdir().unwrap();
        let _store = open(dir.path()).await.unwrap();
        let importing = dir.path().join("temp/1.temp");
        std::fs::write(&importing, "half").unwrap();

        // The library never returns from opening a store that is in use.
        let second = tokio::time::timeout(Duration::from_secs(2), open(dir.path())).await;

        assert!(!matches!(second, Ok(Ok(_))), "opened twice");
        assert!(importing.exists());
    }
}
