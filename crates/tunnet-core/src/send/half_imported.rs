//! Removes what interrupted imports left in the blob store, which never does so
//! itself.
//!
//! Not on Windows: there an ordinary account may have made the directory first,
//! and a deletion by path would go wherever that account leads it.

use std::io;
use std::path::Path;

use iroh_blobs::store::fs::FsStore;

use super::InboxPolicy;

/// Needs the open store as proof that no other process can be importing. This
/// process must not have begun to import either.
pub(crate) fn remove_half_imported_files(_store: &FsStore, blobs_dir: &Path, policy: &InboxPolicy) {
    // Where the store writes a file until it is complete.
    let temp = match policy.check_own_dir(&blobs_dir.join("temp")) {
        Ok(temp) => temp,
        Err(error) => {
            tracing::warn!(%error, "leaving half imported files where they are");
            return;
        }
    };
    if let Err(error) = remove_temp_files(&temp) {
        tracing::warn!(%error, dir = %temp.display(), "cannot remove half imported files");
    }
}

fn remove_temp_files(temp: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(temp)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() || path.extension().is_none_or(|ext| ext != "temp") {
            continue;
        }
        if let Err(error) = std::fs::remove_file(&path) {
            tracing::warn!(%error, file = %path.display(), "cannot remove a half imported file");
        }
    }
    Ok(())
}
