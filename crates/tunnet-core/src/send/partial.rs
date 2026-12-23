//! What a transfer has written before it is complete.

use std::path::{Path, PathBuf};

/// A file or directory in the inbox. Dropping it deletes it, so that a save that
/// fails or is cut short leaves nothing.
pub(super) struct Partial {
    path: PathBuf,
    is_directory: bool,
    keep: bool,
}

impl Partial {
    pub(super) fn file(path: PathBuf) -> Self {
        Self {
            path,
            is_directory: false,
            keep: false,
        }
    }

    pub(super) fn directory(path: PathBuf) -> Self {
        Self {
            path,
            is_directory: true,
            keep: false,
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let removed = if self.is_directory {
            std::fs::remove_dir_all(&self.path)
        } else {
            std::fs::remove_file(&self.path)
        };
        if let Err(error) = removed {
            tracing::warn!(%error, path = %self.path.display(), "remove partial transfer");
        }
    }
}
