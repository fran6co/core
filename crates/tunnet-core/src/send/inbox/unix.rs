//! The path of a privileged daemon's inbox, step by step.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::InboxError;

#[cfg(test)]
const ROOT: u32 = 0;

/// What a path names, without following it if it is a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::send) struct Entry {
    pub(super) owner: u32,
    pub(super) mode: u32,
    pub(super) kind: EntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::send) enum EntryKind {
    Directory,
    Link { target: PathBuf },
    Other,
}

pub(in crate::send) type Look = fn(&Path) -> io::Result<Entry>;

pub(super) fn look(path: &Path) -> io::Result<Entry> {
    let meta = std::fs::symlink_metadata(path)?;
    let kind = if meta.is_dir() {
        EntryKind::Directory
    } else if meta.is_symlink() {
        EntryKind::Link {
            target: std::fs::read_link(path)?,
        }
    } else {
        EntryKind::Other
    };
    Ok(Entry {
        owner: meta.uid(),
        mode: meta.mode(),
        kind,
    })
}

/// Where a trustworthy path leads.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Resolved {
    /// To this directory. The path has no link and no `..` in it.
    Directory(PathBuf),
    /// Nowhere yet: this directory is the first one missing.
    Missing(PathBuf),
}

/// Accepts every path as it is given.
pub(super) fn resolve(
    inbox: &Path,
    _look: impl Fn(&Path) -> io::Result<Entry>,
) -> Result<Resolved, InboxError> {
    Ok(Resolved::Directory(inbox.to_path_buf()))
}

/// Shows what belongs to the user running the tests as root's.
#[cfg(test)]
pub(in crate::send) fn look_as_root(path: &Path) -> io::Result<Entry> {
    let mut entry = look(path)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if entry.owner == unsafe { libc::geteuid() } {
        entry.owner = ROOT;
    }
    Ok(entry)
}

#[cfg(test)]
mod tests;
