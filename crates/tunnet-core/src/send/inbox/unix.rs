//! The path of a privileged daemon's inbox, judged step by step.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::{InboxError, Readers};

const ROOT: u32 = 0;
const STICKY: u32 = 0o1000;
const WRITABLE_BY_OTHERS: u32 = 0o022;
const FILE_MODE: u32 = 0o644;
/// As many as Linux follows in one path.
const MAX_LINKS: usize = 40;

impl Readers {
    fn directory_mode(self) -> u32 {
        match self {
            Self::Everyone => 0o755,
            Self::Administrators => 0o700,
        }
    }
}

/// What a path names, without following it if it is a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::send) struct Entry {
    pub(in crate::send) owner: u32,
    pub(super) mode: u32,
    pub(super) kind: EntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::send) enum EntryKind {
    Directory,
    Link { target: PathBuf },
    Other,
}

impl Entry {
    fn writable_by_others(&self) -> bool {
        self.mode & WRITABLE_BY_OTHERS != 0
    }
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

/// Follows `inbox` as the kernel would, and refuses it at the first step that an
/// ordinary account could replace.
pub(super) fn resolve(
    inbox: &Path,
    look: impl Fn(&Path) -> io::Result<Entry>,
) -> Result<Resolved, InboxError> {
    if !inbox.is_absolute() {
        return Err(InboxError::Relative(inbox.to_path_buf()));
    }
    let root = Path::new("/");
    let mut here = root.to_path_buf();
    let mut here_entry = look(root).map_err(InboxError::io(root))?;
    check_step(root, &here_entry)?;
    let mut ahead = inbox.to_path_buf();
    let mut links = 0;
    loop {
        let mut steps = ahead.components();
        let Some(step) = steps.next() else { break };
        let rest = steps.as_path().to_path_buf();
        let next = match step {
            Component::Normal(name) => here.join(name),
            Component::ParentDir => here.parent().unwrap_or(root).to_path_buf(),
            Component::RootDir => root.to_path_buf(),
            Component::CurDir | Component::Prefix(_) => here.clone(),
        };
        let entry = match look(&next) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Resolved::Missing(next)),
            entry => entry.map_err(InboxError::io(&next))?,
        };
        check_step(&next, &entry)?;
        if let EntryKind::Link { target } = &entry.kind {
            links += 1;
            if links > MAX_LINKS {
                return Err(InboxError::TooManyLinks(inbox.to_path_buf()));
            }
            ahead = target.join(rest);
        } else {
            here = next;
            here_entry = entry;
            ahead = rest;
        }
    }
    if here_entry.writable_by_others() {
        return Err(InboxError::WritableByOthers(here));
    }
    Ok(Resolved::Directory(here))
}

/// Accepts an entry that only root can replace, given that the directory it is
/// in was accepted too: in a sticky directory, others can add entries but not
/// replace root's.
fn check_step(path: &Path, entry: &Entry) -> Result<(), InboxError> {
    let path = path.to_path_buf();
    if entry.owner != ROOT {
        return Err(InboxError::NotOwnedByRoot {
            path,
            owner: entry.owner,
        });
    }
    match entry.kind {
        EntryKind::Link { .. } => Ok(()),
        EntryKind::Other => Err(InboxError::NotADirectory(path)),
        EntryKind::Directory if entry.writable_by_others() && entry.mode & STICKY == 0 => {
            Err(InboxError::WritableByOthers(path))
        }
        EntryKind::Directory => Ok(()),
    }
}

/// Returns the directory that `dir` leads to, which must exist.
pub(super) fn check(dir: &Path, look: Look) -> Result<PathBuf, InboxError> {
    match resolve(dir, look)? {
        Resolved::Directory(dir) => Ok(dir),
        Resolved::Missing(missing) => Err(InboxError::io(&missing)(io::ErrorKind::NotFound.into())),
    }
}

/// Returns the directory that `inbox` leads to, after creating what is missing.
pub(super) fn prepare(inbox: &Path, readers: Readers, look: Look) -> Result<PathBuf, InboxError> {
    prepare_if(inbox, readers, look, |_| true)
}

/// Like [`prepare`], for a path it returned before, which must still lead to
/// itself. Nothing is created anywhere else.
pub(super) fn prepare_accepted(
    accepted: &Path,
    readers: Readers,
    look: Look,
) -> Result<PathBuf, InboxError> {
    prepare_if(accepted, readers, look, |resolved| match resolved {
        Resolved::Directory(dir) => dir == accepted,
        Resolved::Missing(dir) => accepted.starts_with(dir),
    })
}

fn prepare_if(
    inbox: &Path,
    readers: Readers,
    look: Look,
    accept: impl Fn(&Resolved) -> bool,
) -> Result<PathBuf, InboxError> {
    loop {
        let resolved = resolve(inbox, look)?;
        if !accept(&resolved) {
            let (Resolved::Directory(target) | Resolved::Missing(target)) = resolved;
            return Err(InboxError::LeadsElsewhere {
                path: inbox.to_path_buf(),
                target,
            });
        }
        match resolved {
            Resolved::Directory(dir) => {
                if readers == Readers::Administrators {
                    let mode = Permissions::from_mode(readers.directory_mode());
                    std::fs::set_permissions(&dir, mode).map_err(InboxError::io(&dir))?;
                }
                return Ok(dir);
            }
            Resolved::Missing(dir) => match create_dir(&dir, readers) {
                // Something else took the name first: look at it again.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                created => created.map_err(InboxError::io(&dir))?,
            },
        }
    }
}

/// Like [`prepare`], for a directory of the daemon's own, which it never makes a link.
pub(super) fn prepare_default(
    inbox: &Path,
    readers: Readers,
    look: Look,
) -> Result<PathBuf, InboxError> {
    if std::fs::symlink_metadata(inbox).is_ok_and(|meta| meta.is_symlink()) {
        return Err(InboxError::Link(inbox.to_path_buf()));
    }
    prepare(inbox, readers, look)
}

/// Creates a directory that only root can write to and `readers` can read.
/// Neither the umask nor a default access list can give more, from the moment
/// it exists; they may give less, which is put right.
pub(super) fn create_dir(dir: &Path, readers: Readers) -> io::Result<()> {
    let mode = readers.directory_mode();
    DirBuilder::new().mode(mode).create(dir)?;
    std::fs::set_permissions(dir, Permissions::from_mode(mode))
}

/// Like [`create_dir`], for a file that everyone can read.
pub(super) fn create_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    Ok(file)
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
