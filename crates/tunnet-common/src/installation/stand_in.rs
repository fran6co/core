//! Stands in for Windows, so that the sequence is tested everywhere. All files
//! belong to administrators, and only links and second names are not trusted.

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::state_dir::{Administrators, Entry, Kind, SYSTEM, state_dir_access};

/// An open file or directory, or a link.
pub(super) struct Handle(PathBuf);

pub(super) fn open(path: &Path, _to_delete: bool) -> io::Result<Handle> {
    std::fs::symlink_metadata(path)?;
    Ok(Handle(path.into()))
}

pub(super) fn hold(path: &Path) -> io::Result<Handle> {
    open(path, false)
}

pub(super) fn look_at(file: &Handle) -> io::Result<Entry> {
    let meta = std::fs::symlink_metadata(&file.0)?;
    let kind = if meta.is_symlink() {
        Kind::Link
    } else if meta.is_dir() {
        Kind::Directory
    } else {
        Kind::File {
            names: meta.nlink() as u32,
        }
    };
    Ok(Entry {
        kind,
        owner: SYSTEM.into(),
        grants: Some(state_dir_access()),
    })
}

pub(super) fn real_path(file: &Handle) -> io::Result<PathBuf> {
    let name = file.0.file_name().expect("no test uses the root");
    let parent = file.0.parent().expect("no test uses the root");
    Ok(parent.canonicalize()?.join(name))
}

pub(super) fn to_read(file: &Handle) -> io::Result<File> {
    File::open(&file.0)
}

pub(super) fn delete(file: Handle) -> io::Result<()> {
    if std::fs::symlink_metadata(&file.0)?.is_dir() {
        std::fs::remove_dir(&file.0)
    } else {
        std::fs::remove_file(&file.0)
    }
}

pub(super) fn close(_file: &Handle, _kind: Kind) -> io::Result<()> {
    Ok(())
}

pub(super) fn close_to_additions(_dir: &Handle) -> io::Result<()> {
    Ok(())
}

pub(super) fn administrators() -> io::Result<Administrators> {
    Ok(Administrators::default())
}

pub(super) fn create_closed(dir: &Path) -> io::Result<bool> {
    match std::fs::create_dir(dir) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        made => made.map(|()| true),
    }
}

pub(super) fn let_everyone_read(_file: &File) -> io::Result<()> {
    Ok(())
}

pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}

pub(super) fn flush_service_registration() -> io::Result<()> {
    Ok(())
}

pub(super) fn free_space(_dir: &Path) -> io::Result<u64> {
    Ok(FREE_SPACE.get())
}

thread_local! {
    pub(super) static FREE_SPACE: Cell<u64> = const { Cell::new(u64::MAX) };
    /// The search path of the machine.
    pub(super) static MACHINE_PATH: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(super) fn replace_in_machine_path(from: &Path, to: &Path) -> io::Result<()> {
    MACHINE_PATH.with_borrow_mut(|path| {
        if let Some(replaced) = super::replace_in_path(path, from, to) {
            *path = replaced;
        }
    });
    Ok(())
}

pub(super) fn exact(path: &Path) -> PathBuf {
    path.into()
}
