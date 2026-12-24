//! Closes what versions up to 0.10.5 left open to other accounts.
//!
//! What this version makes is closed from the moment it exists, so this list
//! does not grow. Other names are not touched: a state directory can also be the
//! home of the daemon's account, or hold an inbox that someone chose.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, openat, statat};

const LEFT_OPEN: [&str; 23] = [
    "blobs",
    "connect_pending.json",
    "direct_approved.json",
    "direct_authority",
    "direct_invites",
    "direct_members_cache.json",
    "direct_pending",
    "direct_pending_kick",
    "direct_relay_config",
    "docs",
    "firewall_pending",
    "identity.hex",
    "ip_overrides.json",
    "recordings",
    "routing_cache.json",
    "runtime",
    "ssh_host_ed25519_key",
    "state.enc",
    "state.enc.meta",
    "state.json",
    "tunnet.toml",
    UPDATE,
    "upgrade_notice.json",
];
/// Holds programs that keep their modes when they are installed. Closing the
/// directory is enough, because nothing in it is secret.
const UPDATE: &str = "update";

/// To read, change or enter.
const ANY: Mode = Mode::RWXG.union(Mode::RWXO);
/// To list or add to. Others may still open what is for them by its name.
const LIST_OR_ADD: Mode = Mode::RGRP
    .union(Mode::WGRP)
    .union(Mode::ROTH)
    .union(Mode::WOTH);

/// Something that others may still be able to read.
#[derive(Debug)]
pub(super) struct StillOpen {
    pub(super) path: PathBuf,
    pub(super) error: io::Error,
}

/// Follows `state_dir` if it is a link, and no link in it.
pub(super) fn close(state_dir: &Path) -> Vec<StillOpen> {
    let mut closing = Closing::default();
    if let Err(error) = closing.close_state_dir(state_dir) {
        closing.report(state_dir, error);
    }
    closing.still_open
}

#[derive(Default)]
struct Closing {
    still_open: Vec<StillOpen>,
}

impl Closing {
    fn close_state_dir(&mut self, path: &Path) -> io::Result<()> {
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = openat(CWD, path, flags, Mode::empty())?;
        if let Err(error) = take(&dir, LIST_OR_ADD) {
            self.report(path, error);
        }
        for name in names(&dir)? {
            if was_left_open(&name) {
                self.close_entry(&dir, &name, &path.join(&name));
            }
        }
        Ok(())
    }

    fn close_entry(&mut self, dir: &OwnedFd, name: &OsStr, path: &Path) {
        match self.try_close_entry(dir, name, path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => self.report(path, error),
            _ => {}
        }
    }

    fn try_close_entry(&mut self, dir: &OwnedFd, name: &OsStr, path: &Path) -> io::Result<()> {
        let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        // In a closed directory, others reach nothing.
        if !matches!(kind, FileType::RegularFile | FileType::Directory)
            || !mode(&stat).intersects(ANY)
        {
            return Ok(());
        }
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let entry = openat(dir, name, flags, Mode::empty())?;
        // Before the directory, so that a start that was interrupted is made up
        // for. A file can have a second name where others reach it.
        if kind == FileType::Directory && name != UPDATE {
            for name in names(&entry)? {
                self.close_entry(&entry, &name, &path.join(&name));
            }
        }
        take(&entry, ANY)
    }

    fn report(&mut self, path: &Path, error: io::Error) {
        let path = path.to_path_buf();
        self.still_open.push(StillOpen { path, error });
    }
}

/// Also of a file that was being replaced when the daemon was killed.
fn was_left_open(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let replaced = name
        .strip_prefix('.')
        .and_then(|name| name.rsplit_once('.'));
    let name = replaced.map_or(name, |(name, _random)| name);
    LEFT_OPEN.contains(&name)
}

fn mode(stat: &Stat) -> Mode {
    Mode::from_raw_mode(stat.st_mode)
}

/// Takes `rights` from the group and others.
fn take(entry: impl AsFd, rights: Mode) -> io::Result<()> {
    let before = mode(&fstat(&entry)?);
    if !before.intersects(rights) {
        return Ok(());
    }
    fchmod(&entry, before.difference(rights))?;
    // Some file systems have no modes, and do not say so.
    if mode(&fstat(&entry)?).intersects(rights) {
        return Err(io::Error::other("the file system does not keep its mode"));
    }
    Ok(())
}

fn names(dir: impl AsFd) -> io::Result<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name != "." && name != ".." {
            names.push(name.to_os_string());
        }
    }
    Ok(names)
}
