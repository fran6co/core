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
    close_for(rustix::process::geteuid().as_raw(), state_dir)
}

/// Like [`close`], for a daemon that runs as `_account`.
fn close_for(_account: u32, state_dir: &Path) -> Vec<StillOpen> {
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    struct StateDir(tempfile::TempDir);

    impl StateDir {
        fn new() -> Self {
            let dir = Self(tempfile::tempdir().unwrap());
            std::fs::create_dir(dir.path("")).unwrap();
            dir
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.path().join("state").join(name)
        }

        fn outside(&self, name: &str) -> PathBuf {
            self.0.path().join(name)
        }

        /// Makes a file, and the directory around it if there is none.
        fn put(&self, name: &str, mode: u32) -> PathBuf {
            let path = self.path(name);
            let dir = path.parent().unwrap();
            if !dir.exists() {
                std::fs::create_dir(dir).unwrap();
                set_mode(dir, 0o755);
            }
            std::fs::write(&path, "").unwrap();
            set_mode(&path, mode);
            path
        }

        /// The names that are reported when a daemon of this account starts.
        fn close(&self) -> Vec<String> {
            self.close_for(own_account())
        }

        fn close_for(&self, account: u32) -> Vec<String> {
            let still_open = super::close_for(account, &self.path(""));
            let name = |open: StillOpen| {
                let name = open.path.strip_prefix(self.path("")).unwrap();
                name.to_str().unwrap().to_owned()
            };
            still_open.into_iter().map(name).collect()
        }
    }

    fn own_account() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        path.metadata().unwrap().mode() & 0o777
    }

    #[test]
    fn what_a_link_leads_to_is_reported_while_it_is_open() {
        let dir = StateDir::new();
        let docs = dir.outside("docs on another disk");
        std::fs::create_dir(&docs).unwrap();
        set_mode(&docs, 0o755);
        symlink(&docs, dir.path("docs")).unwrap();
        symlink(dir.outside("missing"), dir.path("blobs")).unwrap();

        assert_eq!(dir.close(), ["docs"]);
        assert_eq!(mode_of(&docs), 0o755, "a link was followed");

        set_mode(&docs, 0o700);
        assert!(dir.close().is_empty());
    }

    /// An SDK node enrolls after this.
    #[test]
    fn a_state_directory_that_does_not_exist_yet_is_not_reported() {
        let dir = StateDir::new();
        std::fs::remove_dir(dir.path("")).unwrap();

        assert!(dir.close().is_empty());
    }

    #[test]
    fn a_copy_that_others_can_read_is_reported() {
        let dir = StateDir::new();
        let copy = dir.put("state.json.bak", 0o644);
        dir.put("state.enc.bak", 0o600);
        dir.put("known_hosts", 0o644);
        dir.put("inbox/photo.jpg", 0o644);

        assert_eq!(dir.close(), ["state.json.bak"]);
        assert_eq!(mode_of(&copy), 0o644, "Tunnet did not make it");
    }

    #[test]
    fn what_belongs_to_another_account_is_reported() {
        if own_account() == 0 {
            return; // Nothing is kept from root, so its files are not reported.
        }
        let dir = StateDir::new();
        let state = dir.put("state.json", 0o644);
        dir.put("known_hosts", 0o644);

        // To a daemon with another account, these files are someone else's.
        assert_eq!(dir.close_for(own_account() + 1), ["state.json"]);
        assert_eq!(mode_of(&state), 0o600, "it is open to everyone else");
        assert_eq!(dir.close_for(own_account() + 1), ["state.json"]);
        assert!(dir.close().is_empty());
    }

    #[test]
    fn a_closed_directory_is_enough_for_what_does_not_change() {
        let dir = StateDir::new();
        let recording = dir.put("recordings/session.cast", 0o644);
        let blob = dir.put("blobs/blob", 0o644);

        assert!(dir.close().is_empty());

        assert_eq!(mode_of(&dir.path("recordings")), 0o700);
        assert_eq!(mode_of(&dir.path("blobs")), 0o700);
        assert_eq!([mode_of(&recording), mode_of(&blob)], [0o644; 2]);
    }

    /// Everything that is added later would show under it.
    #[test]
    fn a_database_is_closed_under_a_second_name_too() {
        for name in [
            "docs/docs.redb",
            "blobs/blobs.db",
            "recordings/index.sqlite",
        ] {
            let dir = StateDir::new();
            let second_name = dir.outside("second name");
            std::fs::hard_link(dir.put(name, 0o644), &second_name).unwrap();

            assert!(dir.close().is_empty());

            assert_eq!(mode_of(&second_name), 0o600, "{name}");
        }
    }
}
