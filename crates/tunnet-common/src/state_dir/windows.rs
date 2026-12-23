//! Closes the state directory to ordinary accounts.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf, Prefix};

use uuid::Uuid;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE, WRITE_DAC, WRITE_OWNER,
};

use super::{
    ADMINISTRATORS, Administrators, Before, CLIENT_DIRS, Distrust, Entry, GUARD_PREFIX, Grant,
    Kind, Protection, Readers, SET_ASIDE_DIR, SetAside, access, is_examined_inside, readers, sddl,
    state_dir_access,
};
use crate::windows_security::{
    BackupRights, SecurityDescriptor, administrators, look_at, open_itself, real_path,
};

/// Why the state directory cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ProtectError {
    #[error("the state directory {} is not used: {why}. {}", dir.display(), advice(dir, why))]
    Distrusted { dir: PathBuf, why: Distrust },
    #[error("the state directory {} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error(
        "{} must not be used, because {why}, but it cannot be moved away: {error}",
        entry.display()
    )]
    Stuck {
        entry: PathBuf,
        why: Distrust,
        error: io::Error,
    },
    #[error("{}: {error}", path.display())]
    Io { path: PathBuf, error: io::Error },
}

/// What an administrator can do about a state directory that is not used. An
/// earlier version let any account make it, so it may hold their networks.
fn advice(dir: &Path, why: &Distrust) -> String {
    match why {
        Distrust::BelongsTo(_) => format!(
            "If you trust that account with this machine, keep the networks in it by making it \
             yours, as an administrator: `icacls \"{}\" /setowner *{ADMINISTRATORS} /t`. \
             Otherwise move it away",
            dir.display()
        ),
        _ => "An administrator has to move it away".into(),
    }
}

impl ProtectError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_path_buf();
        |error| Self::Io { path, error }
    }
}

/// Makes sure that only administrators can change the state directory `dir`,
/// and moves away what they did not put there. Creates it if it is missing.
///
/// Whoever runs with special rights calls this before using anything in `dir`.
pub fn protect(dir: &Path) -> Result<Vec<SetAside>, ProtectError> {
    let mut state_dir = StateDir::close(dir)?;
    state_dir.examine_everything()?;
    Ok(state_dir.set_aside)
}

/// Like [`protect`], where no service is installed yet. Nothing there can have
/// been saved by an update.
pub fn protect_new(dir: &Path) -> Result<Vec<SetAside>, ProtectError> {
    let mut state_dir = StateDir::close(dir)?;
    if state_dir.protection == Protection::Complete {
        state_dir.protection = Protection::Begun(Before::OthersCouldChange);
    }
    state_dir.examine_everything()?;
    Ok(state_dir.set_aside)
}

/// The part of [`protect`] that concerns the programs of an update, for use
/// while a daemon of an earlier version runs. That daemon keeps files open that
/// may have to be moved.
pub fn protect_programs(dir: &Path) -> Result<Vec<SetAside>, ProtectError> {
    let mut state_dir = StateDir::close(dir)?;
    state_dir.examine(vec!["update".into(), "bin".into()])?;
    Ok(state_dir.set_aside)
}

/// Whether the state directory `dir` is closed, and `name` in it is trusted or
/// free. For use where [`protect`] may have failed.
pub fn may_use(dir: &Path, name: &str) -> bool {
    let Ok(dir) = std::path::absolute(dir) else {
        return false;
    };
    let nobody = Administrators::default();
    let look = |path: &Path| look_at(&open_itself(&exact(path), Default::default())?);
    let Ok(state_dir) = look(&dir) else {
        return false;
    };
    let protection = state_dir.protection(&nobody);
    let is_closed = matches!(protection, Protection::Complete | Protection::Begun(_));
    is_closed
        && match look(&dir.join(name)) {
            Ok(entry) => entry
                .distrust(Path::new(name), protection, &nobody)
                .is_none(),
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        }
}

/// A state directory that ordinary accounts cannot add to any more.
///
/// From then on, a name in it can only be made to lead elsewhere by an
/// administrator, so what was looked at through a path is still what is changed
/// or moved through it. That holds for accounts that have opened a directory
/// before, too:
/// - Windows checks the access list again whenever something is added.
/// - It does not when an open directory is turned into a junction, but that
///   needs an empty one. So each directory gets a permanent entry before it is
///   closed.
///
/// The owner of an entry could at most move it out of the state directory.
struct StateDir {
    /// Its path as people know it.
    shown: PathBuf,
    /// Its path with a prefix that makes Windows take every name below as it is.
    /// Otherwise it opens the device for `nul`, and `name` for `name.`.
    root: PathBuf,
    /// Nobody can rename the directory while this is open.
    file: File,
    /// What it was before it was closed.
    protection: Protection,
    administrators: Administrators,
    /// Why the members of Administrators are not known, if so.
    unknown_members: Option<io::Error>,
    set_aside: Vec<SetAside>,
    /// Where this run moves things, relative to the state directory.
    area: Option<PathBuf>,
    _rights: BackupRights,
}

impl StateDir {
    fn close(dir: &Path) -> Result<Self, ProtectError> {
        let shown = std::path::absolute(dir).map_err(ProtectError::io(dir))?;
        let root = exact(&shown);
        let error = || ProtectError::io(&shown);
        let rights = BackupRights::acquire().map_err(error())?;
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent).map_err(error())?;
        }
        descriptor(&state_dir_access(Protection::Complete))
            .and_then(|descriptor| descriptor.create_dir(&root))
            .map_err(error())?;

        let file = OpenOptions::new()
            .access_mode((FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER).0)
            // Fails if someone may still rename it.
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(&root)
            .map_err(error())?;
        let entry = look_at(&file).map_err(error())?;
        let (administrators, mut unknown_members) = match administrators() {
            Ok(administrators) => (administrators, None),
            Err(error) => (Administrators::default(), Some(error)),
        };
        if let Some(why) = entry.distrust_as_state_dir(&administrators) {
            if let Some(unknown) = unknown_members.take() {
                return Err(ProtectError::io(&shown)(unknown));
            }
            return Err(ProtectError::Distrusted { dir: shown, why });
        }
        if entry.kind != Kind::Directory {
            return Err(ProtectError::NotADirectory(shown));
        }
        let protection = entry.protection(&administrators);
        if !close_dir(
            &root,
            &file,
            &entry,
            &state_dir_access(protection),
            Readers::Administrators,
        )
        .map_err(error())?
        {
            let why = Distrust::Link;
            return Err(ProtectError::Distrusted { dir: shown, why });
        }
        Ok(Self {
            shown,
            root,
            file,
            protection,
            administrators,
            unknown_members,
            set_aside: Vec::new(),
            area: None,
            _rights: rights,
        })
    }

    fn examine_everything(&mut self) -> Result<(), ProtectError> {
        let names = names_in(&self.root, Path::new(""));
        self.examine(names.map_err(ProtectError::io(&self.shown))?)?;
        for name in CLIENT_DIRS {
            let dir = self.root.join(name);
            descriptor(&access(Readers::Everyone, Kind::Directory))
                .and_then(|descriptor| descriptor.create_dir(&dir))
                .map_err(ProtectError::io(&self.shown.join(name)))?;
        }
        descriptor(&state_dir_access(Protection::Complete))
            .and_then(|descriptor| descriptor.replace_all(&self.file))
            .map_err(ProtectError::io(&self.shown))
    }

    /// Closes the entries with these names, relative to the state directory, and
    /// all that is in them, or moves them away. A directory is closed before its
    /// content is looked at.
    fn examine(&mut self, mut waiting: Vec<PathBuf>) -> Result<(), ProtectError> {
        // First, because the others may have to be moved there.
        waiting.push(SET_ASIDE_DIR.into());
        while let Some(relative) = waiting.pop() {
            let path = self.root.join(&relative);
            let shown = self.shown.join(&relative);
            let opened = open_itself(&path, WRITE_DAC | WRITE_OWNER)
                .and_then(|file| Ok((look_at(&file)?, file)));
            let (entry, file) = match opened {
                Ok(opened) => opened,
                // A running daemon deletes files.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    self.move_away(relative, Distrust::Unreadable(error.to_string()))?;
                    continue;
                }
            };
            if let Some(why) = entry.distrust(&relative, self.protection, &self.administrators) {
                drop(file);
                // Its owner may well be an administrator.
                if matches!(why, Distrust::BelongsTo(_))
                    && let Some(unknown) = self.unknown_members.take()
                {
                    return Err(ProtectError::io(&shown)(unknown));
                }
                self.move_away(relative, why)?;
                continue;
            }
            let readers = readers(&relative);
            let wanted = access(readers, entry.kind);
            let closed = if entry.kind == Kind::Directory {
                close_dir(&path, &file, &entry, &wanted, readers)
            } else {
                close(&file, &entry, &wanted).map(|()| true)
            };
            if !closed.map_err(ProtectError::io(&shown))? {
                drop(file);
                self.move_away(relative, Distrust::Link)?;
                continue;
            }
            if entry.kind == Kind::Directory && is_examined_inside(&relative) {
                match names_in(&self.root, &relative) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    names => waiting.extend(names.map_err(ProtectError::io(&shown))?),
                }
            }
        }
        Ok(())
    }

    /// Moves an entry to where nothing uses it. It stays on the same disk, so
    /// this takes no space.
    fn move_away(&mut self, relative: PathBuf, why: Distrust) -> Result<(), ProtectError> {
        match self.try_move_away(&relative) {
            Ok(Some(to)) => self.set_aside.push(SetAside {
                entry: relative,
                to: self.shown.join(to),
                why,
            }),
            Ok(None) => {}
            Err(error) => {
                return Err(ProtectError::Stuck {
                    entry: self.shown.join(relative),
                    why,
                    error,
                });
            }
        }
        Ok(())
    }

    /// Returns where it is now, relative to the state directory. `None` if it is
    /// gone, because its owner moved it elsewhere.
    fn try_move_away(&mut self, relative: &Path) -> io::Result<Option<PathBuf>> {
        // Its name may be the one of the directory that it has to be moved to.
        let unused = self.root.join(Uuid::new_v4().to_string());
        match std::fs::rename(self.root.join(relative), &unused) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            renamed => renamed?,
        }
        let to = self.area()?.join(relative);
        let path = self.root.join(&to);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&unused, &path)?;
        Ok(Some(to))
    }

    fn area(&mut self) -> io::Result<&Path> {
        if self.area.is_none() {
            let closed = access(Readers::Administrators, Kind::Directory);
            // One that existed was examined before anything else.
            descriptor(&closed)?.create_dir(&self.root.join(SET_ASIDE_DIR))?;
            let area = Path::new(SET_ASIDE_DIR).join(Uuid::new_v4().to_string());
            std::fs::create_dir(self.root.join(&area))?;
            self.area = Some(area);
        }
        Ok(self.area.as_deref().expect("was just set"))
    }
}

/// An absolute path in the form that Windows does not interpret.
fn exact(path: &Path) -> PathBuf {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return path.into();
    };
    let mut exact = OsString::from(r"\\?\");
    match prefix.kind() {
        Prefix::Disk(_) => exact.push(path),
        Prefix::UNC(server, share) => {
            for part in [r"UNC\".as_ref(), server, r"\".as_ref(), share] {
                exact.push(part);
            }
            let rest = path.components().skip(1).collect::<PathBuf>();
            exact.push(rest);
        }
        _ => return path.into(),
    }
    exact.into()
}

/// The names in the directory `relative`, with that before them.
fn names_in(root: &Path, relative: &Path) -> io::Result<Vec<PathBuf>> {
    std::fs::read_dir(root.join(relative))?
        .map(|entry| Ok(relative.join(entry?.file_name())))
        .collect()
}

/// Closes a directory, and makes sure that it always has an entry. `readers` may
/// read that. Returns `false` if the directory leads elsewhere, or did just now.
fn close_dir(
    path: &Path,
    file: &File,
    entry: &Entry,
    wanted: &[Grant],
    readers: Readers,
) -> io::Result<bool> {
    // Whoever made it closed may have opened it, but nobody else has.
    if entry.is_closed_with(wanted) {
        return Ok(true);
    }
    let name = format!("{GUARD_PREFIX}{}", Uuid::new_v4());
    let guard = path.join(&name);
    let is_in_there = descriptor(&access(readers, Kind::Directory))?
        .create_dir(&guard)
        .and_then(|_| open_itself(&guard, Default::default()))
        // Through a link, it was made elsewhere.
        .and_then(|guard| Ok(real_path(&guard)? == real_path(file)?.join(&name)));
    match is_in_there {
        Ok(true) => close(file, entry, wanted).map(|()| true),
        Ok(false) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) if look_at(file)?.kind == Kind::Link => Ok(false),
        Err(error) => Err(error),
    }
}

fn close(file: &File, entry: &Entry, wanted: &[Grant]) -> io::Result<()> {
    if entry.is_closed_with(wanted) {
        return Ok(());
    }
    descriptor(wanted)?.replace_all(file)
}

fn descriptor(grants: &[Grant]) -> io::Result<SecurityDescriptor> {
    SecurityDescriptor::parse(&sddl(grants))
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_CREATE, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_ACCESS_DENIED, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, WRITE_DAC,
    };
    use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
    use windows::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;
    use windows::core::{Owned, PWSTR};

    use super::super::{Entry, Kind, Readers, SET_ASIDE_DIR, SYSTEM, access};
    use super::*;
    use crate::windows_security::{SecurityDescriptor, look_at, open_itself};
    use crate::windows_test::{
        CLOSED, CLOSED_BUT_READABLE, Forged, OrdinaryAccount, describe, program_data,
    };

    struct Machine {
        user: OrdinaryAccount,
        /// Made by an administrator, as an earlier version did.
        state_dir: PathBuf,
        dir: tempfile::TempDir,
    }

    impl Machine {
        fn new() -> Option<Self> {
            let user = OrdinaryAccount::create()?;
            let dir = tempfile::tempdir().unwrap();
            let state_dir = program_data(dir.path()).join("tunnet");
            std::fs::create_dir(&state_dir).unwrap();
            Some(Self {
                user,
                state_dir,
                dir,
            })
        }

        fn write(&self, name: &str) {
            let path = self.state_dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, name).unwrap();
        }

        /// As the ordinary account, moves a file in that an administrator made
        /// elsewhere, in a directory where that account has these rights.
        fn move_in(&self, name: &str, rights: &str) {
            let elsewhere = self.dir.path().join("ProgramData").join("other");
            if !elsewhere.exists() {
                std::fs::create_dir(&elsewhere).unwrap();
                let grant = format!("*S-1-5-32-545:(OI)(CI){rights}");
                icacls(&elsewhere, &["/grant", &grant]);
            }
            let file = elsewhere.join("file");
            std::fs::write(&file, "by an administrator").unwrap();
            let to = self.state_dir.join(name);
            self.user.act(|| {
                std::fs::write(&file, "planted").unwrap();
                std::fs::rename(&file, &to).unwrap();
            });
            assert_ne!(entry(&to).owner, self.user.sid(), "{}", describe(&to));
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.state_dir.join(name)).ok()
        }

        /// The entries that `protect` moves away, sorted, after a check that
        /// their content is kept.
        fn protect(&self) -> Vec<String> {
            let mut moved = Vec::new();
            for SetAside { entry, to, why } in protect(&self.state_dir).unwrap() {
                let left = self.state_dir.join(&entry).exists();
                // These are made again right away.
                let made_again = [SET_ASIDE_DIR, "bin", "ipc"].map(Path::new);
                assert!(!left || made_again.contains(&entry.as_path()), "{entry:?}");
                assert!(to.starts_with(self.state_dir.join(SET_ASIDE_DIR)));
                assert!(std::fs::symlink_metadata(&to).is_ok(), "{}", to.display());
                moved.push(format!("{}: {why:?}", entry.display()));
            }
            moved.sort();
            moved
        }
    }

    fn icacls(path: &Path, args: &[&str]) {
        let output = Command::new("icacls").arg(path).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    fn is_protected(dir: &Path) -> bool {
        entry(dir).protection(&Administrators::default()) == Protection::Complete
    }

    fn assert_protected(dir: &Path) {
        assert!(is_protected(dir), "{}", describe(dir));
    }

    fn assert_not_protected(dir: &Path) {
        assert!(!is_protected(dir), "{}", describe(dir));
    }

    fn entry(path: &Path) -> Entry {
        look_at(&open_itself(path, Default::default()).unwrap()).unwrap()
    }

    /// What every installation has.
    const HEALTHY: [&str; 9] = [
        "state.json",
        "state.enc",
        "tunnet.toml",
        "known_hosts",
        "bin\\tunnet.exe",
        "blobs\\data\\one.data",
        "docs\\docs.redb",
        "inbox\\photo.jpg",
        "ipc\\tunnetd.pipe",
    ];

    #[test]
    fn a_healthy_state_directory_keeps_everything() {
        let Some(machine) = Machine::new() else {
            return;
        };
        for name in HEALTHY {
            machine.write(name);
        }

        for _ in 0..2 {
            assert_eq!(machine.protect(), [""; 0]);

            for name in HEALTHY {
                assert_eq!(machine.read(name).as_deref(), Some(name));
            }
            assert_protected(&machine.state_dir);
        }
    }

    #[test]
    fn ordinary_accounts_read_only_what_clients_need() {
        let Some(machine) = Machine::new() else {
            return;
        };
        for name in HEALTHY {
            machine.write(name);
        }
        machine.protect();

        let readable = machine
            .user
            .act(|| HEALTHY.map(|name| machine.read(name).is_some()));

        let readable: Vec<_> = HEALTHY
            .into_iter()
            .zip(readable)
            .filter_map(|(name, readable)| readable.then_some(name))
            .collect();
        assert_eq!(
            readable,
            [
                "known_hosts",
                "bin\\tunnet.exe",
                "inbox\\photo.jpg",
                "ipc\\tunnetd.pipe"
            ]
        );
    }

    #[test]
    fn ordinary_accounts_change_nothing() {
        let Some(machine) = Machine::new() else {
            return;
        };
        for name in HEALTHY {
            machine.write(name);
        }
        machine.protect();
        // Made after the protection, by the daemon.
        machine.write("direct_authority\\new.json");

        let changed: Vec<PathBuf> = machine.user.act(|| {
            let files = HEALTHY.into_iter().chain(["direct_authority\\new.json"]);
            files
                .map(|name| machine.state_dir.join(name))
                .filter(|file| {
                    let beside = file.with_file_name("added");
                    std::fs::write(beside, "").is_ok()
                        || OpenOptions::new().append(true).open(file).is_ok()
                        || std::fs::remove_file(file).is_ok()
                })
                .collect()
        });

        assert!(changed.is_empty(), "{changed:?}");
    }

    #[test]
    fn what_an_ordinary_account_owns_is_moved_away_at_any_depth() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.write("direct_authority\\ours.json");
        machine.write("bin\\tunnetd.exe");
        machine.user.act(|| {
            for name in [
                "state.json",
                "direct_authority\\planted.json",
                "blobs\\blobs.db",
                "bin\\version.dll",
                "set-aside\\trap",
            ] {
                machine.write(name);
            }
        });
        let user = entry(&machine.state_dir.join("state.json")).owner;
        assert!(!may_use(&machine.state_dir, "state.json"));
        assert!(![SYSTEM, ADMINISTRATORS].contains(&user.as_str()));

        let why = format!("BelongsTo(\"{user}\")");
        assert_eq!(
            machine.protect(),
            [
                format!("bin\\version.dll: {why}"),
                format!("blobs: {why}"),
                format!("direct_authority\\planted.json: {why}"),
                format!("set-aside: {why}"),
                format!("state.json: {why}"),
            ]
        );
        assert!(machine.read("direct_authority\\ours.json").is_some());
        assert!(machine.read("bin\\tunnetd.exe").is_some());
        assert!(may_use(&machine.state_dir, "state.json"));
        let area = entry(&machine.state_dir.join(SET_ASIDE_DIR));
        let closed = access(Readers::Administrators, Kind::Directory);
        assert!(area.is_closed_with(&closed), "{area:#x?}");
        assert_eq!(machine.protect(), [""; 0]);
    }

    #[test]
    fn links_and_second_names_are_moved_away() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let elsewhere = machine.dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("file"), "file").unwrap();
        std::os::windows::fs::symlink_dir(&elsewhere, machine.state_dir.join("docs")).unwrap();
        std::fs::hard_link(
            elsewhere.join("file"),
            machine.state_dir.join("tunnet.toml"),
        )
        .unwrap();
        let before = entry(&elsewhere);

        assert_eq!(
            machine.protect(),
            ["docs: Link", "tunnet.toml: SeveralNames"]
        );
        assert_eq!(entry(&elsewhere), before);
        assert!(elsewhere.join("file").exists());
    }

    #[test]
    fn a_file_that_an_ordinary_account_could_change_elsewhere_is_moved_away() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.move_in("state.json", "M");

        assert_eq!(machine.protect(), ["state.json: ChangeableByOthers"]);
    }

    #[test]
    fn such_a_file_is_moved_away_too_after_an_update_closed_the_programs() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.move_in("tunnet.toml", "M");

        assert_eq!(protect_programs(&machine.state_dir).unwrap(), []);

        assert_eq!(machine.protect(), ["tunnet.toml: ChangeableByOthers"]);
    }

    #[test]
    fn such_a_file_is_moved_away_too_after_a_start_that_failed() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.move_in("tunnet.toml", "M");
        // It is examined before the other one, so the first start gets no further.
        let blocking = SET_ASIDE_DIR;
        let open = machine.user.act(|| {
            machine.write(blocking);
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(machine.state_dir.join(blocking))
        });
        let failed = protect(&machine.state_dir);
        assert!(
            matches!(failed, Err(ProtectError::Stuck { .. })),
            "{failed:?}"
        );
        assert!(machine.read("tunnet.toml").is_some());
        drop(open);

        let moved = machine.protect();

        assert_eq!(moved.len(), 2, "{moved:?}");
        assert_eq!(moved[1], "tunnet.toml: ChangeableByOthers");
    }

    /// The daemon would run or load each of these as SYSTEM.
    #[test]
    fn a_program_with_a_forged_access_list_is_moved_away() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.write("bin\\tunnetd.exe");
        for name in [
            "bin\\netapi32.dll",
            "runtime\\wintun-1.dll",
            "update\\tunnet-rollback-worker.exe",
        ] {
            let path = machine.state_dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            machine.move_in(name, "F");
            // The access list that the file would have if it was made there.
            machine.user.act(|| {
                replace_access_list(&path, "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)");
            });
        }

        assert_eq!(
            machine.protect(),
            [
                "bin\\netapi32.dll: BeforeProtection",
                "runtime: BeforeProtection",
                "update\\tunnet-rollback-worker.exe: BeforeProtection",
            ]
        );

        assert!(machine.read("bin\\tunnetd.exe").is_some());
        machine.write("runtime\\wintun-1.dll");
        assert_eq!(machine.protect(), [""; 0]);
    }

    #[test]
    fn only_an_update_saved_after_the_protection_is_kept() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let saved = ["update\\pending.json", "update\\previous\\tunnetd.exe"];
        for name in saved {
            machine.write(name);
        }
        assert_eq!(
            machine.protect(),
            [
                "update\\pending.json: BeforeProtection",
                "update\\previous: BeforeProtection"
            ]
        );

        for name in saved {
            machine.write(name);
        }
        assert_eq!(machine.protect(), [""; 0]);
        assert_eq!(protect_programs(&machine.state_dir).unwrap(), []);
        for name in saved {
            assert!(machine.read(name).is_some(), "{name}");
        }

        assert_eq!(protect_new(&machine.state_dir).unwrap().len(), 2);
    }

    #[test]
    fn a_protection_of_the_programs_alone_is_not_complete() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.user.act(|| {
            machine.write("state.json");
            machine.write("update\\staged\\payload\\tunnetd.exe");
        });

        let moved = protect_programs(&machine.state_dir).unwrap();

        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].entry, Path::new("update"));
        assert!(!may_use(&machine.state_dir, "state.json"));
        assert!(may_use(&machine.state_dir, "service.log"));
        assert_not_protected(&machine.state_dir);
        let added = machine
            .user
            .act(|| std::fs::write(machine.state_dir.join("added"), ""));
        assert!(added.is_err(), "{}", describe(&machine.state_dir));
        assert_eq!(machine.protect().len(), 1);
        assert_protected(&machine.state_dir);
    }

    #[test]
    fn a_state_directory_that_is_not_ours_is_refused_and_left_alone() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let parent = machine.dir.path().join("ProgramData");
        let planted = parent.join("planted");
        machine.user.act(|| std::fs::create_dir(&planted)).unwrap();
        let link = parent.join("link");
        std::os::windows::fs::symlink_dir(&machine.state_dir, &link).unwrap();
        let file = parent.join("file");
        std::fs::write(&file, "").unwrap();
        let before = [entry(&planted), entry(&machine.state_dir)];

        for dir in [&planted, &link, &file] {
            let refused = protect(dir);
            assert!(refused.is_err(), "{refused:?} {}", describe(dir));
            assert_not_protected(dir);
        }
        assert_eq!([entry(&planted), entry(&machine.state_dir)], before);
    }

    #[test]
    fn a_missing_state_directory_is_made_protected() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let missing = machine.dir.path().join("custom").join("tunnet");

        assert_eq!(protect(&missing).unwrap(), []);

        assert_protected(&missing);
    }

    /// An administrator whose files belong to the account and not to the group.
    #[test]
    fn what_a_member_of_administrators_owns_is_kept() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let user = machine.user.sid();
        machine.write("state.json");
        for path in [
            machine.state_dir.join("state.json"),
            machine.state_dir.clone(),
        ] {
            icacls(&path, &["/setowner", &format!("*{user}")]);
        }
        machine.user.join_administrators();

        assert_eq!(machine.protect(), [""; 0]);

        assert_eq!(machine.read("state.json").as_deref(), Some("state.json"));
        for path in [
            machine.state_dir.join("state.json"),
            machine.state_dir.clone(),
        ] {
            assert_eq!(entry(&path).owner, ADMINISTRATORS, "{}", path.display());
        }
    }

    #[test]
    fn an_entry_that_denies_access_is_moved_away_too() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.user.act(|| {
            machine.write("tunnet.toml");
            let path = machine.state_dir.join("tunnet.toml");
            // Everything to everyone, as the owner may.
            replace_access_list(&path, "D:P(D;;FA;;;WD)");
        });

        assert_eq!(machine.protect().len(), 1);
    }

    #[test]
    fn an_entry_with_an_unusual_access_list_is_moved_away() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.user.act(|| {
            machine.write("tunnet.toml");
            // An entry for one type of object, as directory services have them.
            replace_access_list(
                &machine.state_dir.join("tunnet.toml"),
                "D:P(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)",
            );
        });

        let moved = machine.protect();

        assert_eq!(moved.len(), 1, "{moved:?}");
        assert!(moved[0].starts_with("tunnet.toml: BelongsTo"), "{moved:?}");
    }

    /// Plants files with names that Windows reads in another way, unless the
    /// path starts with `\\\\?\\`.
    fn strange_names_are_moved_away(strange: &[&str]) {
        let Some(machine) = Machine::new() else {
            return;
        };
        let exact = machine.state_dir.canonicalize().unwrap();
        let names = || {
            let entries = std::fs::read_dir(&exact).unwrap();
            let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
            names.collect::<Vec<_>>()
        };
        machine.user.act(|| {
            for name in strange {
                std::fs::write(exact.join(name), "planted").unwrap();
            }
        });
        assert_eq!(names().len(), strange.len(), "{:?}", names());

        let moved = protect(&machine.state_dir).unwrap();

        let mut moved: Vec<_> = moved
            .iter()
            .map(|moved| moved.entry.to_str().unwrap())
            .collect();
        moved.sort();
        assert_eq!(moved, strange);
        let left = names();
        assert!(
            !strange
                .iter()
                .any(|name| left.iter().any(|left| left == name)),
            "{left:?}"
        );
        assert_protected(&machine.state_dir);
    }

    #[test]
    fn a_file_with_the_name_of_a_device_is_moved_away() {
        strange_names_are_moved_away(&["nul"]);
    }

    #[test]
    fn a_name_that_ends_with_a_dot_or_a_space_is_moved_away() {
        strange_names_are_moved_away(&["state.json ", "tunnet.toml."]);
    }

    fn replace_access_list(path: &Path, sddl: &str) {
        let file = open_itself(path, WRITE_DAC).unwrap();
        SecurityDescriptor::parse(sddl)
            .unwrap()
            .replace_access_list(&file)
            .unwrap();
    }

    /// Runs the command that the refusal of a state directory suggests.
    #[test]
    fn the_advice_for_an_account_that_is_trusted_keeps_its_networks() {
        let Some(machine) = Machine::new() else {
            return;
        };
        std::fs::remove_dir(&machine.state_dir).unwrap();
        machine.user.act(|| {
            machine.write("state.json");
            machine.write("bin\\tunnetd.exe");
        });

        let refused = protect(&machine.state_dir).unwrap_err().to_string();
        let command = refused.split('`').nth(1);
        let command = command.unwrap_or_else(|| panic!("no command in: {refused}"));
        let output = Command::new("cmd")
            .raw_arg(format!("/d /s /c \"{command}\""))
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");

        let moved = machine.protect();

        assert_eq!(moved, ["bin: ChangeableByOthers"]);
        assert!(machine.read("state.json").is_some());
    }

    #[test]
    fn an_entry_that_cannot_be_moved_away_stops_everything() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let planted = machine.state_dir.join("tunnet.toml");
        // Kept open in a way that prevents a move.
        let open = machine.user.act(|| {
            machine.write("tunnet.toml");
            OpenOptions::new().read(true).share_mode(0).open(&planted)
        });
        let open = open.unwrap();

        let error = protect(&machine.state_dir).unwrap_err();

        assert!(matches!(error, ProtectError::Stuck { .. }), "{error}");
        assert_not_protected(&machine.state_dir);
        drop(open);
        assert_eq!(machine.protect().len(), 1);
    }

    /// Creates `name` in a directory that is already open.
    fn create_in(dir: &File, name: &str) -> NTSTATUS {
        let mut name: Vec<u16> = name.encode_utf16().collect();
        let length = size_of_val(name.as_slice()) as u16;
        let name = UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: PWSTR(name.as_mut_ptr()),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: HANDLE(dir.as_raw_handle()),
            ObjectName: &name,
            ..Default::default()
        };
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: everything the call reads outlives it, and `Owned` closes the
        // handle that it may return.
        unsafe {
            let mut file = Owned::new(HANDLE::default());
            NtCreateFile(
                &mut *file,
                FILE_WRITE_DATA,
                &attributes,
                &mut status,
                None,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                FILE_SHARE_NONE,
                FILE_CREATE,
                NTCREATEFILE_CREATE_OPTIONS(0),
                None,
                0,
            )
        }
    }

    /// Turns an open directory, which has to be empty, into a junction.
    fn turn_into_link(dir: &File, target: &Path) -> windows::core::Result<()> {
        let shown: Vec<u16> = target.as_os_str().encode_wide().collect();
        let path: Vec<u16> = "\\??\\".encode_utf16().chain(shown.clone()).collect();
        let size = |text: &[u16]| size_of_val(text) as u16;
        // Where each of the two names starts and how long it is, without the
        // NUL after it.
        let names = [0, size(&path), size(&path) + 2, size(&shown)];
        let data: Vec<u16> = names
            .into_iter()
            .chain(path)
            .chain([0])
            .chain(shown)
            .chain([0])
            .collect();
        let tag = IO_REPARSE_TAG_MOUNT_POINT;
        let header = [tag as u16, (tag >> 16) as u16, size(&data), 0];
        let buffer: Vec<u16> = header.into_iter().chain(data).collect();
        let mut returned = 0;
        // SAFETY: the handle is open and the buffer has the given size.
        unsafe {
            DeviceIoControl(
                HANDLE(dir.as_raw_handle()),
                FSCTL_SET_REPARSE_POINT,
                Some(buffer.as_ptr().cast()),
                size_of_val(buffer.as_slice()) as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
    }

    #[test]
    fn a_directory_that_was_opened_before_cannot_lead_elsewhere_after() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let elsewhere = machine.dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        // The daemon makes all of these, and leaves them empty for a time.
        let names = [
            "direct_pending_kick",
            "ipc",
            "docs\\6b8c5cfa",
            "blobs",
            "early",
        ];
        let dirs = names.map(|name| machine.state_dir.join(name));
        let open = dirs.each_ref().map(|dir| {
            std::fs::create_dir_all(dir).unwrap();
            machine.user.act(|| {
                OpenOptions::new()
                    .access_mode((FILE_ADD_FILE | FILE_WRITE_ATTRIBUTES).0)
                    .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                    .open(dir)
                    .unwrap_or_else(|error| panic!("{error} {}", describe(dir)))
            })
        });
        let early = machine.user.act(|| turn_into_link(&open[4], &elsewhere));
        early.expect("the way in that this test is about");

        // Twice, as a daemon that starts again.
        assert_eq!(machine.protect(), ["early: Link"]);
        assert_eq!(machine.protect(), [""; 0]);

        for (dir, open) in dirs[..4].iter().zip(&open) {
            let turned = machine.user.act(|| turn_into_link(open, &elsewhere));
            let link = std::fs::symlink_metadata(dir).unwrap().is_symlink();
            assert!(turned.is_err() && !link, "{turned:?} {}", describe(dir));
        }
    }

    #[test]
    fn a_directory_that_was_opened_before_cannot_be_added_to_after() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.write("direct_authority\\ours.json");
        let dirs = [
            machine.state_dir.clone(),
            machine.state_dir.join("direct_authority"),
        ];
        let open = machine.user.act(|| {
            dirs.map(|dir| {
                OpenOptions::new()
                    .access_mode((FILE_ADD_FILE | FILE_TRAVERSE).0)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                    .open(dir)
                    .unwrap()
            })
        });
        for dir in &open {
            let created = machine.user.act(|| create_in(dir, "before"));
            assert!(created.is_ok(), "{created:?}");
        }

        assert_eq!(machine.protect().len(), 2);

        for dir in &open {
            let created = machine.user.act(|| create_in(dir, "after"));
            assert_eq!(created, STATUS_ACCESS_DENIED);
        }
    }
    /// Nobody who opened a directory with full rights before can get back in, by
    /// changing its access list or by turning it into a junction.
    #[test]
    fn a_forged_directory_is_not_used() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let elsewhere = machine.dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let forged = [
            ("update", CLOSED),
            ("bin", CLOSED_BUT_READABLE),
            ("direct_authority", CLOSED),
        ]
        .map(|(name, access_list)| {
            let from = machine.dir.path().join(name);
            let to = machine.state_dir.join(name);
            Forged::dir(&machine.user, &from, &to, access_list, |_| {})
        });

        protect(&machine.state_dir).unwrap();

        for (forged, name) in forged.iter().zip(["update", "bin", "direct_authority"]) {
            let dir = machine.state_dir.join(name);
            // As the daemon does when it needs it.
            std::fs::create_dir_all(&dir).unwrap();
            forged.open_up(&machine.user);
            let turned = machine
                .user
                .act(|| turn_into_link(forged.handle(), &elsewhere));
            let added = machine
                .user
                .act(|| std::fs::write(dir.join("planted.dll"), ""));
            let link = std::fs::symlink_metadata(&dir).unwrap().is_symlink();
            assert!(
                added.is_err() && !link,
                "added: {added:?}, turned into a link: {turned:?} {}",
                describe(&dir)
            );
        }
    }

    #[test]
    fn a_forged_file_does_not_stay_open_to_the_account_that_moved_it_in() {
        use std::io::Write;

        let Some(machine) = Machine::new() else {
            return;
        };
        let from = machine.dir.path().join("config");
        let config = machine.state_dir.join("tunnet.toml");
        let forged = Forged::file(&machine.user, &from, &config, CLOSED);

        protect(&machine.state_dir).unwrap();

        let mut handle = forged.handle();
        machine
            .user
            .act(|| handle.write_all(b"# changed later\n"))
            .unwrap();
        let now = std::fs::read_to_string(&config).unwrap_or_default();
        assert!(!now.contains("changed later"), "{now}");
    }
}
