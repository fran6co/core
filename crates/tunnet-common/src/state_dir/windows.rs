//! Closes the state directory to ordinary accounts.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE, WRITE_DAC, WRITE_OWNER,
};

use super::{
    Administrators, Before, CLIENT_DIRS, Distrust, Entry, Grant, Kind, Protection, Readers,
    SET_ASIDE_DIR, SetAside, access, is_examined_inside, readers, sddl, state_dir_access,
};
use crate::windows_security::{
    BackupRights, SecurityDescriptor, administrators, look_at, open_itself,
};

/// Why the state directory cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ProtectError {
    #[error(
        "the state directory {} is not used: {why}. An administrator has to move it away or \
         delete it",
        dir.display()
    )]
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
    let nobody = Administrators::default();
    let look = |path: &Path| look_at(&open_itself(path, Default::default())?);
    let Ok(state_dir) = look(dir) else {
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
/// administrator. That holds for accounts that have opened the directory before
/// too: Windows checks the access list again whenever something is added. So
/// what was looked at through a path is still what is moved through it. The
/// owner of an entry could at most move it out of the state directory.
struct StateDir {
    root: PathBuf,
    /// Nobody can rename the directory while this is open.
    file: File,
    /// What it was before it was closed.
    protection: Protection,
    administrators: Administrators,
    /// Why the members of Administrators are not known, if so.
    unknown_members: Option<io::Error>,
    set_aside: Vec<SetAside>,
    /// Where this run moves things.
    area: Option<PathBuf>,
    _rights: BackupRights,
}

impl StateDir {
    fn close(dir: &Path) -> Result<Self, ProtectError> {
        let root = std::path::absolute(dir).map_err(ProtectError::io(dir))?;
        let error = || ProtectError::io(&root);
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
                return Err(ProtectError::io(&root)(unknown));
            }
            return Err(ProtectError::Distrusted { dir: root, why });
        }
        if entry.kind != Kind::Directory {
            return Err(ProtectError::NotADirectory(root));
        }
        let protection = entry.protection(&administrators);
        close(&file, &entry, &state_dir_access(protection)).map_err(error())?;
        Ok(Self {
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
        self.examine(names.map_err(ProtectError::io(&self.root))?)?;
        for name in CLIENT_DIRS {
            let dir = self.root.join(name);
            descriptor(&access(Readers::Everyone, Kind::Directory))
                .and_then(|descriptor| descriptor.create_dir(&dir))
                .map_err(ProtectError::io(&dir))?;
        }
        descriptor(&state_dir_access(Protection::Complete))
            .and_then(|descriptor| descriptor.replace_all(&self.file))
            .map_err(ProtectError::io(&self.root))
    }

    /// Closes the entries with these names, relative to the state directory, and
    /// all that is in them, or moves them away. A directory is closed before its
    /// content is looked at.
    fn examine(&mut self, mut waiting: Vec<PathBuf>) -> Result<(), ProtectError> {
        // First, because the others may have to be moved there.
        waiting.push(SET_ASIDE_DIR.into());
        while let Some(relative) = waiting.pop() {
            let path = self.root.join(&relative);
            let file = match open_itself(&path, WRITE_DAC | WRITE_OWNER) {
                // A running daemon deletes files.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                file => file.map_err(ProtectError::io(&path))?,
            };
            let entry = look_at(&file).map_err(ProtectError::io(&path))?;
            if let Some(why) = entry.distrust(&relative, self.protection, &self.administrators) {
                drop(file);
                // Its owner may well be an administrator.
                if matches!(why, Distrust::BelongsTo(_))
                    && let Some(unknown) = self.unknown_members.take()
                {
                    return Err(ProtectError::io(&path)(unknown));
                }
                self.move_away(relative, why)?;
                continue;
            }
            close(&file, &entry, &access(readers(&relative), entry.kind))
                .map_err(ProtectError::io(&path))?;
            if entry.kind == Kind::Directory && is_examined_inside(&relative) {
                match names_in(&self.root, &relative) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    names => waiting.extend(names.map_err(ProtectError::io(&path))?),
                }
            }
        }
        Ok(())
    }

    /// Moves an entry to where nothing uses it. It stays on the same disk, so
    /// this takes no space.
    fn move_away(&mut self, relative: PathBuf, why: Distrust) -> Result<(), ProtectError> {
        let path = self.root.join(&relative);
        match self.try_move_away(&path, &relative) {
            Ok(Some(to)) => self.set_aside.push(SetAside {
                entry: relative,
                to,
                why,
            }),
            Ok(None) => {}
            Err(error) => {
                return Err(ProtectError::Stuck {
                    entry: path,
                    why,
                    error,
                });
            }
        }
        Ok(())
    }

    /// `None` if it is gone, because its owner moved it elsewhere.
    fn try_move_away(&mut self, path: &Path, relative: &Path) -> io::Result<Option<PathBuf>> {
        // Its name may be the one of the directory that it has to be moved to.
        let unused = self.root.join(Uuid::new_v4().to_string());
        match std::fs::rename(path, &unused) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            renamed => renamed?,
        }
        let to = self.area()?.join(relative);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&unused, &to)?;
        Ok(Some(to))
    }

    fn area(&mut self) -> io::Result<&Path> {
        if self.area.is_none() {
            let all = self.root.join(SET_ASIDE_DIR);
            let closed = access(Readers::Administrators, Kind::Directory);
            // One that existed was examined before anything else.
            descriptor(&closed)?.create_dir(&all)?;
            let area = all.join(Uuid::new_v4().to_string());
            std::fs::create_dir(&area)?;
            self.area = Some(area);
        }
        Ok(self.area.as_deref().expect("was just set"))
    }
}

/// The names in the directory `relative`, with that before them.
fn names_in(root: &Path, relative: &Path) -> io::Result<Vec<PathBuf>> {
    std::fs::read_dir(root.join(relative))?
        .map(|entry| Ok(relative.join(entry?.file_name())))
        .collect()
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
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::process::Command;

    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_CREATE, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_ACCESS_DENIED, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE,
        FILE_TRAVERSE, FILE_WRITE_DATA, WRITE_DAC,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    use windows::core::{Owned, PWSTR};

    use super::super::{ADMINISTRATORS, Entry, Kind, Readers, SET_ASIDE_DIR, SYSTEM, access};
    use super::*;
    use crate::windows_security::{SecurityDescriptor, look_at, open_itself};
    use crate::windows_test::{OrdinaryAccount, describe, program_data};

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

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.state_dir.join(name)).ok()
        }

        /// The entries that `protect` moves away, sorted, after a check that
        /// their content is kept.
        fn protect(&self) -> Vec<String> {
            let mut moved = Vec::new();
            for SetAside { entry, to, why } in protect(&self.state_dir).unwrap() {
                let left = self.state_dir.join(&entry).exists();
                assert!(!left || entry == Path::new(SET_ASIDE_DIR), "{entry:?}");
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
        // As in a directory at the top of the disk.
        let elsewhere = machine.dir.path().join("ProgramData").join("other");
        std::fs::create_dir(&elsewhere).unwrap();
        icacls(&elsewhere, &["/grant", "*S-1-5-32-545:(OI)(CI)M"]);
        std::fs::write(elsewhere.join("file"), "by an administrator").unwrap();
        machine.user.act(|| {
            std::fs::write(elsewhere.join("file"), "planted").unwrap();
            let planted = machine.state_dir.join("state.json");
            std::fs::rename(elsewhere.join("file"), planted).unwrap();
        });
        let owner = entry(&machine.state_dir.join("state.json")).owner;
        assert_ne!(owner, machine.user.sid());

        assert_eq!(machine.protect(), ["state.json: ChangeableByOthers"]);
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
            icacls_as_user(&machine.state_dir.join("tunnet.toml"));
        });

        assert_eq!(machine.protect().len(), 1);
    }

    /// Denies everything to everyone, as the owner may.
    fn icacls_as_user(path: &Path) {
        let file = open_itself(path, WRITE_DAC).unwrap();
        SecurityDescriptor::parse("D:P(D;;FA;;;WD)")
            .unwrap()
            .replace_access_list(&file)
            .unwrap();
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
}
