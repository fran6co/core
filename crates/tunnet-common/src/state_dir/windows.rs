//! Makes a state directory that only administrators could have filled.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_APPEND_DATA, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

use super::{
    ADMINISTRATORS, Administrators, Before, CLIENT_DIRS, Distrust, Kind, MadeAnew, Origin,
    PROGRAMS, Progress, Readers, Return, SET_ASIDE_DIR, access, how_to_return, is_system_or_group,
    readers, sddl, state_dir_access,
};
use crate::windows_security::{
    BackupRights, SecurityDescriptor, administrators, delete_open, identity, look_at, open_itself,
    real_path, rename_open,
};

/// Only administrators can write here. Each value has the identity of a
/// directory as its name and its [`Progress`] as its data.
const PROTECTED_DIRECTORIES: &str = r"SOFTWARE\Tunnet\ProtectedDirectories";

/// More than any file outside of the stores has.
const MAX_COPIED: u64 = 64 << 20;

/// Why the state directory cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ProtectError {
    #[error("the state directory {} is not used: {why}. {}", dir.display(), advice(dir, why))]
    Distrusted { dir: PathBuf, why: Distrust },
    #[error("the state directory {} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error(
        "{} cannot be moved or read: {error}. Close the programs that use it, or restart the \
         machine",
        entry.display()
    )]
    InUse { entry: PathBuf, error: io::Error },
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
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self + use<> {
        let path = path.to_path_buf();
        |error| Self::Io { path, error }
    }

    fn in_use(entry: &Path) -> impl FnOnce(io::Error) -> Self + use<> {
        let entry = entry.to_path_buf();
        |error| Self::InUse { entry, error }
    }
}

/// Makes sure that only administrators can change the state directory `dir`, and
/// that everything in it is theirs. Creates it if it is missing. The daemon must
/// not run. Whoever runs with special rights calls this before using anything in
/// `dir`.
///
/// Returns what became of a directory that was not protected before. If this is
/// interrupted, the next call goes on with it.
pub fn protect(dir: &Path, origin: Origin) -> Result<Option<MadeAnew>, ProtectError> {
    let shown = std::path::absolute(dir).map_err(ProtectError::io(dir))?;
    let error = || ProtectError::io(&shown);
    let root = exact(&shown);
    let _rights = BackupRights::acquire().map_err(error())?;
    if let Some(parent) = root.parent() {
        std::fs::create_dir_all(parent).map_err(error())?;
    }
    if create_closed(&root, &state_dir_access()).map_err(error())? {
        StateDir::hold(shown, root)?.complete()?;
        return Ok(None);
    }

    let file = open_itself(&root, Default::default()).map_err(error())?;
    let entry = look_at(&file).map_err(error())?;
    let recorded = Record::of(&file).and_then(|record| record.read());
    drop(file);
    let progress = match recorded.map_err(error())? {
        Some(Progress::Complete) if entry.is_closed_with(&state_dir_access()) => return Ok(None),
        Some(progress @ (Progress::MovingAside(..) | Progress::BringingBack(..))) => progress,
        None if origin == Origin::Unknown => return replace(shown, root).map(Some),
        // Someone may have changed the access list of a protected one.
        Some(Progress::Complete) | None => {
            let administrators = administrators().map_err(error())?;
            if let Some(why) = entry.distrust_as_state_dir(&administrators) {
                return Err(ProtectError::Distrusted { dir: shown, why });
            }
            if entry.kind != Kind::Directory {
                return Err(ProtectError::NotADirectory(shown));
            }
            Progress::MovingAside(Uuid::new_v4(), entry.before(&administrators))
        }
    };
    StateDir::hold(shown, root)?.make_anew(progress).map(Some)
}

/// Whether [`protect`] has completed for `dir`, and nobody undid it.
pub fn is_protected(dir: &Path) -> bool {
    let look = || -> io::Result<bool> {
        let file = open_itself(&exact(&std::path::absolute(dir)?), Default::default())?;
        Ok(look_at(&file)?.is_closed_with(&state_dir_access())
            && Record::of(&file)?.read()? == Some(Progress::Complete))
    };
    look().unwrap_or(false)
}

/// Adds a line to a file of an administrator in `dir`, or makes the file. For
/// use where [`protect`] may have failed: it does not follow a link, and changes
/// no file that has another name elsewhere.
pub fn append_line(dir: &Path, name: &str, line: &str) -> io::Result<()> {
    let dir = exact(&std::path::absolute(dir)?);
    let of_administrators = |file: &File| -> io::Result<Kind> {
        let entry = look_at(file)?;
        if is_system_or_group(&entry.owner) {
            Ok(entry.kind)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    };
    if of_administrators(&open_itself(&dir, Default::default())?)? != Kind::Directory {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let path = dir.join(name);
    let mut file = match open(&path, FILE_APPEND_DATA) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => File::create_new(&path)?,
        file => file?,
    };
    if of_administrators(&file)? != (Kind::File { names: 1 }) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    writeln!(file, "{line}")
}

/// Removes what the registry says about `dir`.
#[cfg(any(test, feature = "test-util"))]
pub fn forget(dir: &Path) -> io::Result<()> {
    let record = Record::of(&open_itself(dir, Default::default())?)?;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey(PROTECTED_DIRECTORIES)?
        .0
        .delete_value(&record.0)
}

/// What the registry says about one directory, which it knows by its identity
/// and not by its path.
struct Record(String);

impl Record {
    fn of(dir: &File) -> io::Result<Self> {
        identity(dir).map(Self)
    }

    /// `None` if nothing is known about it.
    fn read(&self) -> io::Result<Option<Progress>> {
        let value = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(PROTECTED_DIRECTORIES)
            .and_then(|key| key.get_value::<String, _>(&self.0));
        match value {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            value => Ok(value?.parse().ok()),
        }
    }

    fn write(&self, progress: Progress) -> io::Result<()> {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .create_subkey(PROTECTED_DIRECTORIES)?
            .0
            .set_value(&self.0, &progress.to_string())
    }
}

/// Moves away a directory that nobody knows anything about, whatever it is and
/// whoever owns it, and makes a new one. An account that still has the old one
/// open has no way into the new one.
fn replace(shown: PathBuf, root: PathBuf) -> Result<MadeAnew, ProtectError> {
    let id = Uuid::new_v4();
    let beside = |path: &Path| {
        let mut beside = path.as_os_str().to_owned();
        beside.push(format!("-{id}"));
        PathBuf::from(beside)
    };
    rename_patiently(&root, &beside(&root)).map_err(ProtectError::in_use(&shown))?;
    if !create_closed(&root, &state_dir_access()).map_err(ProtectError::io(&shown))? {
        let error = io::ErrorKind::AlreadyExists.into();
        return Err(ProtectError::io(&shown)(error));
    }
    let state_dir = StateDir::hold(shown, root)?;
    let area = state_dir.make_area(id)?;
    let old = area.join("before").join("state-directory");
    let moved = rename_patiently(&beside(&state_dir.root), &state_dir.root.join(&old));
    let set_aside = match moved {
        Ok(()) => state_dir.shown.join(old),
        // It is not in the way there either.
        Err(_) => beside(&state_dir.shown),
    };
    state_dir.complete()?;
    Ok(MadeAnew {
        origin: Origin::Unknown,
        set_aside,
        not_used: Vec::new(),
    })
}

/// A state directory whose service does not run.
///
/// While it is made anew, ordinary accounts can no longer add to it, nor change
/// what a name in it leads to. They may still have directories open that they
/// put there before, and lead them elsewhere at any time. So nothing is changed
/// or moved through the path of an old directory: a file in one is opened, its
/// real path is checked, and only the open file is used.
struct StateDir {
    /// Its path as people know it.
    shown: PathBuf,
    /// Its path with a prefix that makes Windows take every name below as it is.
    /// Otherwise it opens the device for `nul`, and `name` for `name.`.
    root: PathBuf,
    /// Nobody can rename the directory while this is open.
    file: File,
}

impl StateDir {
    fn hold(shown: PathBuf, root: PathBuf) -> Result<Self, ProtectError> {
        let file = OpenOptions::new()
            .access_mode((FILE_GENERIC_READ | WRITE_DAC | WRITE_OWNER).0)
            // Fails if someone may still rename it.
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(&root)
            .map_err(ProtectError::in_use(&shown))?;
        Ok(Self { shown, root, file })
    }

    fn io(&self) -> impl FnOnce(io::Error) -> ProtectError + use<> {
        ProtectError::io(&self.shown)
    }

    fn record(&self, progress: Progress) -> Result<(), ProtectError> {
        Record::of(&self.file)
            .and_then(|record| record.write(progress))
            .map_err(self.io())
    }

    fn complete(&self) -> Result<(), ProtectError> {
        for name in CLIENT_DIRS {
            let wanted = access(Readers::Everyone, Kind::Directory);
            create_closed(&self.root.join(name), &wanted).map_err(self.io())?;
        }
        self.record(Progress::Complete)
    }

    fn make_anew(&self, progress: Progress) -> Result<MadeAnew, ProtectError> {
        let (id, before) = match progress {
            Progress::MovingAside(id, before) => {
                // First, because closing it hides what others could do before.
                self.record(progress)?;
                descriptor(&state_dir_access())
                    .and_then(|descriptor| descriptor.replace_all(&self.file))
                    .map_err(self.io())?;
                let area = self.make_area(id)?;
                if let Err(error) = self.move_aside(&area) {
                    // So that an earlier version can still run from it.
                    self.move_back(&area);
                    return Err(error);
                }
                self.record(Progress::BringingBack(id, before))?;
                (id, before)
            }
            Progress::BringingBack(id, before) => (id, before),
            Progress::Complete => unreachable!("there is nothing left to do"),
        };
        let area = Path::new(SET_ASIDE_DIR).join(id.to_string());
        let not_used = BringBack {
            state_dir: self,
            real_area: open_itself(&self.root.join(&area), Default::default())
                .and_then(|area| real_path(&area))
                .map_err(self.io())?,
            area: self.root.join(&area),
            before,
            administrators: administrators().map_err(self.io())?,
            not_used: Vec::new(),
        }
        .run()?;
        self.complete()?;
        Ok(MadeAnew {
            origin: Origin::EarlierVersion,
            set_aside: self.shown.join(area),
            not_used,
        })
    }

    /// Makes the directory that everything is moved to, unless an interrupted run
    /// did. Returns its path relative to the state directory.
    fn make_area(&self, id: Uuid) -> Result<PathBuf, ProtectError> {
        let relative = Path::new(SET_ASIDE_DIR).join(id.to_string());
        let make = || -> io::Result<bool> {
            let area = self.root.join(&relative);
            if !area.exists() {
                let all = self.root.join(SET_ASIDE_DIR);
                let closed = access(Readers::Administrators, Kind::Directory);
                if !create_closed(&all, &closed)? {
                    // Anyone may have made that one. It is moved with the rest.
                    rename_patiently(&all, &self.root.join(Uuid::new_v4().to_string()))?;
                    create_closed(&all, &closed)?;
                }
                std::fs::create_dir(&area)?;
            }
            for part in ["before", "programs"] {
                create_closed(
                    &area.join(part),
                    &access(Readers::Administrators, Kind::Directory),
                )?;
            }
            // While the state directory was empty, someone who had it open could
            // have led it elsewhere. From now on it is never empty.
            let real = real_path(&open_itself(&area, Default::default())?)?;
            Ok(real == real_path(&self.file)?.join(&relative))
        };
        if make().map_err(self.io())? {
            Ok(relative)
        } else {
            Err(ProtectError::Distrusted {
                dir: self.shown.clone(),
                why: Distrust::Link,
            })
        }
    }

    fn move_aside(&self, area: &Path) -> Result<(), ProtectError> {
        // A directory with a running program in it cannot be moved, but the
        // program can.
        let programs = self.root.join(area).join("programs");
        let mut running = PROGRAMS.map(|name| Path::new("bin").join(name)).to_vec();
        let own = self.own_program().map_err(self.io())?;
        running.extend(own.filter(|own| !running.iter().any(|path| is_same_name(path, own))));
        for relative in running {
            let path = self.root.join(&relative);
            let real = real_path(&self.file).map_err(self.io())?.join(&relative);
            let name = relative.file_name().expect("the path of a program");
            let moved = open(&path, DELETE).and_then(|file| {
                if is_same_name(&real_path(&file)?, &real) {
                    rename_open(&file, &programs.join(name))?;
                }
                Ok(())
            });
            match moved {
                Err(error)
                    if [io::ErrorKind::NotFound, io::ErrorKind::AlreadyExists]
                        .contains(&error.kind()) => {}
                moved => moved.map_err(ProtectError::in_use(&self.shown.join(&relative)))?,
            }
        }
        for name in names_in(&self.root).map_err(self.io())? {
            if name == SET_ASIDE_DIR {
                continue;
            }
            let to = self.root.join(area).join("before").join(&name);
            match rename_patiently(&self.root.join(&name), &to) {
                // Its owner moved it elsewhere.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                moved => moved.map_err(ProtectError::in_use(&self.shown.join(&name)))?,
            }
        }
        Ok(())
    }

    /// Undoes what [`Self::move_aside`] did, as far as that is possible.
    fn move_back(&self, area: &Path) {
        let area = self.root.join(area);
        let before = area.join("before");
        for name in names_in(&before).unwrap_or_default() {
            let _ = rename_patiently(&before.join(&name), &self.root.join(&name));
        }
        for name in PROGRAMS {
            let to = self.root.join("bin").join(name);
            let _ = rename_patiently(&area.join("programs").join(name), &to);
        }
    }

    /// The program that this process runs, if it is in here.
    fn own_program(&self) -> io::Result<Option<PathBuf>> {
        let program = open_itself(&std::env::current_exe()?, Default::default())?;
        let program = real_path(&program)?;
        let relative = program.strip_prefix(real_path(&self.file)?);
        Ok(relative.ok().map(Path::to_path_buf))
    }
}

/// Brings back what is needed of what was moved to `area`.
struct BringBack<'a> {
    state_dir: &'a StateDir,
    area: PathBuf,
    real_area: PathBuf,
    before: Before,
    administrators: Administrators,
    not_used: Vec<(PathBuf, Distrust)>,
}

impl BringBack<'_> {
    fn run(mut self) -> Result<Vec<(PathBuf, Distrust)>, ProtectError> {
        let before = Path::new("before");
        let names = names_in(&self.area.join(before)).map_err(self.state_dir.io())?;
        let mut waiting: Vec<PathBuf> = names.into_iter().map(PathBuf::from).collect();
        while let Some(relative) = waiting.pop() {
            let how = how_to_return(&relative);
            let from = before.join(&relative);
            if how != Return::MadeAgain && self.entry(&from, &relative, how)? {
                let names = names_in(&self.area.join(&from))
                    .map_err(ProtectError::in_use(&self.state_dir.shown.join(&relative)))?;
                waiting.extend(names.into_iter().map(|name| relative.join(name)));
            }
        }
        // Last, because an earlier version must not run with half of its state.
        self.directory(Path::new("bin"))?;
        for name in PROGRAMS {
            let relative = Path::new("bin").join(name);
            self.entry(
                &Path::new("programs").join(name),
                &relative,
                Return::MadeAgain,
            )?;
        }
        Ok(self.not_used)
    }

    /// Brings one entry back from `from` in the area to `relative` in the state
    /// directory. Returns whether it is a directory, which is then still empty.
    fn entry(&mut self, from: &Path, relative: &Path, how: Return) -> Result<bool, ProtectError> {
        let path = self.area.join(from);
        let opened = open_itself(&path, Default::default())
            .and_then(|file| Ok((look_at(&file)?, real_path(&file)?, file)));
        let (entry, real, file) = match opened {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                let why = Distrust::Unreadable(error.to_string());
                self.not_used.push((relative.into(), why));
                return Ok(false);
            }
            Ok(opened) => opened,
        };
        let distrust = if real == self.real_area.join(from) {
            entry.distrust(relative, self.before, &self.administrators)
        } else {
            Some(Distrust::Link)
        };
        if let Some(why) = distrust {
            self.not_used.push((relative.into(), why));
            return Ok(false);
        }
        if entry.kind == Kind::Directory {
            return self.directory(relative).map(|()| true);
        }
        let to = self.state_dir.root.join(relative);
        let bring_back = || -> io::Result<bool> {
            let wanted = descriptor(&access(readers(relative), entry.kind))?;
            if how == Return::Moved {
                let file = open_same(&path, &file, DELETE | WRITE_DAC | WRITE_OWNER)?;
                wanted.replace_all(&file)?;
                return rename_open(&file, &to).map(|()| true);
            }
            let file = open_same(&path, &file, FILE_GENERIC_READ | DELETE)?;
            // An interrupted run may have copied it.
            let unfinished = self.state_dir.root.join(Uuid::new_v4().to_string());
            let copied = to.exists() || copy(&file, &unfinished, &to, &wanted)?;
            // Others can read this one, and it may hold secrets. A program may
            // still run, so it cannot be deleted.
            if copied && how == Return::Copied {
                delete_open(&file)?;
            }
            Ok(copied)
        };
        let returned = bring_back();
        // It is needed, so without it the daemon must not start.
        if !returned.map_err(ProtectError::in_use(&self.state_dir.shown.join(relative)))? {
            self.not_used.push((relative.into(), Distrust::TooLarge));
        }
        Ok(false)
    }

    fn directory(&self, relative: &Path) -> Result<(), ProtectError> {
        let wanted = access(readers(relative), Kind::Directory);
        create_closed(&self.state_dir.root.join(relative), &wanted)
            .map(|_| ())
            .map_err(ProtectError::io(&self.state_dir.shown.join(relative)))
    }
}

/// Copies an open file to `to`, by way of `unfinished`. Returns `false` if it is
/// too large.
fn copy(
    from: &File,
    unfinished: &Path,
    to: &Path,
    descriptor: &SecurityDescriptor,
) -> io::Result<bool> {
    let meta = from.metadata()?;
    if meta.len() > MAX_COPIED {
        return Ok(false);
    }
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode((FILE_GENERIC_WRITE | WRITE_DAC | WRITE_OWNER).0)
        .open(unfinished)?;
    descriptor.replace_all(&copy)?;
    // Whoever has it open could still make it larger.
    io::copy(&mut io::Read::take(from, MAX_COPIED), &mut copy)?;
    copy.set_modified(meta.modified()?)?;
    copy.sync_all()?;
    drop(copy);
    std::fs::rename(unfinished, to)?;
    Ok(true)
}

/// Opens whatever has that name, a link included.
fn open(path: &Path, access: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    OpenOptions::new()
        .access_mode((FILE_READ_ATTRIBUTES | READ_CONTROL | access).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
}

/// Opens a file again with other rights. Fails if the path now leads to another.
fn open_same(path: &Path, file: &File, access: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    let again = open(path, access)?;
    if identity(&again)? == identity(file)? {
        Ok(again)
    } else {
        Err(io::Error::other("it was exchanged"))
    }
}

/// Renames within a disk. A virus scanner opens what is new for a moment, and a
/// directory cannot be moved while something in it is open.
fn rename_patiently(from: &Path, to: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let in_use = [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION].map(|error| Some(error.0 as i32));
    loop {
        match std::fs::rename(from, to) {
            Err(error) if in_use.contains(&error.raw_os_error()) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            renamed => return renamed,
        }
    }
}

/// Makes a directory with an access list. Returns whether it did: something else
/// may have that name.
fn create_closed(dir: &Path, grants: &[super::Grant]) -> io::Result<bool> {
    descriptor(grants)?.create_dir(dir)
}

fn descriptor(grants: &[super::Grant]) -> io::Result<SecurityDescriptor> {
    SecurityDescriptor::parse(&sddl(grants))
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

fn is_same_name(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b)
}

fn names_in(dir: &Path) -> io::Result<Vec<OsString>> {
    std::fs::read_dir(dir)?
        .map(|entry| Ok(entry?.file_name()))
        .collect()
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

    use super::super::{Entry, SYSTEM};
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

        /// One of the ordinary account, a link to the real one, and a file.
        fn foreign_state_directories(&self) -> [PathBuf; 3] {
            let parent = self.dir.path().join("ProgramData");
            let [planted, link, file] = ["planted", "link", "file"].map(|name| parent.join(name));
            self.user.act(|| {
                std::fs::create_dir(&planted).unwrap();
                std::fs::write(planted.join("tunnet.toml"), "planted").unwrap();
            });
            std::os::windows::fs::symlink_dir(&self.state_dir, &link).unwrap();
            std::fs::write(&file, "").unwrap();
            [planted, link, file]
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.state_dir.join(name)).ok()
        }

        /// Protects the directory as one of an earlier version. Returns what is not
        /// used of it, sorted, after a check that it was kept.
        fn protect(&self) -> Vec<String> {
            let made_anew = protect(&self.state_dir, Origin::EarlierVersion).unwrap();
            let Some(MadeAnew {
                set_aside,
                not_used,
                ..
            }) = made_anew
            else {
                return Vec::new();
            };
            assert!(set_aside.starts_with(self.state_dir.join(SET_ASIDE_DIR)));
            let mut all = Vec::new();
            for (entry, why) in not_used {
                assert!(!self.state_dir.join(&entry).exists(), "{entry:?}");
                let kept = ["before", "programs"].iter().any(|part| {
                    let name = entry.strip_prefix("bin").unwrap_or(&entry);
                    let kept = set_aside.join(part).join(name);
                    std::fs::symlink_metadata(kept).is_ok()
                });
                assert!(kept, "{entry:?} is not in {}", set_aside.display());
                all.push(format!("{}: {why:?}", entry.display()));
            }
            all.sort();
            all
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = forget(&self.state_dir);
        }
    }

    fn icacls(path: &Path, args: &[&str]) {
        let output = Command::new("icacls").arg(path).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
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
    const HEALTHY: [&str; 10] = [
        "state.json",
        "state.enc",
        "tunnet.toml",
        "known_hosts",
        "bin\\tunnet.exe",
        "blobs\\data\\one.data",
        "direct_authority\\6b8c5cfa.json",
        "docs\\docs.redb",
        "inbox\\photo.jpg",
        "posture.d\\check.ps1",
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
        let again = protect(&machine.state_dir, Origin::EarlierVersion);
        assert_eq!(again.unwrap(), None);
    }

    /// The first run gets no further than the file that is open.
    #[test]
    fn a_run_that_is_interrupted_loses_nothing() {
        let Some(machine) = Machine::new() else {
            return;
        };
        for name in HEALTHY {
            machine.write(name);
        }
        let open = machine.user.act(|| {
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(machine.state_dir.join("docs\\docs.redb"))
        });

        let failed = protect(&machine.state_dir, Origin::EarlierVersion);

        let in_use = matches!(failed, Err(ProtectError::InUse { .. }));
        assert!(in_use, "{failed:?}");
        assert_not_protected(&machine.state_dir);
        drop(open);
        assert_eq!(machine.protect(), [""; 0]);
        for name in HEALTHY {
            assert_eq!(machine.read(name).as_deref(), Some(name));
        }
    }

    /// What is copied is not left where everyone can still read it.
    #[test]
    fn no_secret_stays_behind() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.write("state.enc");

        let made_anew = protect(&machine.state_dir, Origin::EarlierVersion).unwrap();

        let left = made_anew.unwrap().set_aside.join("before");
        let left: Vec<_> = names_in(&left).unwrap();
        assert!(left.is_empty(), "{left:?}");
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
        // The daemon writes this when it starts.
        machine.write("ipc\\tunnetd.pipe");

        let names = || HEALTHY.into_iter().chain(["ipc\\tunnetd.pipe"]);
        let readable: Vec<_> = machine.user.act(|| {
            names()
                .filter(|name| machine.read(name).is_some())
                .collect()
        });

        assert_eq!(
            readable,
            [
                "known_hosts",
                "bin\\tunnet.exe",
                "inbox\\photo.jpg",
                "ipc\\tunnetd.pipe"
            ],
            "{}",
            describe(&machine.state_dir)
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
    fn what_an_ordinary_account_owns_is_not_used_at_any_depth() {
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
        assert!(![SYSTEM, ADMINISTRATORS].contains(&user.as_str()));

        let why = format!("BelongsTo(\"{user}\")");
        assert_eq!(
            machine.protect(),
            [
                format!("blobs: {why}"),
                format!("direct_authority\\planted.json: {why}"),
                format!("state.json: {why}"),
            ]
        );
        assert!(machine.read("direct_authority\\ours.json").is_some());
        assert!(machine.read("bin\\tunnetd.exe").is_some());
        for gone in ["bin\\version.dll", "set-aside\\trap"] {
            assert!(machine.read(gone).is_none(), "{gone}");
        }
        let area = entry(&machine.state_dir.join(SET_ASIDE_DIR));
        let closed = access(Readers::Administrators, Kind::Directory);
        assert!(area.is_closed_with(&closed), "{area:#x?}");
        assert_eq!(machine.protect(), [""; 0]);
    }

    #[test]
    fn links_and_second_names_are_not_used() {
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
    fn a_file_that_an_ordinary_account_could_change_elsewhere_is_not_used() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.move_in("state.json", "M");

        assert_eq!(machine.protect(), ["state.json: ChangeableByOthers"]);
    }

    /// Closing the directory does not hide what others could do before.
    #[test]
    fn such_a_file_is_not_used_after_a_start_that_failed_either() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.move_in("tunnet.toml", "M");
        let open = machine.user.act(|| {
            machine.write("planted");
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(machine.state_dir.join("planted"))
        });
        let failed = protect(&machine.state_dir, Origin::EarlierVersion);
        let in_use = matches!(failed, Err(ProtectError::InUse { .. }));
        assert!(in_use, "{failed:?}");
        drop(open);

        let not_used = machine.protect();

        assert_eq!(not_used.len(), 2, "{not_used:?}");
        assert_eq!(not_used[1], "tunnet.toml: ChangeableByOthers");
    }

    /// The daemon would run or load each of these as SYSTEM.
    #[test]
    fn a_program_with_a_forged_access_list_is_not_used() {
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

        assert_eq!(machine.protect(), [""; 0]);

        for name in ["bin\\netapi32.dll", "runtime", "update"] {
            assert!(!machine.state_dir.join(name).exists(), "{name}");
        }
        assert!(machine.read("bin\\tunnetd.exe").is_some());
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
        assert_eq!(machine.protect(), [""; 0]);
        for name in saved {
            assert!(machine.read(name).is_none(), "{name}");
        }

        for name in saved {
            machine.write(name);
        }
        assert_eq!(machine.protect(), [""; 0]);
        for name in saved {
            assert!(machine.read(name).is_some(), "{name}");
        }
    }

    /// Of an existing installation, because it may hold networks.
    #[test]
    fn a_state_directory_that_is_not_ours_is_refused_and_left_alone() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let before = entry(&machine.state_dir);

        for dir in machine.foreign_state_directories() {
            let was = entry(&dir);
            let refused = protect(&dir, Origin::EarlierVersion);
            assert!(refused.is_err(), "{refused:?} {}", describe(&dir));
            assert_not_protected(&dir);
            assert_eq!(entry(&dir), was);
        }
        assert_eq!(entry(&machine.state_dir), before);
    }

    #[test]
    fn whatever_is_where_a_new_state_directory_goes_is_moved_away() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.write("genuine");

        for dir in machine.foreign_state_directories() {
            let was = entry(&dir);
            let made_anew = protect(&dir, Origin::Unknown).unwrap().unwrap();

            assert_protected(&dir);
            assert_eq!(entry(&made_anew.set_aside).kind, was.kind);
            assert_eq!(entry(&made_anew.set_aside).owner, was.owner);
            let mut names = names_in(&dir).unwrap();
            names.sort();
            assert_eq!(names, ["bin", "ipc", SET_ASIDE_DIR]);
            assert_eq!(protect(&dir, Origin::Unknown).unwrap(), None);
            forget(&dir).unwrap();
        }
        assert_eq!(machine.read("genuine").as_deref(), Some("genuine"));
    }

    #[test]
    fn a_missing_state_directory_is_made_protected() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let missing = machine.dir.path().join("custom").join("tunnet");

        assert_eq!(protect(&missing, Origin::Unknown).unwrap(), None);

        assert_protected(&missing);
        forget(&missing).unwrap();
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
    fn an_entry_that_denies_access_is_not_used_either() {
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
    fn an_entry_with_an_unusual_access_list_is_not_used() {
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
    fn strange_names_are_not_used(strange: &[&str]) {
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

        let made_anew = protect(&machine.state_dir, Origin::EarlierVersion).unwrap();

        let not_used = made_anew.unwrap().not_used;
        let mut not_used: Vec<_> = not_used
            .iter()
            .map(|(entry, _)| entry.to_str().unwrap())
            .collect();
        not_used.sort();
        assert_eq!(not_used, strange);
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
    fn a_file_with_the_name_of_a_device_is_not_used() {
        strange_names_are_not_used(&["nul"]);
    }

    #[test]
    fn a_name_that_ends_with_a_dot_or_a_space_is_not_used() {
        strange_names_are_not_used(&["state.json ", "tunnet.toml."]);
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

        let refused = protect(&machine.state_dir, Origin::EarlierVersion);
        let refused = refused.unwrap_err().to_string();
        let command = refused.split('`').nth(1);
        let command = command.unwrap_or_else(|| panic!("no command in: {refused}"));
        let output = Command::new("cmd")
            .raw_arg(format!("/d /s /c \"{command}\""))
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");

        let moved = machine.protect();

        assert_eq!(moved, ["bin\\tunnetd.exe: ChangeableByOthers"]);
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

        let error = protect(&machine.state_dir, Origin::EarlierVersion).unwrap_err();

        assert!(matches!(error, ProtectError::InUse { .. }), "{error}");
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
            // Where it is now, nobody uses it.
            let _ = machine.user.act(|| turn_into_link(open, &elsewhere));
            let link = std::fs::symlink_metadata(dir).unwrap().is_symlink();
            assert!(!link, "{}", describe(dir));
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
            dirs.each_ref().map(|dir| {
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

        // The state directory is still the same one, the other is not.
        let created = open
            .each_ref()
            .map(|dir| machine.user.act(|| create_in(dir, "after")));
        assert_eq!(created[0], STATUS_ACCESS_DENIED);
        for dir in dirs {
            assert!(!dir.join("after").exists(), "{}", describe(&dir));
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

        protect(&machine.state_dir, Origin::EarlierVersion).unwrap();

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

        protect(&machine.state_dir, Origin::EarlierVersion).unwrap();

        let mut handle = forged.handle();
        machine
            .user
            .act(|| handle.write_all(b"# changed later\n"))
            .unwrap();
        let now = std::fs::read_to_string(&config).unwrap_or_default();
        assert!(!now.contains("changed later"), "{now}");
    }
    #[test]
    fn a_line_is_added_only_to_a_file_of_an_administrator() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let add = |name: &str| append_line(&machine.state_dir, name, "added");
        let elsewhere = machine.dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        std::os::windows::fs::symlink_file(&elsewhere, machine.state_dir.join("link")).unwrap();
        std::fs::hard_link(&elsewhere, machine.state_dir.join("second-name")).unwrap();
        machine.user.act(|| machine.write("planted"));

        for name in ["link", "second-name", "planted"] {
            let added = add(name);
            assert!(added.is_err(), "{name}");
        }
        for _ in 0..2 {
            add("service.log").unwrap();
        }

        assert_eq!(std::fs::read_to_string(elsewhere).unwrap(), "");
        assert_eq!(
            machine.read("service.log").as_deref(),
            Some("added\nadded\n")
        );
    }
}
