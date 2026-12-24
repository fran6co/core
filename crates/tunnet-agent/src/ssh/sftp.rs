//! SFTP subsystem: filesystem access as the authorized OS account.
//!
//! This handler must only run after the process has already assumed the
//! destination user's identity.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, FileTimes, Metadata, OpenOptions, Permissions, ReadDir};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown, fchown, symlink,
};
use std::path::{Path, PathBuf};

use russh_sftp::protocol::{
    Attrs, Data, File as SftpFile, FileAttributes, Handle, Name, OpenFlags, Packet, Status,
    StatusCode, Version,
};
use russh_sftp::server::{Handler, StatusReply};

pub struct SftpSession {
    username: String,
    uid: u32,
    next_handle: u64,
    files: HashMap<String, File>,
    dirs: HashMap<String, DirState>,
}

struct DirState {
    entries: ReadDir,
    /// The directory itself, until `.` and `..` are listed.
    links: Option<String>,
}

/// Replaces what is at the new path.
const POSIX_RENAME: &str = "posix-rename@openssh.com";
const POSIX_RENAME_VERSION: &str = "1";

#[derive(serde::Deserialize)]
struct PosixRename {
    from: String,
    to: String,
}

/// The longest that the library takes.
pub const MAX_REQUEST: u32 = 256 * 1024;
/// Files and directories together.
const MAX_HANDLES: usize = 200;
/// How much one request reads. OpenSSH has the same limit, and clients take no
/// answer above 256 KiB.
const MAX_READ: u32 = (256 - 1) * 1024;
/// How many names one answer lists.
const MAX_NAMES: usize = 64;

/// A file or directory that a client wants to change.
enum Target<'a> {
    Path(&'a Path),
    File(&'a File),
}

impl Target<'_> {
    /// Applies everything in `attrs`, up to the first that fails.
    fn change(&self, attrs: &FileAttributes) -> io::Result<()> {
        if let Some(size) = attrs.size {
            match self {
                Self::Path(path) => OpenOptions::new().write(true).open(path)?.set_len(size),
                Self::File(file) => file.set_len(size),
            }?;
        }
        if let Some(mode) = attrs.permissions {
            let mode = Permissions::from_mode(mode & 0o7777);
            match self {
                Self::Path(path) => fs::set_permissions(path, mode),
                Self::File(file) => file.set_permissions(mode),
            }?;
        }
        if let (Ok(accessed), Ok(modified)) = (attrs.accessed(), attrs.modified()) {
            let times = FileTimes::new().set_accessed(accessed);
            match self {
                Self::Path(path) => set_times(path, attrs),
                Self::File(file) => file.set_times(times.set_modified(modified)),
            }?;
        }
        if attrs.uid.is_some() || attrs.gid.is_some() {
            match self {
                Self::Path(path) => chown(path, attrs.uid, attrs.gid),
                Self::File(file) => fchown(file, attrs.uid, attrs.gid),
            }?;
        }
        Ok(())
    }
}

/// The standard library can only do this for an open file, and not everybody who
/// may do it may open the file.
fn set_times(path: &Path, attrs: &FileAttributes) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let times = [attrs.atime, attrs.mtime].map(|seconds| libc::timespec {
        tv_sec: seconds.unwrap_or_default() as libc::time_t,
        tv_nsec: 0,
    });
    // SAFETY: both pointers are valid for the call, and there are two times.
    let result = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unlike when it is dropped, this tells whether the content could be stored:
/// a network file system may find out only now.
fn close(file: File) -> io::Result<()> {
    // SAFETY: nothing else has the descriptor any more.
    if unsafe { libc::close(file.into_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// What a client is told about an operation that failed.
fn refusal(error: io::Error) -> StatusReply {
    let code = match error.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    };
    code.with_message(error.to_string())
}

fn no_such_handle() -> StatusReply {
    StatusCode::Failure.with_message("no such handle")
}

/// Names are taken as they are. Only an empty one stands for the directory that
/// relative ones start from.
///
/// The library puts U+FFFD in place of what is not UTF-8, which makes it the
/// name of another file. So a name that really has one is refused as well.
fn local(path: &str) -> Result<&Path, StatusReply> {
    if path.contains(char::REPLACEMENT_CHARACTER) {
        return Err(StatusCode::Failure.with_message("the name is not UTF-8"));
    }
    Ok(Path::new(if path.is_empty() { "." } else { path }))
}

/// The answer that is only `path`.
fn answer_path(id: u32, path: PathBuf) -> Result<Name, StatusReply> {
    let Ok(path) = path.into_os_string().into_string() else {
        return Err(StatusCode::Failure.with_message("the path is not UTF-8"));
    };
    let files = vec![SftpFile::dummy(path)];
    Ok(Name { id, files })
}

fn attributes(metadata: &Metadata) -> FileAttributes {
    // The library would make a regular file of a device, and panic at a time that
    // is too far away.
    let time = |seconds: i64| Some(seconds.clamp(0, u32::MAX.into()) as u32);
    FileAttributes {
        size: Some(metadata.len()),
        uid: Some(metadata.uid()),
        gid: Some(metadata.gid()),
        permissions: Some(metadata.mode()),
        atime: time(metadata.atime()),
        mtime: time(metadata.mtime()),
        user: None,
        group: None,
    }
}

/// Fails if there is something at `to`.
fn rename_to_new(from: &Path, to: &Path) -> io::Result<()> {
    if from.symlink_metadata()?.is_file() {
        // Unlike a rename, this never replaces anything.
        match fs::hard_link(from, to) {
            Ok(()) => {
                return fs::remove_file(from).inspect_err(|_| {
                    let _ = fs::remove_file(to);
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Err(error),
            // Not every file system has links, and not every file may get one.
            Err(_) => {}
        }
    }
    match to.symlink_metadata() {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(from, to),
        Err(error) => Err(error),
    }
}

/// The last part of `path` need not exist.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let error = match path.canonicalize() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => error,
        resolved => return resolved,
    };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(error);
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(parent.canonicalize()?.join(name))
}

impl SftpSession {
    /// Resolves relative paths against the current directory.
    pub fn new(username: String) -> Self {
        Self {
            username,
            // SAFETY: it always succeeds.
            uid: unsafe { libc::geteuid() },
            next_handle: 1,
            files: HashMap::new(),
            dirs: HashMap::new(),
        }
    }

    fn new_handle(&mut self, prefix: &str) -> Result<String, StatusReply> {
        if self.files.len() + self.dirs.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("too many open handles"));
        }
        let id = self.next_handle;
        self.next_handle += 1;
        Ok(format!("{prefix}{id}"))
    }

    fn ok(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        }
    }

    fn open_options(flags: OpenFlags, attrs: &FileAttributes) -> OpenOptions {
        let mut opts = OpenOptions::new();
        // Only a new file gets it, less the umask.
        opts.mode(attrs.permissions.unwrap_or(0o666) & 0o777);
        if flags.contains(OpenFlags::READ) {
            opts.read(true);
        }
        if flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::APPEND) {
            opts.write(true);
        }
        if flags.contains(OpenFlags::APPEND) {
            opts.append(true);
        }
        // The standard library refuses some combinations that OpenSSH takes.
        let mut others = 0;
        for (flag, of_the_system) in [
            (OpenFlags::CREATE, libc::O_CREAT),
            (OpenFlags::EXCLUDE, libc::O_EXCL),
            (OpenFlags::TRUNCATE, libc::O_TRUNC),
        ] {
            if flags.contains(flag) {
                others |= of_the_system;
            }
        }
        opts.custom_flags(others);
        // Opening with neither read nor write is invalid for std; default to read.
        if !flags.contains(OpenFlags::READ)
            && !flags.contains(OpenFlags::WRITE)
            && !flags.contains(OpenFlags::APPEND)
        {
            opts.read(true);
        }
        opts
    }
}

impl Handler for SftpSession {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut version = Version::new();
        version
            .extensions
            .insert(POSIX_RENAME.into(), POSIX_RENAME_VERSION.into());
        Ok(version)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let handle = self.new_handle("f")?;
        let file = Self::open_options(pflags, &attrs).open(local(&filename)?);
        self.files.insert(handle.clone(), file.map_err(refusal)?);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        if let Some(file) = self.files.remove(&handle) {
            close(file).map_err(refusal)?;
        } else if self.dirs.remove(&handle).is_none() {
            return Err(no_such_handle());
        }
        Ok(Self::ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let mut file = self.files.get(&handle).ok_or_else(no_such_handle)?;
        let mut data = vec![0; len.min(MAX_READ) as usize];
        file.seek(SeekFrom::Start(offset)).map_err(refusal)?;
        let read = file.read(&mut data).map_err(refusal)?;
        if read == 0 {
            return Err(StatusCode::Eof.into());
        }
        data.truncate(read);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let mut file = self.files.get(&handle).ok_or_else(no_such_handle)?;
        file.seek(SeekFrom::Start(offset)).map_err(refusal)?;
        file.write_all(&data).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let metadata = fs::symlink_metadata(local(&path)?).map_err(refusal)?;
        let attrs = attributes(&metadata);
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let file = self.files.get(&handle).ok_or_else(no_such_handle)?;
        let attrs = attributes(&file.metadata().map_err(refusal)?);
        Ok(Attrs { id, attrs })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let target = Target::Path(local(&path)?);
        target.change(&attrs).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let file = self.files.get(&handle).ok_or_else(no_such_handle)?;
        Target::File(file).change(&attrs).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let handle = self.new_handle("d")?;
        let dir = DirState {
            entries: fs::read_dir(local(&path)?).map_err(refusal)?,
            links: Some(path),
        };
        self.dirs.insert(handle.clone(), dir);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let dir = self.dirs.get_mut(&handle).ok_or_else(no_such_handle)?;
        let mut files = Vec::new();
        let mut add = |name: String, metadata: io::Result<Metadata>| {
            // It may be gone already.
            let mut attrs = metadata.map_or_else(|_| FileAttributes::empty(), |m| attributes(&m));
            if attrs.uid == Some(self.uid) {
                attrs.user = Some(self.username.clone());
            }
            files.push(SftpFile::new(name, attrs));
        };
        if let Some(path) = dir.links.take() {
            for name in [".", ".."] {
                add(name.into(), fs::symlink_metadata(local(&path)?.join(name)));
            }
        }
        for entry in dir.entries.by_ref().take(MAX_NAMES) {
            let entry = entry.map_err(refusal)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            add(name, entry.metadata());
        }
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        fs::remove_file(local(&filename)?).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mut builder = fs::DirBuilder::new();
        // Less the umask.
        builder.mode(attrs.permissions.unwrap_or(0o777) & 0o777);
        builder.create(local(&path)?).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        fs::remove_dir(local(&path)?).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        answer_path(id, resolve(local(&path)?).map_err(refusal)?)
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let attrs = attributes(&fs::metadata(local(&path)?).map_err(refusal)?);
        Ok(Attrs { id, attrs })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        rename_to_new(local(&oldpath)?, local(&newpath)?).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        answer_path(id, fs::read_link(local(&path)?).map_err(refusal)?)
    }

    /// OpenSSH and those who follow it send the target first, against the draft
    /// of the protocol, whose order the library has.
    async fn symlink(
        &mut self,
        id: u32,
        target: String,
        link: String,
    ) -> Result<Status, Self::Error> {
        local(&target)?;
        symlink(target, local(&link)?).map_err(refusal)?;
        Ok(Self::ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request != POSIX_RENAME {
            return Err(self.unimplemented());
        }
        let paths = russh_sftp::de::from_bytes::<PosixRename>(&mut data.into());
        let PosixRename { from, to } = paths.map_err(|_| StatusCode::BadMessage)?;
        fs::rename(local(&from)?, local(&to)?).map_err(refusal)?;
        Ok(Self::ok(id).into())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;

    /// From now on, `close` fails for `file` on this thread, as on a network
    /// file system that only then finds out that a quota is exceeded.
    fn exceed_quota_at_close(file: &File) {
        let load = |offset| {
            let absolute = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
            // SAFETY: this and those below only build a value.
            unsafe { libc::BPF_STMT(absolute, offset) }
        };
        let is_equal = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        let answer =
            |answer| unsafe { libc::BPF_STMT((libc::BPF_RET | libc::BPF_K) as u16, answer) };
        let mut filter = [
            // The number of the call, and then the low half of its argument.
            load(0),
            unsafe { libc::BPF_JUMP(is_equal, libc::SYS_close as u32, 0, 3) },
            load(16),
            unsafe { libc::BPF_JUMP(is_equal, file.as_raw_fd() as u32, 0, 1) },
            answer(libc::SECCOMP_RET_ERRNO | libc::EDQUOT as u32),
            answer(libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        let filter_mode = libc::SECCOMP_MODE_FILTER;
        // SAFETY: `program` and what it points to outlive the calls.
        let failed = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_SECCOMP, filter_mode, &program) != 0
        };
        assert!(!failed, "{}", io::Error::last_os_error());
    }

    #[tokio::test]
    async fn an_error_of_the_close_is_answered() {
        let mut session = SftpSession::new("alice".into());
        let file = tempfile::tempfile().unwrap();
        exceed_quota_at_close(&file);
        session.files.insert("f1".into(), file);

        let closed = session.close(1, "f1".into()).await;

        let refused = closed.unwrap_err();
        assert_eq!(refused.status_code, StatusCode::Failure);
        assert!(refused.error_message.unwrap().contains("uota"));
        assert!(session.files.is_empty());
    }
}
