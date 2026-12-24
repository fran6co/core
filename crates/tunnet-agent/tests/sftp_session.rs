//! The process that the daemon starts for an SFTP session.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rstest::rstest;
use russh_sftp::client::error::Error;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::extensions::HardlinkExtension;
use russh_sftp::protocol::{
    Extended, FileAttributes, Lstat, MkDir, Open, OpenDir, OpenFlags, Packet, ReadLink, RealPath,
    Remove, Rename, RmDir, SetStat, Stat, StatusCode, Symlink,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Longer than anything below should take, so that only a hang ends it.
const PATIENCE: Duration = Duration::from_secs(30);
const USER: &str = "alice";

/// The process, in a home of its own and with the usual umask.
struct Session {
    home: tempfile::TempDir,
    child: Child,
}

impl Session {
    fn start() -> Self {
        let home = tempfile::tempdir().unwrap();
        // SAFETY: these always succeed.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut command = Command::new(env!("CARGO_BIN_EXE_tunnetd"));
        command
            .arg("__ssh-session")
            .env_clear()
            .env("TUNNET_SSH_UID", uid.to_string())
            .env("TUNNET_SSH_GID", gid.to_string())
            .env("TUNNET_SSH_USER", USER)
            .env("TUNNET_SSH_HOME", home.path())
            .env("TUNNET_SSH_SFTP", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let set_umask = || {
            // SAFETY: it has no preconditions.
            unsafe { libc::umask(0o022) };
            Ok(())
        };
        // SAFETY: the call is allowed between fork and exec.
        unsafe { command.pre_exec(set_umask) };
        let child = command.spawn().unwrap();
        Self { home, child }
    }

    fn stream(&mut self) -> tokio::io::Join<ChildStdout, ChildStdin> {
        let (stdin, stdout) = (self.child.stdin.take(), self.child.stdout.take());
        tokio::io::join(stdout.unwrap(), stdin.unwrap())
    }

    /// A client that sends each request as it is told to.
    async fn client(&mut self) -> RawSftpSession {
        let client = RawSftpSession::new(self.stream());
        client.set_timeout(PATIENCE.as_secs());
        client.init().await.unwrap();
        client
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn write(&self, name: &str, content: &str, mode: u32) {
        std::fs::write(self.path(name), content).unwrap();
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(self.path(name), mode).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    fn names(&self) -> Vec<String> {
        let entries = std::fs::read_dir(self.home.path()).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }
}

fn mode_of(path: &Path) -> u32 {
    path.symlink_metadata().unwrap().mode() & 0o7777
}

fn with_mode(mode: u32) -> FileAttributes {
    FileAttributes {
        permissions: Some(mode),
        ..FileAttributes::empty()
    }
}

fn refusal<T: std::fmt::Debug>(answer: Result<T, Error>) -> StatusCode {
    match answer.unwrap_err() {
        Error::Status(status) => status.status_code,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn it_serves_files_until_its_client_is_done() {
    let mut session = Session::start();
    let stream = session.stream();
    let content: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();

    let transfer = async {
        let client = SftpSession::new(stream).await.unwrap();
        let mut file = client.create("file").await.unwrap();
        file.write_all(&content).await.unwrap();
        file.shutdown().await.unwrap();
        let mut file = client.open("file").await.unwrap();
        let mut read = Vec::new();
        file.read_to_end(&mut read).await.unwrap();
        file.shutdown().await.unwrap();
        client.close().await.unwrap();
        (read, session.child.wait().await.unwrap())
    };
    let transfer = tokio::time::timeout(PATIENCE, transfer).await;
    let (read, status) = transfer.expect("it answers, and ends");

    assert!(read == content, "read {} bytes", read.len());
    assert!(std::fs::read(session.path("file")).unwrap() == content);
    assert!(status.success(), "{status}");
}

/// The first is what the `mkdir` of OpenSSH's sftp sends.
#[rstest]
#[case::for_everyone(Some(0o040777), 0o755)]
#[case::for_the_owner(Some(0o700), 0o700)]
#[case::unspecified(None, 0o755)]
#[tokio::test]
async fn a_new_directory_gets_the_mode_that_the_umask_allows(
    #[case] asked: Option<u32>,
    #[case] given: u32,
) {
    let mut session = Session::start();
    let client = session.client().await;
    let attrs = asked.map(with_mode).unwrap_or_default();

    client.mkdir("new", attrs).await.unwrap();

    assert_eq!(mode_of(&session.path("new")), given);
}

#[rstest]
#[case::for_everyone(Some(0o100666), 0o644)]
#[case::for_the_owner(Some(0o600), 0o600)]
#[case::unspecified(None, 0o644)]
#[tokio::test]
async fn a_new_file_gets_the_mode_that_the_umask_allows(
    #[case] asked: Option<u32>,
    #[case] given: u32,
) {
    let mut session = Session::start();
    let client = session.client().await;
    let attrs = asked.map(with_mode).unwrap_or_default();
    let flags = OpenFlags::WRITE | OpenFlags::CREATE;

    client.open("new", flags, attrs).await.unwrap();

    assert_eq!(mode_of(&session.path("new")), given);
}

#[tokio::test]
async fn what_exists_keeps_its_mode_until_a_client_changes_it() {
    let mut session = Session::start();
    session.write("private", "old", 0o600);
    let client = session.client().await;
    let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;

    let opened = client.open("private", flags, with_mode(0o644)).await;
    let handle = opened.unwrap().handle;
    assert_eq!(mode_of(&session.path("private")), 0o600);

    client.setstat("private", with_mode(0o666)).await.unwrap();
    assert_eq!(mode_of(&session.path("private")), 0o666);
    client.fsetstat(handle, with_mode(0o640)).await.unwrap();
    assert_eq!(mode_of(&session.path("private")), 0o640);
}

/// Like scp of OpenSSH 9, which opens without truncating and sets the size last.
#[tokio::test]
async fn a_shorter_file_replaces_a_longer_one() {
    let mut session = Session::start();
    session.write("file", "a long file", 0o644);
    let client = session.client().await;
    let size = |size| FileAttributes {
        size: Some(size),
        ..FileAttributes::empty()
    };

    let flags = OpenFlags::WRITE | OpenFlags::CREATE;
    let opened = client.open("file", flags, with_mode(0o644)).await;
    let handle = opened.unwrap().handle;
    client.write(&handle, 0, b"short".to_vec()).await.unwrap();
    client.fsetstat(&handle, size(5)).await.unwrap();
    client.close(handle).await.unwrap();
    assert_eq!(session.read("file"), "short");

    client.setstat("file", size(2)).await.unwrap();
    assert_eq!(session.read("file"), "sh");
}

#[tokio::test]
async fn times_are_applied() {
    let mut session = Session::start();
    session.write("file", "", 0o400);
    std::fs::create_dir(session.path("directory")).unwrap();
    let client = session.client().await;
    let times = |atime, mtime| FileAttributes {
        atime: Some(atime),
        mtime: Some(mtime),
        ..FileAttributes::empty()
    };
    let read = |name: &str| {
        let metadata = std::fs::metadata(session.path(name)).unwrap();
        (metadata.atime(), metadata.mtime())
    };

    for name in ["file", "directory"] {
        client.setstat(name, times(1_000, 2_000)).await.unwrap();
        assert_eq!(read(name), (1_000, 2_000), "{name}");
    }
    let opened = client.open("file", OpenFlags::READ, FileAttributes::empty());
    let handle = opened.await.unwrap().handle;
    client.fsetstat(handle, times(3_000, 4_000)).await.unwrap();
    assert_eq!(read("file"), (3_000, 4_000));
}

#[tokio::test]
async fn names_are_taken_as_they_are() {
    let mut session = Session::start();
    session.write("notes", "", 0o600);
    session.write("notes ", "", 0o600);
    let client = session.client().await;
    let create = OpenFlags::WRITE | OpenFlags::CREATE;

    client.remove("notes ").await.unwrap();
    client.mkdir("~", FileAttributes::empty()).await.unwrap();
    let opened = client.open("~/file", create, FileAttributes::empty());
    opened.await.unwrap();

    assert_eq!(session.names(), ["notes", "~"]);
    assert!(session.path("~/file").exists());
}

#[rstest]
#[case::a_file("file")]
#[case::a_directory("directory")]
#[tokio::test]
async fn a_rename_replaces_nothing(#[case] from: &str) {
    let mut session = Session::start();
    session.write("file", "moved", 0o600);
    std::fs::create_dir(session.path("directory")).unwrap();
    session.write("other file", "kept", 0o600);
    std::fs::create_dir(session.path("other directory")).unwrap();
    std::os::unix::fs::symlink("nowhere", session.path("link")).unwrap();
    let before = session.names();
    let client = session.client().await;

    for to in ["other file", "other directory", "link"] {
        let renamed = client.rename(from, to).await;
        assert_eq!(refusal(renamed), StatusCode::Failure, "{to}");
    }
    assert_eq!(session.names(), before);
    assert_eq!(session.read("other file"), "kept");

    client.rename(from, "new").await.unwrap();
    assert!(!session.path(from).exists());
    assert!(session.path("new").exists());
}

/// OpenSSH's sftp uses it for `rename` if the server has it.
#[tokio::test]
async fn a_posix_rename_replaces() {
    let mut session = Session::start();
    session.write("file", "moved", 0o600);
    session.write("other", "replaced", 0o600);
    let client = RawSftpSession::new(session.stream());
    let version = client.init().await.unwrap();
    let extension = "posix-rename@openssh.com";
    assert_eq!(version.extensions[extension], "1");

    // It has the same two paths.
    let paths = HardlinkExtension {
        oldpath: "file".into(),
        newpath: "other".into(),
    };
    let answer = client.extended(extension, paths.try_into().unwrap()).await;

    let answer = answer.unwrap();
    assert!(
        matches!(&answer, Packet::Status(status) if status.status_code == StatusCode::Ok),
        "{answer:?}"
    );
    assert_eq!(session.names(), ["other"]);
    assert_eq!(session.read("other"), "moved");
}

/// OpenSSH sends the target first, against the draft of the protocol.
#[tokio::test]
async fn a_link_is_made_and_read_as_openssh_does() {
    let mut session = Session::start();
    let client = session.client().await;

    client.symlink("./target", "link").await.unwrap();

    let target = std::fs::read_link(session.path("link")).unwrap();
    assert_eq!(target, Path::new("./target"));
    let read = client.readlink("link").await.unwrap();
    assert_eq!(read.files[0].filename, "./target");
}

#[tokio::test]
async fn one_request_reads_only_what_fits_in_an_answer() {
    let mut session = Session::start();
    session.write("file", &"x".repeat(1 << 20), 0o600);
    let client = session.client().await;
    let opened = client.open("file", OpenFlags::READ, FileAttributes::empty());
    let handle = opened.await.unwrap().handle;

    let read = client.read(&handle, 0, u32::MAX).await;

    let read = read.unwrap().data.len();
    assert!((1 << 15..1 << 18).contains(&read), "{read}");
}

#[tokio::test]
async fn a_client_can_hold_only_so_many_handles() {
    let mut session = Session::start();
    let client = session.client().await;
    let mut handles = Vec::new();
    let refused = loop {
        match client.opendir(".").await {
            Ok(opened) => handles.push(opened.handle),
            refused => break refused,
        }
        // At the end, a directory needs no file handle of the system any more.
        while client.readdir(handles.last().unwrap()).await.is_ok() {}
        assert!(handles.len() < 1000, "there is no limit");
    };

    assert_eq!(refusal(refused), StatusCode::Failure);
    client.close(handles.pop().unwrap()).await.unwrap();
    client.opendir(".").await.unwrap();
}

#[tokio::test]
async fn a_handle_that_is_not_open_cannot_be_closed() {
    let mut session = Session::start();
    let client = session.client().await;
    let handle = client.opendir(".").await.unwrap().handle;

    client.close(&handle).await.unwrap();

    assert_eq!(refusal(client.close(&handle).await), StatusCode::Failure);
}

/// Its content must not be taken for requests, because a client may only have
/// passed on what is in a file.
#[tokio::test]
async fn a_request_that_is_too_long_ends_the_session() {
    let mut session = Session::start();
    let mut stream = session.stream();
    let mkdir = Packet::MkDir(MkDir {
        id: 1,
        path: "hidden".into(),
        attrs: FileAttributes::empty(),
    });
    let hidden = bytes::Bytes::try_from(mkdir).unwrap();
    let mut request = (1u32 << 24).to_be_bytes().to_vec();
    request.extend_from_slice(&hidden);

    stream.write_all(&request).await.unwrap();

    // It would end with its input as well, so that stays open.
    let mut answer = Vec::new();
    let ended = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut answer)).await;
    ended.expect("it goes on").unwrap();
    assert!(session.names().is_empty());
}

#[tokio::test]
async fn what_it_does_not_know_is_refused() {
    let mut session = Session::start();
    let client = session.client().await;

    let answer = client.extended("nothing@example.com", vec![]).await;

    let answer = answer.unwrap();
    assert!(
        matches!(&answer, Packet::Status(status) if status.status_code == StatusCode::OpUnsupported),
        "{answer:?}"
    );
}

#[tokio::test]
async fn a_path_is_resolved_only_if_its_directory_exists() {
    let mut session = Session::start();
    let client = session.client().await;
    let home = session.home.path().canonicalize().unwrap();

    for (path, resolved) in [(".", home.clone()), ("new", home.join("new"))] {
        let answer = client.realpath(path).await.unwrap();
        assert_eq!(Path::new(&answer.files[0].filename), resolved);
    }
    for path in ["missing/new", "missing/.."] {
        let answer = client.realpath(path).await;
        assert_eq!(refusal(answer), StatusCode::NoSuchFile, "{path}");
    }
}

#[tokio::test]
async fn a_list_holds_everything_and_says_whose_it_is() {
    let mut session = Session::start();
    for number in 0..150 {
        session.write(&format!("file {number}"), "", 0o600);
    }
    let expected = session.names();
    let client = session.client().await;
    let list = async |path: &str| {
        let handle = client.opendir(path).await.unwrap().handle;
        let mut files = Vec::new();
        loop {
            match client.readdir(&handle).await {
                Ok(answer) => files.extend(answer.files),
                end => break assert_eq!(refusal(end), StatusCode::Eof),
            }
        }
        files.retain(|file| file.filename != "." && file.filename != "..");
        files
    };

    let own = list(".").await;
    let mut names: Vec<_> = own.iter().map(|file| file.filename.clone()).collect();
    names.sort();
    assert_eq!(names, expected);
    // SAFETY: it always succeeds.
    let uid = unsafe { libc::getuid() };
    for file in own.into_iter().chain(list("/").await) {
        let owner = file.longname.split_whitespace().nth(2).unwrap();
        let expected = match file.attrs.uid.unwrap() {
            owner if owner == uid => USER.to_string(),
            owner => owner.to_string(),
        };
        assert_eq!(owner, expected, "{}", file.longname);
    }
}

#[tokio::test]
async fn a_device_is_not_taken_for_a_link() {
    let mut session = Session::start();
    let client = session.client().await;

    let device = client.lstat("/dev/null").await.unwrap();

    let expected = std::fs::symlink_metadata("/dev/null").unwrap().mode();
    assert_eq!(device.attrs.permissions, Some(expected));
}

/// The library puts U+FFFD where a name is not UTF-8, which is another name.
#[tokio::test]
async fn a_name_that_cannot_be_read_reaches_no_other_file() {
    let mut session = Session::start();
    session.write("\u{fffd}", "kept", 0o600);
    session.write("other", "kept", 0o600);
    let mut stream = session.stream();
    let (id, attrs) = (7, FileAttributes::empty);
    // Sent with a byte in its place that no UTF-8 has.
    let bad = || "%".to_string();
    let good = |name: &str| name.to_string();
    let rename = |oldpath, newpath| {
        Packet::Rename(Rename {
            id,
            oldpath,
            newpath,
        })
    };
    let symlink = |targetpath, linkpath| {
        // The library has the two the other way round.
        Packet::Symlink(Symlink {
            id,
            linkpath: targetpath,
            targetpath: linkpath,
        })
    };
    let posix_rename = |oldpath, newpath| {
        let paths = HardlinkExtension { oldpath, newpath };
        Packet::Extended(Extended {
            id,
            request: "posix-rename@openssh.com".into(),
            data: paths.try_into().unwrap(),
        })
    };
    let requests = [
        Packet::Open(Open {
            id,
            filename: bad(),
            pflags: OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            attrs: attrs(),
        }),
        Packet::SetStat(SetStat {
            id,
            path: bad(),
            attrs: with_mode(0o777),
        }),
        Packet::Remove(Remove {
            id,
            filename: bad(),
        }),
        Packet::MkDir(MkDir {
            id,
            path: "%new".into(),
            attrs: attrs(),
        }),
        Packet::RmDir(RmDir { id, path: bad() }),
        Packet::OpenDir(OpenDir { id, path: bad() }),
        Packet::Stat(Stat { id, path: bad() }),
        Packet::Lstat(Lstat { id, path: bad() }),
        Packet::RealPath(RealPath { id, path: bad() }),
        Packet::ReadLink(ReadLink { id, path: bad() }),
        rename(bad(), good("new")),
        rename(good("other"), "%new".into()),
        symlink(bad(), good("new")),
        symlink(good("other"), "%new".into()),
        posix_rename(bad(), good("new")),
        posix_rename(good("other"), bad()),
    ];

    for request in requests {
        let name = format!("{request:?}");
        let mut bytes = bytes::Bytes::try_from(request).unwrap().to_vec();
        for byte in bytes.iter_mut().skip(9).filter(|byte| **byte == b'%') {
            *byte = 0xe4;
        }
        stream.write_all(&bytes).await.unwrap();
        let length = stream.read_u32().await.unwrap();
        let mut answer = vec![0; length as usize];
        stream.read_exact(&mut answer).await.unwrap();
        let answer = Packet::try_from(&mut answer.into()).unwrap();
        assert!(
            matches!(&answer, Packet::Status(status)
                if status.id == id && status.status_code == StatusCode::Failure),
            "{name}: {answer:?}"
        );
    }
    assert_eq!(session.names(), ["other", "\u{fffd}"]);
    assert_eq!(session.read("other"), "kept");
    assert_eq!(session.read("\u{fffd}"), "kept");
    assert_eq!(mode_of(&session.path("\u{fffd}")), 0o600);
}

/// macOS has no such names.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_path_that_cannot_be_told_is_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let mut session = Session::start();
    let target = Path::new(OsStr::from_bytes(b"\xe4"));
    std::fs::create_dir(session.home.path().join(target)).unwrap();
    std::os::unix::fs::symlink(target, session.path("link")).unwrap();
    let client = session.client().await;

    let read = client.readlink("link").await;
    assert_eq!(refusal(read), StatusCode::Failure);
    let resolved = client.realpath("link").await;
    assert_eq!(refusal(resolved), StatusCode::Failure);
}

#[tokio::test]
async fn a_client_can_append_to_an_emptied_file() {
    let mut session = Session::start();
    session.write("file", "a long file", 0o600);
    let client = session.client().await;
    let flags = OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE;

    let opened = client.open("file", flags, FileAttributes::empty()).await;
    let handle = opened.unwrap().handle;
    for part in ["one ", "two"] {
        client.write(&handle, 0, part.into()).await.unwrap();
    }

    assert_eq!(session.read("file"), "one two");
}

#[tokio::test]
async fn a_client_can_create_a_file_that_it_only_reads() {
    let mut session = Session::start();
    let client = session.client().await;
    let flags = OpenFlags::READ | OpenFlags::CREATE;

    client.open("new", flags, with_mode(0o600)).await.unwrap();
    assert_eq!(mode_of(&session.path("new")), 0o600);

    let again = client.open("new", flags | OpenFlags::EXCLUDE, with_mode(0o600));
    assert_eq!(refusal(again.await), StatusCode::Failure);
}

/// Anyone can leave such a file in a shared directory. Few file systems keep a
/// time like this, but Linux always has one that does.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_extreme_time_is_answered() {
    let mut session = Session::start();
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let client = session.client().await;
    for (name, seconds, answered) in [("late", 1 << 60, u32::MAX), ("early", -(1 << 60), 0)] {
        let path = dir.path().join(name);
        std::fs::write(&path, "").unwrap();
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        let time = libc::timespec {
            tv_sec: seconds,
            tv_nsec: 0,
        };
        let times = [time, time];
        // SAFETY: both pointers are valid for the call.
        let set = unsafe { libc::utimensat(0, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(set, 0);
        assert_eq!(path.metadata().unwrap().mtime(), seconds);

        let attrs = client.stat(path.to_str().unwrap()).await.unwrap().attrs;

        assert_eq!((attrs.atime, attrs.mtime), (Some(answered), Some(answered)));
    }
    let list = client.opendir(dir.path().to_str().unwrap()).await.unwrap();
    client.readdir(list.handle).await.unwrap();
}

/// Its input stays open, so that alone must not keep the process.
#[tokio::test]
async fn it_ends_when_nobody_takes_its_answers() {
    let mut session = Session::start();
    let mut requests = session.child.stdin.take().unwrap();
    drop(session.child.stdout.take());
    let request = Packet::Stat(Stat {
        id: 1,
        path: ".".into(),
    });

    let request = bytes::Bytes::try_from(request).unwrap();
    requests.write_all(&request).await.unwrap();

    let ended = tokio::time::timeout(PATIENCE, session.child.wait()).await;
    let status = ended.expect("it goes on").unwrap();
    assert!(!status.success());
}
