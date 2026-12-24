//! Unix incubator: drop privileges in a child of `tunnetd`, then exec.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::{LaunchRequest, SessionProcess, child_argv, sanitized_path};
use crate::ssh::account::LocalAccount;

/// Ctrl-D, which a terminal turns into the end of its input. Twice, because the
/// first only hands over a last line that has no end.
pub const END_OF_INPUT: [u8; 2] = [4, 4];

/// tokio kills it when it is dropped, and waits for it in the background.
pub type Shell = tokio::process::Child;

/// The daemon's only descriptor for its side of a terminal. The terminal hangs
/// up when this is dropped.
pub struct Terminal(AsyncFd<File>);

impl Terminal {
    fn new(master: File) -> anyhow::Result<Self> {
        let fd = master.as_raw_fd();
        // SAFETY: `fd` is open for as long as `master` is.
        let is_set = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
        };
        if !is_set {
            bail!("pty flags: {}", std::io::Error::last_os_error());
        }
        // SAFETY: a file keeps its descriptor until it is dropped, which only
        // `AsyncFd` can do.
        let master = unsafe { AsyncFd::register(master) };
        Ok(Self(master.context("watch pty")?))
    }

    /// `None` once the other side is closed.
    pub async fn read(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0; 16 * 1024];
        let read = |mut master: &File| master.read(&mut buf);
        match self.0.async_io(Interest::READABLE, read).await {
            Ok(read) if read > 0 => Some(buf[..read].to_vec()),
            _ => None,
        }
    }

    /// Waits for as long as nobody takes what was written before.
    pub async fn write(&self, data: Vec<u8>) {
        let mut left = &data[..];
        while !left.is_empty() {
            let write = |mut master: &File| master.write(left);
            match self.0.async_io(Interest::WRITABLE, write).await {
                Ok(written) => left = &left[written..],
                Err(_) => break,
            }
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        set_winsize(&self.0, cols, rows);
    }
}

/// This program again, which becomes the user before it does anything else.
fn session_child() -> anyhow::Result<Command> {
    let program = this_program().context("resolve tunnetd for a session")?;
    let mut cmd = Command::new(program);
    cmd.arg(child_argv());
    Ok(cmd)
}

/// Leads to the program that is running, even after an update has put another
/// file in its place. The path that Linux would name for it is gone then.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn this_program() -> std::io::Result<PathBuf> {
    Ok("/proc/self/exe".into())
}

/// The path that this program was started from. An update leaves a program there
/// at any time, though perhaps the new one.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn this_program() -> std::io::Result<PathBuf> {
    std::env::current_exe()
}

#[cfg(not(test))]
fn session_command(_: &LaunchRequest) -> anyhow::Result<Command> {
    session_child()
}

/// The shell alone: the test program is not `tunnetd`.
#[cfg(test)]
fn session_command(req: &LaunchRequest) -> anyhow::Result<Command> {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(req.command.as_deref().unwrap_or("read line"));
    Ok(cmd)
}

pub fn spawn_shell(req: &LaunchRequest) -> anyhow::Result<SessionProcess> {
    let (master, slave) = open_pty(req.width, req.height)?;
    let terminal = Terminal::new(master)?;
    let mut cmd = session_command(req)?;
    apply_shell_env(&mut cmd, req);
    let slave_in = slave.try_clone().context("clone pty slave")?;
    let slave_err = slave.try_clone().context("clone pty slave")?;
    cmd.stdin(Stdio::from(slave_in));
    cmd.stdout(Stdio::from(slave));
    cmd.stderr(Stdio::from(slave_err));
    let shell = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
        .context("spawn SSH session child")?;
    Ok(SessionProcess {
        terminal,
        _shell: shell,
    })
}

/// Caller-supplied variables go first so the internal handoff and identity
/// variables set afterwards always win.
fn apply_shell_env(cmd: &mut Command, req: &LaunchRequest) {
    cmd.env_clear();
    for (k, v) in &req.env_vars {
        cmd.env(k, v);
    }
    cmd.env("PATH", sanitized_path());
    cmd.env("TERM", &req.term);
    cmd.env("HOME", &req.account.home_dir);
    cmd.env("USER", &req.account.username);
    cmd.env("LOGNAME", &req.account.username);
    cmd.env("SHELL", &req.account.shell);
    cmd.env("TUNNET_SSH_UID", req.account.uid.to_string());
    cmd.env("TUNNET_SSH_GID", req.account.gid.to_string());
    cmd.env(
        "TUNNET_SSH_GROUPS",
        req.account
            .groups
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );
    cmd.env("TUNNET_SSH_USER", &req.account.username);
    cmd.env("TUNNET_SSH_HOME", &req.account.home_dir);
    cmd.env("TUNNET_SSH_SHELL", &req.account.shell);
    if let Some(command) = &req.command {
        cmd.env("TUNNET_SSH_EXEC", command);
    } else {
        cmd.env("TUNNET_SSH_LOGIN", "1");
    }
}

fn set_winsize(master: &impl AsRawFd, cols: u16, rows: u16) {
    let mut size = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &mut size);
    }
}

#[cfg(not(test))]
fn sftp_command() -> anyhow::Result<Command> {
    session_child()
}

/// Where a test program that serves SFTP finds what is its standard output
/// otherwise.
#[cfg(test)]
pub const SFTP_OUTPUT: std::os::fd::RawFd = 100;

/// The test program does the same in one of its tests. What it prints about
/// that test would disturb the client.
#[cfg(test)]
fn sftp_command() -> anyhow::Result<Command> {
    let null = File::options().write(true).open("/dev/null")?;
    let mut cmd = Command::new(this_program()?);
    let test = "ssh::session_child::tests::serves_sftp_for_another_test";
    cmd.args(["--exact", test, "--nocapture"]);
    let redirect = move || {
        // SAFETY: both only change descriptors of the new process.
        let is_done = unsafe {
            libc::dup2(libc::STDOUT_FILENO, SFTP_OUTPUT) >= 0
                && libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO) >= 0
        };
        if is_done {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    // SAFETY: it only makes calls that are allowed between fork and exec.
    unsafe { cmd.pre_exec(redirect) };
    Ok(cmd)
}

pub fn spawn_sftp(account: &LocalAccount) -> anyhow::Result<tokio::process::Child> {
    let mut cmd = tokio::process::Command::from(sftp_command()?);
    cmd.env_clear();
    cmd.env("PATH", sanitized_path());
    cmd.env("HOME", &account.home_dir);
    cmd.env("USER", &account.username);
    cmd.env("LOGNAME", &account.username);
    cmd.env("SHELL", &account.shell);
    cmd.env("TUNNET_SSH_UID", account.uid.to_string());
    cmd.env("TUNNET_SSH_GID", account.gid.to_string());
    cmd.env(
        "TUNNET_SSH_GROUPS",
        account
            .groups
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );
    cmd.env("TUNNET_SSH_USER", &account.username);
    cmd.env("TUNNET_SSH_HOME", &account.home_dir);
    cmd.env("TUNNET_SSH_SHELL", &account.shell);
    cmd.env("TUNNET_SSH_SFTP", "1");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    cmd.kill_on_drop(true);
    cmd.spawn().context("spawn SFTP session child")
}

fn open_pty(cols: u16, rows: u16) -> anyhow::Result<(File, File)> {
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        bail!("posix_openpt failed: {}", std::io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0
        || unsafe { libc::unlockpt(master.as_raw_fd()) } != 0
    {
        bail!(
            "grantpt/unlockpt failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut name = vec![0u8; 128];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if unsafe { libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr().cast(), name.len()) } != 0
        {
            bail!("ptsname_r failed: {}", std::io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let ptr = unsafe { libc::ptsname(master.as_raw_fd()) };
        if ptr.is_null() {
            bail!("ptsname failed: {}", std::io::Error::last_os_error());
        }
        let cstr = unsafe { std::ffi::CStr::from_ptr(ptr) };
        let bytes = cstr.to_bytes_with_nul();
        name[..bytes.len()].copy_from_slice(bytes);
    }
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    let path = std::ffi::CString::new(&name[..end]).context("pty name")?;
    let slave_fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_fd < 0 {
        bail!("open pty slave failed: {}", std::io::Error::last_os_error());
    }
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    set_winsize(&master, cols, rows);
    let master = File::from(master);
    Ok((master, slave))
}

pub fn drop_privileges(uid: u32, gid: u32, groups: &[u32]) -> anyhow::Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 && euid != uid {
        bail!("cannot switch to uid {uid} from unprivileged euid {euid}");
    }
    let mut gids: Vec<libc::gid_t> = groups.to_vec();
    if !gids.contains(&gid) {
        gids.insert(0, gid);
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        gids.retain(|g| *g != gid);
        gids.insert(0, gid);
        if gids.len() > 16 {
            gids.truncate(16);
        }
    }
    if unsafe { libc::setgroups(gids.len() as _, gids.as_ptr()) } != 0 && euid == 0 {
        bail!("setgroups failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::setgid(gid) } != 0 {
        bail!("setgid({gid}) failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::setuid(uid) } != 0 {
        bail!("setuid({uid}) failed: {}", std::io::Error::last_os_error());
    }
    let got_uid = unsafe { libc::geteuid() };
    let got_gid = unsafe { libc::getegid() };
    if got_uid != uid || got_gid != gid {
        bail!("privilege drop verification failed (uid {got_uid} gid {got_gid}, want {uid}/{gid})");
    }
    Ok(())
}

pub fn become_session() -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    let tiocsctty = libc::c_ulong::from(libc::TIOCSCTTY);
    #[cfg(not(target_os = "macos"))]
    let tiocsctty = libc::TIOCSCTTY;
    unsafe {
        libc::setsid();
        libc::ioctl(0, tiocsctty, 0);
    }
    Ok(())
}

pub fn exec_shell(
    login: bool,
    command: Option<&str>,
    shell: &std::path::Path,
) -> anyhow::Result<()> {
    let mut cmd = Command::new(shell);
    if let Some(command) = command {
        cmd.arg("-c");
        cmd.arg(command);
    } else if login {
        cmd.arg("-l");
    }
    let err = cmd.exec();
    Err(err).context("exec shell")
}

#[cfg(test)]
mod tests {
    use super::{Terminal, apply_shell_env, drop_privileges, open_pty, session_child, spawn_sftp};
    use crate::ssh::account::LocalAccount;
    use crate::ssh::exec::LaunchRequest;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::os::fd::AsRawFd;
    use std::process::Command;

    fn request(env_vars: Vec<(String, String)>, command: Option<String>) -> LaunchRequest {
        LaunchRequest {
            account: LocalAccount {
                username: "alice".into(),
                home_dir: "/home/alice".into(),
                shell: "/bin/bash".into(),
                uid: 1000,
                gid: 1000,
                groups: vec![1000, 27],
            },
            term: "xterm-256color".into(),
            width: 80,
            height: 24,
            env_vars,
            command,
        }
    }

    fn envs(cmd: &Command) -> HashMap<&OsStr, Option<&OsStr>> {
        cmd.get_envs().collect()
    }

    /// Set in a copy of this program that may replace its own file.
    const IS_COPY: &str = "TUNNET_TEST_IS_COPY";

    /// The daemon may run on for long: it may not be a service, or its restart
    /// may be refused, which brings the old version back as another file.
    #[tokio::test]
    async fn sessions_start_after_an_update_has_replaced_the_program() {
        let program = std::env::current_exe().unwrap();
        if std::env::var_os(IS_COPY).is_none() {
            let dir = tempfile::tempdir().unwrap();
            let copy = dir.path().join("tunnetd");
            std::fs::copy(program, &copy).unwrap();
            let (_, module) = module_path!().split_once("::").unwrap();
            let test = "sessions_start_after_an_update_has_replaced_the_program";
            let test = format!("{module}::{test}");
            let mut run = Command::new(copy);
            run.args(["--exact", &test, "--nocapture"]).env(IS_COPY, "");
            let run = run.output().unwrap();
            let output = [run.stdout, run.stderr].concat();
            let output = String::from_utf8_lossy(&output);
            assert!(run.status.success(), "{output}");
            assert!(output.contains("1 passed"), "{output}");
            return;
        }
        let update = program.with_extension("new");
        std::fs::copy(&program, &update).unwrap();
        std::fs::rename(update, program).unwrap();

        let sftp = spawn_sftp(&request(Vec::new(), None).account);
        let shell = session_child().unwrap().arg("--list").output();

        sftp.expect("SFTP starts");
        shell.expect("a shell starts");
    }

    #[test]
    fn same_user_drop_is_idempotent() {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        drop_privileges(uid, gid, &[gid]).unwrap();
        assert_eq!(unsafe { libc::geteuid() }, uid);
        assert_eq!(unsafe { libc::getegid() }, gid);
    }

    #[test]
    fn caller_env_cannot_shadow_handoff_or_identity_vars() {
        let hostile = [
            "TUNNET_SSH_UID",
            "TUNNET_SSH_GID",
            "TUNNET_SSH_GROUPS",
            "TUNNET_SSH_USER",
            "TUNNET_SSH_HOME",
            "TUNNET_SSH_SHELL",
            "TUNNET_SSH_EXEC",
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "TERM",
        ]
        .iter()
        .map(|k| (k.to_string(), "evil".to_string()))
        .chain([("LANG".to_string(), "C.UTF-8".to_string())])
        .collect();
        let mut cmd = Command::new("true");
        apply_shell_env(&mut cmd, &request(hostile, Some("id".into())));
        let env = envs(&cmd);
        let get = |k: &str| env.get(OsStr::new(k)).copied().flatten();
        assert_eq!(get("TUNNET_SSH_UID"), Some(OsStr::new("1000")));
        assert_eq!(get("TUNNET_SSH_GID"), Some(OsStr::new("1000")));
        assert_eq!(get("TUNNET_SSH_GROUPS"), Some(OsStr::new("1000,27")));
        assert_eq!(get("TUNNET_SSH_USER"), Some(OsStr::new("alice")));
        assert_eq!(get("TUNNET_SSH_HOME"), Some(OsStr::new("/home/alice")));
        assert_eq!(get("TUNNET_SSH_SHELL"), Some(OsStr::new("/bin/bash")));
        assert_eq!(get("TUNNET_SSH_EXEC"), Some(OsStr::new("id")));
        assert_eq!(get("PATH"), Some(OsStr::new(super::sanitized_path())));
        assert_eq!(get("HOME"), Some(OsStr::new("/home/alice")));
        assert_eq!(get("USER"), Some(OsStr::new("alice")));
        assert_eq!(get("LOGNAME"), Some(OsStr::new("alice")));
        assert_eq!(get("SHELL"), Some(OsStr::new("/bin/bash")));
        assert_eq!(get("TERM"), Some(OsStr::new("xterm-256color")));
        assert_eq!(get("LANG"), Some(OsStr::new("C.UTF-8")));
        assert!(!env.contains_key(OsStr::new("TUNNET_SSH_LOGIN")));
    }

    #[test]
    fn login_shell_sets_login_marker() {
        let mut cmd = Command::new("true");
        apply_shell_env(&mut cmd, &request(Vec::new(), None));
        let env = envs(&cmd);
        assert_eq!(
            env.get(OsStr::new("TUNNET_SSH_LOGIN")).copied().flatten(),
            Some(OsStr::new("1"))
        );
        assert!(!env.contains_key(OsStr::new("TUNNET_SSH_EXEC")));
    }

    fn winsize(fd: &impl AsRawFd) -> (u16, u16) {
        let mut size = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
        assert_eq!(rc, 0, "TIOCGWINSZ: {}", std::io::Error::last_os_error());
        (size.ws_col, size.ws_row)
    }

    /// It would keep its own terminal from hanging up, and could read others'.
    #[test]
    fn a_child_gets_no_open_terminal_but_its_stdio() {
        let (master, slave) = open_pty(80, 24).unwrap();
        for end in [master.as_raw_fd(), slave.as_raw_fd()] {
            let is_open = format!("test -e /dev/fd/{end}");
            let child = Command::new("/bin/sh").arg("-c").arg(is_open).status();
            assert!(!child.unwrap().success(), "the child has {end}");
        }
    }

    #[tokio::test]
    async fn a_resize_reaches_the_shell() {
        let (master, slave) = open_pty(80, 24).unwrap();
        assert_eq!(winsize(&slave), (80, 24));

        let terminal = Terminal::new(master).unwrap();
        terminal.resize(132, 43);

        assert_eq!(winsize(&slave), (132, 43));
    }
}
