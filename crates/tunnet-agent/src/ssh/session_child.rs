//! Privileged-drop child of `tunnetd` (`tunnetd __ssh-session`).
//!
//! The multithreaded agent execs this process instead of forking, then this
//! process becomes the destination user and execs the shell or SFTP handler.

use tokio_util::sync::{CancellationToken, DropGuard};

pub fn maybe_run() -> bool {
    let mut args = std::env::args();
    let _exe = args.next();
    match args.next().as_deref() {
        Some("__ssh-session") => {
            if let Err(error) = run() {
                eprintln!("tunnet ssh-session: {error:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        _ => false,
    }
}

fn run() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        run_unix()
    }
    #[cfg(windows)]
    {
        run_windows()
    }
    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!("SSH session child is not supported on this platform")
    }
}

#[cfg(unix)]
fn run_unix() -> anyhow::Result<()> {
    use super::exec::unix::{become_session, drop_privileges, exec_shell};

    let uid: u32 = env_parse("TUNNET_SSH_UID")?;
    let gid: u32 = env_parse("TUNNET_SSH_GID")?;
    let groups = std::env::var("TUNNET_SSH_GROUPS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>())
        .collect::<Result<Vec<_>, _>>()?;
    let home =
        std::path::PathBuf::from(std::env::var("TUNNET_SSH_HOME").unwrap_or_else(|_| "/".into()));
    let shell = std::path::PathBuf::from(
        std::env::var("TUNNET_SSH_SHELL").unwrap_or_else(|_| "/bin/sh".into()),
    );
    let sftp = std::env::var_os("TUNNET_SSH_SFTP").is_some();
    let login = std::env::var_os("TUNNET_SSH_LOGIN").is_some();
    let command = std::env::var("TUNNET_SSH_EXEC").ok();
    let user = std::env::var("TUNNET_SSH_USER").unwrap_or_else(|_| "user".into());
    clear_handoff_env();

    if !sftp {
        become_session()?;
    }
    drop_privileges(uid, gid, &groups)?;
    if std::env::set_current_dir(&home).is_err() {
        let _ = std::env::set_current_dir("/");
        // SAFETY: this process is the dedicated SSH session child; no other
        // threads exist yet and the environment is owned by this process.
        unsafe {
            std::env::set_var("HOME", "/");
        }
    }
    if sftp {
        return run_sftp(user, home);
    }
    exec_shell(login, command.as_deref(), &shell)
}

#[cfg(unix)]
const HANDOFF_PREFIX: &str = "TUNNET_SSH_";

#[cfg(unix)]
fn is_handoff_var(key: &std::ffi::OsStr) -> bool {
    key.as_encoded_bytes()
        .starts_with(HANDOFF_PREFIX.as_bytes())
}

/// Keeps the parent-to-child handoff variables out of the user's shell.
#[cfg(unix)]
fn clear_handoff_env() {
    let keys: Vec<_> = std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| is_handoff_var(k))
        .collect();
    for key in keys {
        // SAFETY: this process is the dedicated SSH session child; no other
        // threads exist yet and the environment is owned by this process.
        unsafe {
            std::env::remove_var(key);
        }
    }
}

#[cfg(windows)]
fn run_windows() -> anyhow::Result<()> {
    if std::env::var_os("TUNNET_SSH_SFTP").is_some() {
        let home = std::env::var("TUNNET_SSH_HOME").unwrap_or_else(|_| "/".into());
        let user = std::env::var("TUNNET_SSH_USER").unwrap_or_else(|_| "user".into());
        return run_sftp(user, home.into());
    }
    anyhow::bail!(
        "Windows interactive sessions are launched with CreateProcessAsUser, not this child"
    )
}

fn run_sftp(user: String, home: std::path::PathBuf) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let ended = CancellationToken::new();
        let stream = StdioDuplex {
            reader: tokio::io::stdin(),
            writer: tokio::io::stdout(),
            _end: ended.clone().drop_guard(),
        };
        let handler = super::sftp::SftpSession::for_account(user, home)?;
        // Only starts a task, which drops the stream at the end of its input.
        russh_sftp::server::run(stream, handler).await;
        ended.cancelled().await;
        Ok(())
    })
}

struct StdioDuplex {
    reader: tokio::io::Stdin,
    writer: tokio::io::Stdout,
    _end: DropGuard,
}

impl tokio::io::AsyncRead for StdioDuplex {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StdioDuplex {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

#[cfg(unix)]
fn env_parse<T: std::str::FromStr>(key: &str) -> anyhow::Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let value = std::env::var(key)?;
    Ok(value.parse()?)
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsStr;

    use super::is_handoff_var;
    use crate::ssh::exec::unix::SFTP_OUTPUT;

    /// Does nothing unless a server in another test started it.
    #[test]
    fn serves_sftp_for_another_test() {
        if std::env::var_os("TUNNET_SSH_SFTP").is_none() {
            return;
        }
        // SAFETY: the server has opened it for this process.
        unsafe {
            assert!(libc::dup2(SFTP_OUTPUT, libc::STDOUT_FILENO) >= 0);
            libc::close(SFTP_OUTPUT);
        }
        super::run_unix().unwrap();
        std::process::exit(0);
    }

    #[test]
    fn handoff_vars_are_recognized() {
        for key in [
            "TUNNET_SSH_UID",
            "TUNNET_SSH_GID",
            "TUNNET_SSH_GROUPS",
            "TUNNET_SSH_USER",
            "TUNNET_SSH_HOME",
            "TUNNET_SSH_SHELL",
            "TUNNET_SSH_EXEC",
            "TUNNET_SSH_LOGIN",
            "TUNNET_SSH_SFTP",
        ] {
            assert!(is_handoff_var(OsStr::new(key)), "{key}");
        }
    }

    #[test]
    fn user_vars_are_kept() {
        for key in [
            "HOME",
            "PATH",
            "LANG",
            "TUNNET",
            "TUNNET_SSH",
            "MY_TUNNET_SSH_X",
        ] {
            assert!(!is_handoff_var(OsStr::new(key)), "{key}");
        }
    }
}
