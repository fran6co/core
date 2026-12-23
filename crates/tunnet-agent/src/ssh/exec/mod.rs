//! Platform session launch after authorization.

use super::account::LocalAccount;

pub struct LaunchRequest {
    pub account: LocalAccount,
    pub term: String,
    pub width: u16,
    pub height: u16,
    pub env_vars: Vec<(String, String)>,
    pub command: Option<String>,
}

/// A shell and its terminal. Dropping them waits for nothing.
///
/// The terminal goes first: a shell that this daemon may not kill still learns
/// that its terminal is gone.
pub struct SessionProcess {
    pub terminal: Terminal,
    /// Killed when dropped.
    pub _shell: Shell,
}

#[cfg(unix)]
pub(crate) mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::{END_OF_INPUT, Shell, Terminal, spawn_sftp, spawn_shell};

#[cfg(windows)]
pub use windows::{END_OF_INPUT, Shell, Terminal, spawn_sftp, spawn_shell};

pub fn child_argv() -> &'static str {
    "__ssh-session"
}

#[cfg(unix)]
pub fn sanitized_path() -> &'static str {
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
}

#[cfg(windows)]
pub fn sanitized_path() -> &'static str {
    r"C:\Windows\System32;C:\Windows"
}
