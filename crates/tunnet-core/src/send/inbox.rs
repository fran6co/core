//! Which directory received files are written to.

use std::fs::File;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;

use crate::state::StatePaths;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::create_private_dir;

/// Whether this process has rights that ordinary accounts lack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessRights {
    /// root on Unix; SYSTEM or an elevated administrator on Windows.
    Privileged,
    Ordinary,
}

impl ProcessRights {
    pub fn current() -> Self {
        #[cfg(unix)]
        // SAFETY: geteuid has no preconditions and cannot fail.
        let privileged = unsafe { libc::geteuid() } == 0;
        #[cfg(windows)]
        let privileged = windows::process_is_elevated().unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot tell whether this process is elevated; assuming it is");
            true
        });
        if privileged {
            Self::Privileged
        } else {
            Self::Ordinary
        }
    }
}

/// Which directories a privileged process accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboxRules {
    /// Those that ordinary accounts can neither write to nor replace.
    Unix,
    /// Only the default inbox.
    Windows,
}

impl InboxRules {
    const LOCAL: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };
}

/// Why a directory cannot be the inbox.
#[derive(Debug, thiserror::Error)]
pub enum InboxError {
    #[error("{} is not an absolute path", .0.display())]
    Relative(PathBuf),
    #[error("on Windows, a privileged daemon only uses the default inbox, {}", .0.display())]
    NotTheDefault(PathBuf),
    #[error("{} is owned by uid {owner}, not root", path.display())]
    NotOwnedByRoot { path: PathBuf, owner: u32 },
    #[error("{} is not owned by SYSTEM or Administrators", .0.display())]
    NotOwnedByAdministrators(PathBuf),
    #[error("{} is writable by group or others", .0.display())]
    WritableByOthers(PathBuf),
    #[error("{} is a link", .0.display())]
    Link(PathBuf),
    #[error("{} now leads to {}", path.display(), target.display())]
    LeadsElsewhere { path: PathBuf, target: PathBuf },
    #[error("{} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error("{} goes through too many links", .0.display())]
    TooManyLinks(PathBuf),
    #[error("{}: {error}", path.display())]
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
}

impl InboxError {
    fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.to_path_buf();
        |error| Self::Io { path, error }
    }
}

/// Decides where this process writes received files.
#[derive(Debug, Clone)]
pub struct InboxPolicy {
    rights: ProcessRights,
    rules: InboxRules,
    default: PathBuf,
    /// The directory that `default` led to when it was first accepted.
    #[cfg(unix)]
    default_target: OnceLock<PathBuf>,
    #[cfg(unix)]
    look: unix::Look,
}

impl InboxPolicy {
    pub fn new(rights: ProcessRights, paths: &StatePaths) -> Self {
        let default = match rights {
            ProcessRights::Privileged => {
                let inbox = paths.inbox_dir();
                std::path::absolute(&inbox).unwrap_or(inbox)
            }
            ProcessRights::Ordinary => home_inbox(),
        };
        Self {
            rights,
            rules: InboxRules::LOCAL,
            default,
            #[cfg(unix)]
            default_target: OnceLock::new(),
            #[cfg(unix)]
            look: unix::look,
        }
    }

    pub fn default_inbox(&self) -> &Path {
        &self.default
    }

    /// The setting to keep for a chosen inbox: `None` for the default one, and
    /// otherwise, in a privileged process, the path that was checked.
    pub(super) fn choose(&self, inbox: PathBuf) -> Result<Option<PathBuf>, InboxError> {
        let chosen = Some(inbox).filter(|inbox| *inbox != self.default);
        let checked = match &chosen {
            Some(inbox) => self.prepare(Some(inbox)).map(Some),
            None => self.prepare_again(None).map(|_| None),
        };
        match self.rights {
            ProcessRights::Privileged => checked,
            ProcessRights::Ordinary => Ok(chosen),
        }
    }

    /// Like [`Self::prepare`], for the inbox in force. A privileged process only
    /// accepts the very directory it accepted before, not where it leads now.
    pub(super) fn prepare_again(&self, inbox: Option<&Path>) -> Result<PathBuf, InboxError> {
        #[cfg(unix)]
        if self.rights == ProcessRights::Privileged {
            self.check_rules(inbox)?;
            let accepted = inbox.or(self.default_target.get().map(PathBuf::as_path));
            if let Some(accepted) = accepted {
                return unix::prepare_accepted(accepted, self.look);
            }
        }
        let target = self.prepare(inbox)?;
        #[cfg(unix)]
        if inbox.is_none() {
            let _ = self.default_target.set(target.clone());
        }
        Ok(target)
    }

    fn check_rules(&self, inbox: Option<&Path>) -> Result<(), InboxError> {
        if self.rules == InboxRules::Windows && inbox.is_some() {
            return Err(InboxError::NotTheDefault(self.default.clone()));
        }
        Ok(())
    }

    /// Creates `inbox`, or the default one, if it is missing, and returns the
    /// path to write to. In a privileged process that path contains no link,
    /// and only an administrator can change what it leads to.
    fn prepare(&self, inbox: Option<&Path>) -> Result<PathBuf, InboxError> {
        if self.rights == ProcessRights::Ordinary {
            let inbox = inbox.unwrap_or(&self.default);
            std::fs::create_dir_all(inbox).map_err(InboxError::io(inbox))?;
            return Ok(inbox.to_path_buf());
        }
        self.check_rules(inbox)?;
        #[cfg(unix)]
        return match inbox {
            Some(inbox) => unix::prepare(inbox, self.look),
            None => unix::prepare_default(&self.default, self.look),
        };
        #[cfg(windows)]
        windows::prepare_default(&self.default)
    }

    /// Creates a directory for received files. Fails if anything has the name.
    /// If this process is privileged, only administrators can write to it.
    pub(super) fn create_dir(&self, dir: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        if self.rights == ProcessRights::Privileged {
            return unix::create_dir(dir);
        }
        // On Windows it inherits the access list of the inbox.
        std::fs::create_dir(dir)
    }

    /// Like [`Self::create_dir`], for a file.
    pub(super) fn create_file(&self, file: &Path) -> std::io::Result<File> {
        #[cfg(unix)]
        if self.rights == ProcessRights::Privileged {
            return unix::create_file(file);
        }
        File::create_new(file)
    }

    /// Reads owners and modes through `look`, so that a test can pass for root.
    #[cfg(all(test, unix))]
    pub(super) fn with_look(self, look: unix::Look) -> Self {
        Self { look, ..self }
    }

    #[cfg(all(test, unix))]
    pub(super) fn with_windows_rules(self) -> Self {
        Self {
            rules: InboxRules::Windows,
            ..self
        }
    }
}

fn home_inbox() -> PathBuf {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home).join("Tunnet").join("inbox");
    }
    PathBuf::from("./Tunnet/inbox")
}

#[cfg(all(test, unix))]
pub(super) use unix::look_as_root;

#[cfg(test)]
mod tests;
