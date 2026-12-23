//! Exchanging the installed programs for another version, one step at a time.
//!
//! The daemon can be stopped between any two steps.

use std::path::{Path, PathBuf};

use anyhow::Result;
use tunnet_core::StatePaths;

use crate::auto_update::{PendingUpdate, write_pending};
use crate::update_host::UpdateHost;

#[cfg(windows)]
pub(crate) const PROGRAMS: [&str; 2] = ["tunnet.exe", "tunnetd.exe"];
#[cfg(not(windows))]
pub(crate) const PROGRAMS: [&str; 2] = ["tunnet", "tunnetd"];

/// One change to the files of an installation.
pub(crate) enum Step {
    /// Makes room for saving the installed programs.
    ClearPrevious,
    SavePrevious(&'static str),
    RecordPending(PendingUpdate),
    Install {
        program: &'static str,
        from: PathBuf,
    },
    Restore(&'static str),
    ForgetPending,
    DropPrevious,
}

impl Step {
    pub(crate) fn run(&self, host: &UpdateHost) -> Result<()> {
        let previous = host.paths.update_previous_dir();
        match self {
            Self::ClearPrevious => {
                if previous.exists() {
                    std::fs::remove_dir_all(&previous)?;
                }
                std::fs::create_dir_all(&previous)?;
            }
            Self::SavePrevious(program) => {
                let installed = host.install_dir.join(program);
                if installed.is_file() {
                    std::fs::copy(&installed, previous.join(program))?;
                }
            }
            Self::RecordPending(pending) => write_pending(&host.paths, pending)?,
            Self::Install { program, from } => {
                replace_program(from, &host.install_dir.join(program))?;
            }
            Self::Restore(program) => {
                let saved = previous.join(program);
                if saved.is_file() {
                    replace_program(&saved, &host.install_dir.join(program))?;
                }
            }
            Self::ForgetPending => forget_pending(&host.paths)?,
            Self::DropPrevious => drop_previous(&host.paths),
        }
        Ok(())
    }
}

/// Steps that put the programs in `payload` in place.
pub(crate) fn activation(payload: &Path, pending: PendingUpdate) -> Vec<Step> {
    let mut steps = vec![Step::ClearPrevious];
    steps.extend(PROGRAMS.map(Step::SavePrevious));
    steps.extend(PROGRAMS.map(|program| Step::Install {
        program,
        from: payload.join(program),
    }));
    steps.push(Step::RecordPending(pending));
    steps
}

/// Steps that put the saved programs back.
pub(crate) fn restoration() -> Vec<Step> {
    let mut steps = Vec::from(PROGRAMS.map(Step::Restore));
    steps.extend([Step::DropPrevious, Step::ForgetPending]);
    steps
}

/// Installs `payload` and restarts the service into it, or leaves the previous
/// version installed.
pub(crate) fn activate(host: &UpdateHost, payload: &Path, pending: PendingUpdate) -> Result<()> {
    let activated = activation(payload, pending)
        .iter()
        .try_for_each(|step| step.run(host))
        .and_then(|()| host.restart_service());
    if let Err(error) = activated {
        for step in restoration() {
            let _ = step.run(host);
        }
        // The update worker stopped the service before it called this.
        #[cfg(windows)]
        let _ = host.restart_service();
        return Err(
            error.context("Core activation failed; restored the previous installation unit")
        );
    }
    Ok(())
}

pub(crate) fn forget_pending(paths: &StatePaths) -> Result<()> {
    let pending = paths.update_pending_file();
    if pending.exists() {
        std::fs::remove_file(&pending)?;
    }
    Ok(())
}

pub(crate) fn drop_previous(paths: &StatePaths) {
    let previous = paths.update_previous_dir();
    if previous.exists()
        && let Err(error) = std::fs::remove_dir_all(&previous)
    {
        tracing::warn!(?error, "could not delete the previous installation unit");
    }
}

fn replace_program(src: &Path, dest: &Path) -> Result<()> {
    let staged = dest.with_extension("replacement");
    let rejected = dest.with_extension("replaced");
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_file(&rejected);
    std::fs::copy(src, &staged)?;
    if dest.exists() {
        std::fs::rename(dest, &rejected)?;
    }
    std::fs::rename(staged, dest)?;
    let _ = std::fs::remove_file(rejected);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_replaced_by_another() {
        let temp = tempfile::tempdir().unwrap();
        let (new, installed) = (temp.path().join("new"), temp.path().join("tunnetd"));
        std::fs::write(&new, "new").unwrap();
        std::fs::write(&installed, "old").unwrap();

        replace_program(&new, &installed).unwrap();

        assert_eq!(std::fs::read_to_string(&installed).unwrap(), "new");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 2);
    }
}
