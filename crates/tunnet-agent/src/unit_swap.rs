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

#[cfg(all(test, not(windows)))]
mod crash_tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tunnet_service::ServiceManager;

    use super::*;
    use crate::auto_update::{PendingCheck, check_pending};
    use crate::update_host::test_support::{TestInstall, write_unit};

    const NEW: &str = "99.0.0";

    fn staged_install() -> (TestInstall, Vec<Step>) {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        let payload = install.paths().update_staging_dir().join("payload");
        write_unit(&payload, NEW);
        let api_version = tunnet_common::local_api::API_VERSION;
        let steps = activation(&payload, PendingUpdate::new("old", NEW, api_version));
        (install, steps)
    }

    fn run(install: &TestInstall, steps: &[Step]) {
        for step in steps {
            step.run(&install.host()).unwrap();
        }
    }

    /// Starts whichever daemon is installed, as the service manager does, until
    /// one keeps running. A version on trial crashes before it is healthy.
    fn start_until_settled(install: &TestInstall) {
        for _ in 0..4 {
            let [_, daemon] = install.installed();
            assert!(daemon == "old" || daemon == NEW, "no working daemon");
            match check_pending(&install.host_running(&daemon)).unwrap() {
                PendingCheck::NothingPending => return,
                PendingCheck::OnTrial(_) | PendingCheck::RolledBack => {}
            }
        }
        panic!("the daemon keeps restarting");
    }

    fn assert_settles_on_the_old_version(install: &TestInstall, stopped: &str) {
        start_until_settled(install);
        assert_eq!(install.installed(), ["old", "old"], "stopped {stopped}");
        assert!(!install.paths().update_pending_file().exists());
    }

    #[test]
    fn an_activation_stopped_after_any_step_ends_with_the_old_version() {
        let (_, steps) = staged_install();
        for done in 0..=steps.len() {
            let (install, steps) = staged_install();
            run(&install, &steps[..done]);
            assert_settles_on_the_old_version(&install, &format!("after {done} steps"));
        }
    }

    #[test]
    fn a_rollback_stopped_after_any_step_ends_with_the_old_version() {
        for done in 0..=restoration().len() {
            let (install, steps) = staged_install();
            run(&install, &steps);
            run(&install, &restoration()[..done]);
            // Losing the saved programs must not come before the record that
            // they are needed.
            let paths = install.paths();
            assert!(
                paths.update_previous_dir().exists() || !paths.update_pending_file().exists(),
                "a rollback is recorded that cannot be done, after {done} steps"
            );
            assert_settles_on_the_old_version(&install, &format!("after {done} steps"));
        }
    }

    #[test]
    fn a_program_is_never_missing_while_it_is_replaced() {
        let (install, _) = staged_install();
        let payload = install.paths().update_staging_dir().join("payload");
        let host = install.host();
        let daemon = host.install_dir.join("tunnetd");
        let replacing = AtomicBool::new(true);

        let missing = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let mut missing = 0;
                while replacing.load(Ordering::Relaxed) {
                    missing += u32::from(!daemon.exists());
                }
                missing
            });
            for _ in 0..500 {
                replace_program(&payload.join("tunnetd"), &daemon).unwrap();
            }
            replacing.store(false, Ordering::Relaxed);
            watcher.join().unwrap()
        });

        assert_eq!(missing, 0, "times the daemon was missing");
    }

    #[test]
    fn an_unreadable_record_of_an_update_ends_with_the_old_version() {
        let (install, steps) = staged_install();
        run(&install, &steps);
        std::fs::write(install.paths().update_pending_file(), "{").unwrap();

        let check = check_pending(&install.host_running(NEW));

        assert!(matches!(check, Ok(PendingCheck::RolledBack)));
        assert_settles_on_the_old_version(&install, "with an unreadable record");
    }
}
