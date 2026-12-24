//! Exchanging the installed programs for another version, one step at a time.
//!
//! A crash or a power cut can fall between any two steps, so each is on disk
//! before the next begins, and their order keeps this true: while a pending
//! update is recorded, the complete previous version is saved. A daemon that
//! starts and finds the record can then always restore it. Only a version that
//! stays, but whose record cannot be deleted, leaves one without the other.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::Result;
use tunnet_common::persistence::{atomic_copy, create_private_dir_all, sync_directory};
use tunnet_core::StatePaths;
use tunnet_core::secret_store::{is_key_withheld, restore_state_of_v0_10_5};

use crate::auto_update::{PendingUpdate, write_pending};
use crate::update_host::UpdateHost;

#[cfg(windows)]
pub(crate) const PROGRAMS: [&str; 2] = ["tunnet.exe", "tunnetd.exe"];
#[cfg(not(windows))]
pub(crate) const PROGRAMS: [&str; 2] = ["tunnet", "tunnetd"];

const DAEMON: &str = PROGRAMS[1];

/// The daemon of v0.10.5 next to the installed one, as long as only it gets the key
/// of the state. `install.sh` uses this name too.
pub(crate) const KEPT: &str = "tunnetd.v0.10.5";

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
    /// Copies the saved program next to the installed one.
    Prepare(&'static str),
    /// Comes after all that is likely to fail, and before the programs, because
    /// v0.10.5 cannot do it.
    RestoreState,
    /// Puts the prepared program in place.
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
                    let (daemon, kept) = (previous.join(DAEMON), host.install_dir.join(KEPT));
                    if daemon.is_file() && !kept.exists() && is_key_withheld(&host.paths) {
                        atomic_copy(daemon, kept)?;
                    }
                    std::fs::remove_dir_all(&previous)?;
                }
                create_private_dir_all(&previous)?;
                sync_directory(host.paths.update_dir())?;
                sync_directory(host.paths.root())?;
            }
            Self::SavePrevious(program) => {
                let installed = host.programs_in_use()?.join(program);
                if installed.is_file() {
                    atomic_copy(&installed, previous.join(program))?;
                }
            }
            Self::RecordPending(pending) => write_pending(&host.paths, pending)?,
            Self::Install { program, from } => {
                replace_program(from, &host.install_dir.join(program))?;
            }
            Self::Prepare(program) => {
                if !is_restored(host, program)? {
                    prepare_program(&previous.join(program), &host.install_dir.join(program))?;
                }
            }
            Self::RestoreState => restore_state_of_v0_10_5(&host.paths)?,
            Self::Restore(program) => {
                if !is_restored(host, program)? {
                    put_in_place(&host.install_dir.join(program))?;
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
    steps.push(Step::RecordPending(pending));
    steps.extend(PROGRAMS.map(|program| Step::Install {
        program,
        from: payload.join(program),
    }));
    steps
}

/// Steps that put the saved programs back.
pub(crate) fn restoration() -> Vec<Step> {
    let mut steps = Vec::from(PROGRAMS.map(Step::Prepare));
    steps.push(Step::RestoreState);
    steps.extend(PROGRAMS.map(Step::Restore));
    steps.extend([Step::ForgetPending, Step::DropPrevious]);
    steps
}

/// Installs `payload` and restarts the service into it, or leaves the previous
/// version installed.
#[cfg(not(windows))]
pub(crate) fn activate(host: &UpdateHost, payload: &Path, pending: PendingUpdate) -> Result<()> {
    install(host, payload, pending)?;
    host.restart_service().map_err(|error| undo(host, error))
}

/// Puts `payload` in place, or leaves the previous version there.
pub(crate) fn install(host: &UpdateHost, payload: &Path, pending: PendingUpdate) -> Result<()> {
    let steps = activation(payload, pending);
    let installed = steps.iter().try_for_each(|step| step.run(host));
    installed.map_err(|error| undo(host, error))
}

/// Puts the previous version back in place after an `error`.
pub(crate) fn undo(host: &UpdateHost, error: anyhow::Error) -> anyhow::Error {
    let undone = if host.paths.update_pending_file().exists() {
        restoration().iter().try_for_each(|step| step.run(host))
    } else {
        // Without a record, no installed file was touched.
        drop_previous(&host.paths);
        Ok(())
    };
    match undone {
        Ok(()) => error.context("Core activation failed; the previous version is still installed"),
        Err(undo_error) => {
            discard_prepared(host);
            error.context(format!(
                "Core activation failed, and so did undoing it, which the next start tries again: \
                 {undo_error:#}"
            ))
        }
    }
}

pub(crate) fn has_saved_daemon(host: &UpdateHost) -> bool {
    host.paths.update_previous_dir().join(DAEMON).is_file()
}

/// Whether the installed programs are the saved ones.
pub(crate) fn all_restored(host: &UpdateHost) -> Result<bool> {
    for program in PROGRAMS {
        if !is_restored(host, program)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the installed daemon is the one an update replaced.
pub(crate) fn daemon_is_saved(host: &UpdateHost) -> Result<bool> {
    let saved = host.paths.update_previous_dir().join(DAEMON);
    is_same_file(&saved, &host.install_dir.join(DAEMON))
}

/// Whether the installed daemon is the one last staged by an update.
pub(crate) fn daemon_is_staged(host: &UpdateHost) -> Result<bool> {
    match crate::core_update::staged_payload(&host.paths) {
        Ok(payload) => is_same_file(&payload.join(DAEMON), &host.install_dir.join(DAEMON)),
        Err(_) => Ok(false),
    }
}

/// Whether the installed daemon is the one in `payload`.
#[cfg(windows)]
pub(crate) fn daemon_is(host: &UpdateHost, payload: &Path) -> Result<bool> {
    is_same_file(&payload.join(DAEMON), &host.install_dir.join(DAEMON))
}

/// Whether the installed program is the saved one. A program that was not
/// installed before the update has nothing to be restored.
fn is_restored(host: &UpdateHost, program: &str) -> Result<bool> {
    let saved = host.paths.update_previous_dir().join(program);
    Ok(!saved.is_file() || is_same_file(&saved, &host.install_dir.join(program))?)
}

/// Compares contents. A missing file is not the same as any other.
fn is_same_file(a: &Path, b: &Path) -> Result<bool> {
    if !a.is_file() || !b.is_file() || a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut a = BufReader::new(File::open(a)?);
    let mut b = BufReader::new(File::open(b)?);
    loop {
        let (left, right) = (a.fill_buf()?, b.fill_buf()?);
        let n = left.len().min(right.len());
        if left[..n] != right[..n] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(left.len() == right.len());
        }
        a.consume(n);
        b.consume(n);
    }
}

/// Ends an update whose installed version stays. Nothing goes back without what
/// was saved, so that goes even if the record cannot be deleted.
pub(crate) fn keep_installed(paths: &StatePaths) -> Result<()> {
    let forgotten = forget_pending(paths);
    drop_previous(paths);
    forgotten
}

/// Deletes what a restoration that failed has prepared.
pub(crate) fn discard_prepared(host: &UpdateHost) {
    for program in PROGRAMS {
        let _ = std::fs::remove_file(prepared(&host.install_dir.join(program)));
    }
}

fn forget_pending(paths: &StatePaths) -> Result<()> {
    let pending = paths.update_pending_file();
    if pending.exists() {
        std::fs::remove_file(&pending)?;
        if let Err(error) = sync_directory(paths.update_dir()) {
            tracing::warn!(?error, "could not sync the update directory");
        }
    }
    Ok(())
}

/// Keeps it as long as only the saved daemon gets the key of the state. This
/// version has then saved nothing that going back would lose.
pub(crate) fn drop_previous(paths: &StatePaths) {
    if is_key_withheld(paths) {
        return;
    }
    let previous = paths.update_previous_dir();
    if previous.exists()
        && let Err(error) = std::fs::remove_dir_all(&previous)
    {
        tracing::warn!(?error, "could not delete the previous installation unit");
    }
}

fn replace_program(src: &Path, dest: &Path) -> Result<()> {
    prepare_program(src, dest)?;
    put_in_place(dest)
}

fn prepared(dest: &Path) -> PathBuf {
    dest.with_extension("replacement")
}

#[cfg(not(windows))]
fn prepare_program(src: &Path, dest: &Path) -> Result<()> {
    atomic_copy(src, prepared(dest))?;
    Ok(())
}

#[cfg(not(windows))]
fn put_in_place(dest: &Path) -> Result<()> {
    std::fs::rename(prepared(dest), dest)?;
    if let Some(dir) = dest.parent() {
        sync_directory(dir)?;
    }
    Ok(())
}

#[cfg(windows)]
fn prepare_program(src: &Path, dest: &Path) -> Result<()> {
    let staged = prepared(dest);
    let _ = std::fs::remove_file(&staged);
    std::fs::copy(src, &staged)?;
    File::options().write(true).open(&staged)?.sync_all()?;
    Ok(())
}

/// Windows cannot rename over a running program, so the old one is moved out of
/// the way first. A power cut between the two renames leaves nothing at `dest`.
/// No daemon starts then, so nothing restores the previous version.
#[cfg(windows)]
fn put_in_place(dest: &Path) -> Result<()> {
    let rejected = dest.with_extension("replaced");
    let _ = std::fs::remove_file(&rejected);
    if dest.exists() {
        std::fs::rename(dest, &rejected)?;
    }
    std::fs::rename(prepared(dest), dest)?;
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
    use crate::state_of_v0_10_5;
    use crate::update_host::test_support::{ReadOnly, TestInstall, write_unit};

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

    /// Starts what is installed until one keeps running. v0.10.5 always does, and
    /// leaves the record and all that is saved next to it alone: it may not read
    /// the record, and looks at it only if it has a network.
    fn start_until_v0_10_5_runs(install: &TestInstall) {
        while install.installed()[1] == NEW {
            match check_pending(&install.host_running(NEW)).unwrap() {
                PendingCheck::NothingPending => return,
                PendingCheck::OnTrial(_) | PendingCheck::RolledBack => {}
            }
        }
    }

    /// The new version has saved in its own format before it is taken back. Later
    /// a person installs it again by hand.
    #[test]
    fn a_rollback_stopped_after_any_step_ends_with_the_state_of_v0_10_5() {
        let stops = 0..=restoration().len();
        for (done, has_networks) in stops.flat_map(|done| [(done, true), (done, false)]) {
            let (install, steps) = staged_install();
            let paths = install.paths();
            state_of_v0_10_5::unpack("coordinator", paths.root());
            if !has_networks {
                // It has only a login.
                std::fs::remove_file(paths.state_file()).unwrap();
            }
            let before = state_of_v0_10_5::files(&paths);
            run(&install, &steps);
            tunnet_core::store_relay_auth(&paths, "https://new.example.com", "new").unwrap();
            std::fs::write(paths.state_file(), "networks of the new version").unwrap();
            assert_ne!(state_of_v0_10_5::files(&paths), before);

            run(&install, &restoration()[..done]);
            start_until_v0_10_5_runs(&install);

            assert_eq!(install.installed(), ["old", "old"], "after {done} steps");
            assert_eq!(
                state_of_v0_10_5::files(&paths),
                before,
                "after {done} steps"
            );
            let copies = state_of_v0_10_5::copies_of_secrets(paths.root());
            assert_eq!(
                copies,
                ["state.enc", "state.enc.meta"],
                "after {done} steps"
            );

            std::fs::write(paths.state_file(), "networks from later").unwrap();
            let later = state_of_v0_10_5::files(&paths);
            write_unit(&install.install_dir(), NEW);
            start_until_v0_10_5_runs(&install);
            assert_eq!(state_of_v0_10_5::files(&paths), later, "after {done} steps");
        }
    }

    /// A node that has only a login runs without its key, and updates itself.
    #[test]
    fn another_update_keeps_the_only_program_that_gets_the_key() {
        let (install, steps) = staged_install();
        let paths = install.paths();
        state_of_v0_10_5::unpack("coordinator", paths.root());
        state_of_v0_10_5::seal_with_keychain(&paths);
        write_unit(&paths.update_previous_dir(), "0.10.5");

        run(&install, &steps);
        run(&install, &steps);

        let kept = std::fs::read_to_string(install.install_dir().join("tunnetd.v0.10.5"));
        assert!(kept.is_ok_and(|kept| kept.contains("tunnetd 0.10.5")));
    }

    #[test]
    fn restoring_the_installed_programs_writes_nothing_to_them() {
        let (install, steps) = staged_install();
        let recorded = steps.len() - PROGRAMS.len();
        run(&install, &steps[..recorded]);
        let Some(_read_only) = ReadOnly::new(install.install_dir()) else {
            return;
        };

        run(&install, &restoration());

        assert_eq!(install.installed(), ["old", "old"]);
        assert!(!install.paths().update_pending_file().exists());
        assert!(!install.paths().update_previous_dir().exists());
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
