use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::time::Instant;
use tunnet_core::StatePaths;

use crate::unit_swap;
use crate::update_host::UpdateHost;

/// How long a new version has to load its network and stay up.
pub(crate) const HEALTH_WINDOW_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingUpdate {
    from_version: String,
    to_version: String,
    api_version: u32,
    health_window_secs: u64,
    boots: u32,
    /// v0.10.5 writes this, and cannot read a record without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_at_unix: Option<i64>,
}

impl PendingUpdate {
    pub(crate) fn new(from: &str, to: &str, target_api_version: u32) -> Self {
        Self {
            from_version: from.into(),
            to_version: to.into(),
            api_version: target_api_version,
            health_window_secs: HEALTH_WINDOW_SECS,
            boots: 0,
            installed_at_unix: None,
        }
    }
}

/// What a starting daemon finds out about an update installed before it.
pub(crate) enum PendingCheck {
    NothingPending,
    /// This is the update's first start.
    OnTrial(Trial),
    /// The previous version is installed again, and the service is restarting
    /// into it. This process must not go on.
    RolledBack,
}

/// Checks the pending update, if any. Every call counts as a start, so a
/// process makes it once, before loading the network: a version that fails to
/// load must have been counted to be rolled back at its next start.
///
/// A record concerns the version it replaced and the one on trial. Any other
/// version was installed by a person since, and is left alone.
///
/// An error means that the update can be neither tried nor undone. The running
/// version goes on without a trial, and every later start tries again.
pub(crate) fn check_pending(host: &UpdateHost) -> Result<PendingCheck> {
    let record = host.paths.update_pending_file();
    if !record.exists() {
        // Left by a process that ended just after it had deleted the record.
        unit_swap::drop_previous(&host.paths);
        return Ok(PendingCheck::NothingPending);
    }
    let mut pending = match read_pending(&record) {
        Ok(pending) => pending,
        Err(error) => {
            tracing::error!(?error, "the record of a pending update is unreadable");
            return check_without_record(host);
        }
    };
    if host.version != pending.to_version {
        if host.version == pending.from_version {
            return rollback(host);
        }
        tracing::warn!(
            running = %host.version,
            from = %pending.from_version,
            to = %pending.to_version,
            "another version was installed since the update; dropping its record"
        );
        return abandon(host);
    }

    if pending.api_version != tunnet_common::local_api::API_VERSION {
        tracing::error!(version = %host.version, "the new version has another API version than announced; rolling back");
        return rollback(host);
    }
    // A healthy first start would have cleared the pending update.
    if pending.boots > 0 {
        tracing::error!(
            from = %pending.from_version,
            to = %pending.to_version,
            "the new version did not become healthy on its first start; rolling back"
        );
        return rollback(host);
    }
    pending.boots = 1;
    if let Err(error) = write_pending(&host.paths, &pending) {
        tracing::error!(
            ?error,
            "the first start of the new version cannot be counted; rolling back"
        );
        return rollback(host);
    }

    let window = Duration::from_secs(pending.health_window_secs.max(1));
    Ok(PendingCheck::OnTrial(Trial {
        paths: host.paths.clone(),
        #[cfg(windows)]
        installation: host.installation.clone(),
        from_version: pending.from_version,
        to_version: pending.to_version,
        window,
        deadline: Instant::now() + window,
    }))
}

/// Decides by the programs alone. The installed daemon is the running one: if
/// it is the saved one, a rollback was interrupted. If it is the staged one,
/// this start belongs to the update, and cannot be counted. Otherwise nothing
/// connects it to the update.
fn check_without_record(host: &UpdateHost) -> Result<PendingCheck> {
    if unit_swap::daemon_is_saved(host)? || unit_swap::daemon_is_staged(host)? {
        rollback(host)
    } else {
        tracing::warn!(running = %host.version, "the update did not install this version; dropping its record");
        abandon(host)
    }
}

/// Forgets the update and keeps what is installed.
fn abandon(host: &UpdateHost) -> Result<PendingCheck> {
    unit_swap::keep_installed(&host.paths)?;
    Ok(PendingCheck::NothingPending)
}

/// Fails while an update is pending: another one would save the version on
/// trial as the one to go back to.
pub(crate) fn ensure_nothing_pending(paths: &StatePaths) -> Result<()> {
    ensure!(
        !paths.update_pending_file().exists(),
        "an update is installed but not confirmed yet; it is confirmed or rolled back once the \
         daemon has restarted into it"
    );
    Ok(())
}

/// The first start of a new version, up to the end of its health window.
pub(crate) struct Trial {
    paths: StatePaths,
    #[cfg(windows)]
    installation: tunnet_common::installation::Installation,
    from_version: String,
    to_version: String,
    window: Duration,
    deadline: Instant,
}

impl Trial {
    /// Marks the update healthy at the end of the health window if `loaded`
    /// was notified by then. Otherwise resolves to the reason it failed: the
    /// process then has to exit, and the next start rolls the update back.
    pub(crate) async fn failure(self, loaded: &Notify) -> anyhow::Error {
        if tokio::time::timeout_at(self.deadline, loaded.notified())
            .await
            .is_err()
        {
            return anyhow!(
                "Tunnet {} did not load its network within {}s of its first start; the next start restores {}",
                self.to_version,
                self.window.as_secs(),
                self.from_version
            );
        }
        tokio::time::sleep_until(self.deadline).await;
        match unit_swap::keep_installed(&self.paths) {
            Ok(()) => {
                tracing::info!(to = %self.to_version, "auto-update healthy; previous binary discarded");
                crate::core_update::publish_complete().await;
            }
            Err(error) => {
                let error = error.context("the update is healthy, but cannot be confirmed");
                crate::core_update::report_failure(&self.paths, &error).await;
            }
        }
        #[cfg(windows)]
        {
            let service = tunnet_service::InstalledService::new(self.paths.root());
            crate::core_update::finish_move(self.installation, service, self.paths).await;
        }
        std::future::pending().await
    }
}

/// Restores the saved programs and restarts into them. If they already are the
/// installed ones, this process runs them, and goes on.
///
/// So every restart follows a change to the installed programs that leaves
/// nothing to restore, and cannot lead to another one.
///
/// Going back to v0.10.5 is tried once. If it fails, this version goes on and
/// saves in its own format, which a later attempt would undo.
fn rollback(host: &UpdateHost) -> Result<PendingCheck> {
    #[cfg(windows)]
    if host.can_go_back() {
        crate::core_update::schedule_rollback(&host.installation.daemon(), &host.paths)?;
        return Ok(PendingCheck::RolledBack);
    }
    if !unit_swap::has_saved_daemon(host) {
        tracing::error!("cannot roll back the update: the previous version was not saved");
        return abandon(host);
    }
    let is_only_try = tunnet_core::secret_store::has_state_of_v0_10_5(&host.paths);
    let go_back = || {
        if unit_swap::all_restored(host)? {
            return abandon(host);
        }
        #[cfg(windows)]
        crate::core_update::schedule_saved_rollback(&host.paths)?;
        #[cfg(not(windows))]
        revert_to_previous(host)?;
        Ok(PendingCheck::RolledBack)
    };
    go_back().or_else(|error| {
        if !is_only_try {
            return Err(error);
        }
        tracing::error!(?error, "cannot roll back the update, so this version stays");
        abandon(host)
    })
}

pub(crate) fn revert_to_previous(host: &UpdateHost) -> Result<()> {
    ensure!(
        unit_swap::has_saved_daemon(host),
        "the previous version was not saved"
    );
    for step in unit_swap::restoration() {
        if let Err(error) = step.run(host) {
            if !unit_swap::all_restored(host)? {
                unit_swap::discard_prepared(host);
                return Err(error);
            }
            // The restored version tries again to delete the record.
            tracing::error!(?error, "could not delete the record of the update");
            break;
        }
    }
    tracing::warn!("reverted Core update; restarting service");
    if let Err(error) = host.restart_service() {
        tracing::error!(?error, "could not restart into the restored version");
    }
    Ok(())
}

fn read_pending(record: &Path) -> Result<PendingUpdate> {
    Ok(serde_json::from_slice(&std::fs::read(record)?)?)
}

pub(crate) fn write_pending(paths: &StatePaths, pending: &PendingUpdate) -> Result<()> {
    tunnet_common::persistence::create_private_dir_all(paths.update_dir())?;
    let json = serde_json::to_vec_pretty(pending)?;
    tunnet_common::persistence::atomic_write(paths.update_pending_file(), json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_update_records_the_target_api_version() {
        let temp = tempfile::tempdir().unwrap();
        let paths = StatePaths::resolve(Some(temp.path().to_str().unwrap()));
        let target_api_version = tunnet_common::local_api::API_VERSION + 1;

        write_pending(
            &paths,
            &PendingUpdate::new("1.2.3", "2.0.0", target_api_version),
        )
        .unwrap();

        let pending: PendingUpdate =
            serde_json::from_slice(&std::fs::read(paths.update_pending_file()).unwrap()).unwrap();
        assert_eq!(pending.to_version, "2.0.0");
        assert_eq!(pending.api_version, target_api_version);
    }

    #[cfg(not(windows))]
    fn rollback_restarts_once(manager: tunnet_service::ServiceManager) {
        use crate::update_host::test_support::{TestInstall, write_unit};

        let install = TestInstall::new(manager, "new");
        write_unit(&install.paths().update_previous_dir(), "old");
        write_pending(&install.paths(), &PendingUpdate::new("old", "new", 1)).unwrap();

        revert_to_previous(&install.host()).unwrap();

        assert_eq!(install.installed(), ["old", "old"]);
        assert!(!install.paths().update_pending_file().exists());
        install.assert_restarted_once_into("old");
    }

    #[cfg(not(windows))]
    #[test]
    fn a_rollback_restarts_the_systemd_service_once() {
        rollback_restarts_once(tunnet_service::ServiceManager::Systemd);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_rollback_restarts_the_launchd_service_once() {
        rollback_restarts_once(tunnet_service::ServiceManager::Launchd);
    }
}

#[cfg(all(test, not(windows)))]
mod start_tests {
    use tunnet_service::ServiceManager;

    use super::*;
    use crate::state_of_v0_10_5;
    use crate::update_host::test_support::{ReadOnly, TestInstall, write_program, write_unit};

    const OLD: &str = "1.0.0";
    const TRIAL: &str = "2.0.0";
    const THIRD: &str = "5.0.0";

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Record {
        Valid,
        Missing,
        Unreadable,
    }

    #[derive(Debug, PartialEq)]
    enum Outcome {
        Continues,
        OnTrial,
        RolledBack,
        /// Continues, but the record could not be dealt with.
        Stuck,
    }

    /// A node on which an update from `OLD` to `TRIAL` was installed, and then
    /// possibly `running` by hand.
    fn updated_install(running: &str, record: Record) -> TestInstall {
        let install = TestInstall::new(ServiceManager::Systemd, running);
        let paths = install.paths();
        write_unit(&paths.update_staging_dir().join("payload"), TRIAL);
        write_unit(&paths.update_previous_dir(), OLD);
        let api_version = tunnet_common::local_api::API_VERSION;
        write_pending(&paths, &PendingUpdate::new(OLD, TRIAL, api_version)).unwrap();
        match record {
            Record::Valid => {}
            Record::Missing => std::fs::remove_file(paths.update_pending_file()).unwrap(),
            Record::Unreadable => std::fs::write(paths.update_pending_file(), "{").unwrap(),
        }
        install
    }

    /// Starts the installed daemon.
    fn start(install: &TestInstall) -> Outcome {
        let [_, daemon] = install.installed();
        match check_pending(&install.host_running(&daemon)) {
            Ok(PendingCheck::NothingPending) => Outcome::Continues,
            Ok(PendingCheck::OnTrial(_)) => Outcome::OnTrial,
            Ok(PendingCheck::RolledBack) => Outcome::RolledBack,
            Err(_) => Outcome::Stuck,
        }
    }

    #[test]
    fn a_start_treats_a_record_by_the_version_that_runs() {
        use Outcome::*;
        use Record::*;

        let expected = [
            (OLD, Valid, Continues, OLD),
            (OLD, Missing, Continues, OLD),
            (OLD, Unreadable, Continues, OLD),
            (TRIAL, Valid, OnTrial, TRIAL),
            (TRIAL, Missing, Continues, TRIAL),
            (TRIAL, Unreadable, RolledBack, OLD),
            (THIRD, Valid, Continues, THIRD),
            (THIRD, Missing, Continues, THIRD),
            (THIRD, Unreadable, Continues, THIRD),
        ];
        let mut wrong = Vec::new();
        for (running, record, outcome, installed) in expected {
            let install = updated_install(running, record);
            let actual = start(&install);

            let paths = install.paths();
            let restarts = usize::from(outcome == RolledBack);
            let kept = outcome == OnTrial;
            if actual != outcome
                || install.installed() != [installed, installed]
                || install.service_calls().len() != restarts
                || paths.update_pending_file().exists() != kept
                || (record != Missing && paths.update_previous_dir().exists() != kept)
            {
                wrong.push((running, record, actual, install.installed()));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn the_old_version_finishes_an_interrupted_restore() {
        for record in [Record::Valid, Record::Unreadable] {
            let install = updated_install(OLD, record);
            write_program(&install.install_dir(), "tunnet", "echo tunnet 2.0.0");

            assert_eq!(start(&install), Outcome::RolledBack);

            assert_eq!(install.installed(), [OLD, OLD], "{record:?}");
            install.assert_restarted_once_into(OLD);
            assert_eq!(start(&install), Outcome::Continues);
        }
    }

    #[test]
    fn a_version_with_another_api_than_recorded_is_rolled_back() {
        let install = updated_install(TRIAL, Record::Valid);
        let other_api = tunnet_common::local_api::API_VERSION + 1;
        write_pending(&install.paths(), &PendingUpdate::new(OLD, TRIAL, other_api)).unwrap();

        assert_eq!(start(&install), Outcome::RolledBack);
        assert_eq!(install.installed(), [OLD, OLD]);
    }

    #[test]
    fn a_start_that_cannot_be_counted_is_rolled_back_once() {
        let install = updated_install(TRIAL, Record::Valid);
        let Some(_state) = ReadOnly::new(install.paths().update_dir()) else {
            return;
        };

        assert_eq!(start(&install), Outcome::RolledBack);
        assert_eq!(install.installed(), [OLD, OLD]);

        // The record cannot be deleted either, and must not lead to more.
        for _ in 0..3 {
            assert_eq!(start(&install), Outcome::Stuck);
        }
        assert_eq!(install.installed(), [OLD, OLD]);
        install.assert_restarted_once_into(OLD);
    }

    #[test]
    fn a_start_that_can_be_neither_counted_nor_rolled_back_goes_on() {
        let install = updated_install(TRIAL, Record::Valid);
        let (Some(_state), Some(_programs)) = (
            ReadOnly::new(install.paths().update_dir()),
            ReadOnly::new(install.install_dir()),
        ) else {
            return;
        };

        for _ in 0..3 {
            assert_eq!(start(&install), Outcome::Stuck);
        }
        assert_eq!(install.installed(), [TRIAL, TRIAL]);
        assert_eq!(install.service_calls(), []);
    }

    /// The record that v0.10.5 writes, with the fields that it needs to read it.
    #[derive(Serialize, Deserialize)]
    struct RecordOfV0_10_5 {
        installed_at_unix: i64,
        from_version: String,
        to_version: String,
        api_version: u32,
        health_window_secs: u64,
        boots: u32,
    }

    /// An update from v0.10.5, on its first start.
    fn on_trial_after_v0_10_5() -> (TestInstall, Trial) {
        let install = updated_install(TRIAL, Record::Valid);
        let paths = install.paths();
        state_of_v0_10_5::unpack("coordinator", paths.root());
        let record = RecordOfV0_10_5 {
            installed_at_unix: 1_800_000_000,
            from_version: OLD.into(),
            to_version: TRIAL.into(),
            api_version: tunnet_common::local_api::API_VERSION,
            health_window_secs: 1,
            boots: 0,
        };
        let record = serde_json::to_vec(&record).unwrap();
        std::fs::write(paths.update_pending_file(), record).unwrap();
        let Ok(PendingCheck::OnTrial(trial)) = check_pending(&install.host_running(TRIAL)) else {
            panic!("no trial");
        };
        (install, trial)
    }

    fn save(install: &TestInstall, token: &str) {
        let relay = format!("https://{token}.example.com");
        tunnet_core::store_relay_auth(&install.paths(), &relay, token).unwrap();
    }

    /// What was saved with [`save`].
    fn saved(install: &TestInstall) -> Vec<String> {
        let tokens = tunnet_core::load_relay_auth(&install.paths()).unwrap();
        tokens
            .into_values()
            .filter(|t| t != "relay token")
            .collect()
    }

    #[test]
    fn a_rollback_that_fails_deletes_nothing_that_is_saved() {
        let (install, _trial) = on_trial_after_v0_10_5();
        save(&install, "1-on-trial");
        let Some(programs) = ReadOnly::new(install.install_dir()) else {
            return;
        };

        for token in ["2-later", "3-still-later"] {
            assert_ne!(start(&install), Outcome::RolledBack);
            save(&install, token);
        }
        drop(programs);
        start(&install);

        assert_eq!(saved(&install), ["1-on-trial", "2-later", "3-still-later"]);
        assert_eq!(install.installed(), [TRIAL, TRIAL]);
        let copies = state_of_v0_10_5::copies_of_secrets(install.paths().root());
        assert_eq!(copies, ["state.enc"]);
    }

    /// Waits until a trial in which the network has loaded has ended.
    async fn end_well(trial: Trial, is_decided: impl Fn() -> bool) -> bool {
        let loaded = Notify::new();
        loaded.notify_one();
        let decided = async {
            while !is_decided() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            error = trial.failure(&loaded) => panic!("{error:#}"),
            decided = tokio::time::timeout(Duration::from_secs(10), decided) => decided.is_ok(),
        }
    }

    #[tokio::test]
    async fn nothing_of_v0_10_5_is_left_once_an_update_is_kept() {
        let (install, trial) = on_trial_after_v0_10_5();
        save(&install, "1-on-trial");
        let paths = install.paths();
        let copies = || state_of_v0_10_5::copies_of_secrets(paths.root());
        assert!(copies().len() > 1, "it is still needed");

        let previous = paths.update_previous_dir();
        assert!(end_well(trial, || !previous.exists()).await);

        assert_eq!(copies(), ["state.enc"]);
        assert!(!paths.update_pending_file().exists());
        assert_eq!(saved(&install), ["1-on-trial"]);
    }

    #[tokio::test]
    async fn a_healthy_version_stays_although_its_record_cannot_be_deleted() {
        let (install, trial) = on_trial_after_v0_10_5();
        save(&install, "1-on-trial");
        let paths = install.paths();
        let Some(update) = ReadOnly::new(paths.update_dir()) else {
            return;
        };

        let saved_daemon = paths.update_previous_dir().join("tunnetd");
        let decided = end_well(trial, || !saved_daemon.exists()).await;
        drop(update);
        save(&install, "2-later");
        start(&install);

        assert_eq!(saved(&install), ["1-on-trial", "2-later"]);
        assert_eq!(install.installed(), [TRIAL, TRIAL]);
        assert!(decided, "the version before could still come back");
    }

    /// Otherwise it keeps the record for good, and never updates itself again.
    #[test]
    fn v0_10_5_can_read_the_record_after_a_start_was_counted() {
        let (install, _trial) = on_trial_after_v0_10_5();

        let record = std::fs::read(install.paths().update_pending_file()).unwrap();

        let record: RecordOfV0_10_5 = serde_json::from_slice(&record).unwrap();
        assert_eq!((record.installed_at_unix, record.boots), (1_800_000_000, 1));
    }
}
