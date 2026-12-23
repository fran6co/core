use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::time::Instant;
use tunnet_core::StatePaths;

use crate::unit_swap;
use crate::update_host::UpdateHost;

/// How long a new version has to load its network and stay up.
const HEALTH_WINDOW_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingUpdate {
    from_version: String,
    to_version: String,
    api_version: u32,
    health_window_secs: u64,
    boots: u32,
}

impl PendingUpdate {
    pub(crate) fn new(from: &str, to: &str, target_api_version: u32) -> Self {
        Self {
            from_version: from.into(),
            to_version: to.into(),
            api_version: target_api_version,
            health_window_secs: HEALTH_WINDOW_SECS,
            boots: 0,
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
pub(crate) fn check_pending(host: &UpdateHost) -> Result<PendingCheck> {
    let pending_path = host.paths.update_pending_file();
    if !pending_path.exists() {
        return Ok(PendingCheck::NothingPending);
    }

    let record = std::fs::read(&pending_path).context("read update pending")?;
    let mut pending: PendingUpdate = match serde_json::from_slice(&record) {
        Ok(pending) => pending,
        Err(error) => {
            tracing::error!(%error, "unreadable record of a pending update; rolling back");
            return rollback(host);
        }
    };

    if pending.to_version != host.version
        || pending.api_version != tunnet_common::local_api::API_VERSION
    {
        tracing::error!(from = %pending.from_version, expected = %pending.to_version, running = %host.version, "activated Core unit failed version/API verification; rolling back");
        return rollback(host);
    }

    // A healthy first start would have cleared the pending update.
    let failed_before = pending.boots > 0;
    pending.boots = pending.boots.saturating_add(1);
    write_pending(&host.paths, &pending)?;
    if failed_before {
        tracing::error!(
            boots = pending.boots,
            from = %pending.from_version,
            to = %pending.to_version,
            "new version did not become healthy on its first start; reverting"
        );
        return rollback(host);
    }

    let window = Duration::from_secs(pending.health_window_secs.max(1));
    Ok(PendingCheck::OnTrial(Trial {
        paths: host.paths.clone(),
        pending,
        window,
        deadline: Instant::now() + window,
    }))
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
    pending: PendingUpdate,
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
                self.pending.to_version,
                self.window.as_secs(),
                self.pending.from_version
            );
        }
        tokio::time::sleep_until(self.deadline).await;
        match unit_swap::forget_pending(&self.paths) {
            Ok(()) => {
                unit_swap::drop_previous(&self.paths);
                tracing::info!(to = %self.pending.to_version, "auto-update healthy; previous binary discarded");
                crate::core_update::publish_complete().await;
            }
            Err(error) => {
                tracing::warn!(?error, "failed to clear update pending after health window");
            }
        }
        std::future::pending().await
    }
}

fn rollback(host: &UpdateHost) -> Result<PendingCheck> {
    if !host.paths.update_previous_dir().exists() {
        tracing::error!("cannot roll back Core update: previous installation unit missing");
        unit_swap::forget_pending(&host.paths)?;
        return Ok(PendingCheck::NothingPending);
    }
    #[cfg(windows)]
    crate::core_update::schedule_rollback(&host.paths)?;
    #[cfg(not(windows))]
    revert_to_previous(host)?;
    Ok(PendingCheck::RolledBack)
}

pub(crate) fn revert_to_previous(host: &UpdateHost) -> Result<()> {
    ensure!(
        host.paths.update_previous_dir().exists(),
        "previous installation unit missing"
    );
    for step in unit_swap::restoration() {
        step.run(host)?;
    }
    tracing::warn!("reverted Core update; restarting service");
    if let Err(error) = host.restart_service() {
        tracing::error!(?error, "could not restart into the restored version");
    }
    Ok(())
}

pub(crate) fn write_pending(paths: &StatePaths, pending: &PendingUpdate) -> Result<()> {
    std::fs::create_dir_all(paths.update_dir())?;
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
    use crate::update_host::test_support::{TestInstall, write_program, write_unit};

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
}
