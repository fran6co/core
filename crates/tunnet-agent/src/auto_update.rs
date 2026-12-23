use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::time::Instant;
use tunnet_core::StatePaths;

use crate::update_host::UpdateHost;

const DEFAULT_HEALTH_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingUpdate {
    from_version: String,
    to_version: String,
    api_version: u32,
    health_window_secs: u64,
    boots: u32,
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

    let mut pending: PendingUpdate =
        serde_json::from_slice(&std::fs::read(&pending_path).context("read update pending")?)
            .context("parse update pending")?;

    if pending.to_version != env!("CARGO_PKG_VERSION")
        || pending.api_version != tunnet_common::local_api::API_VERSION
    {
        tracing::error!(expected = %pending.to_version, running = env!("CARGO_PKG_VERSION"), "activated Core unit failed version/API verification; rolling back");
        return rollback(host, &pending);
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
        return rollback(host, &pending);
    }

    let window = Duration::from_secs(pending.health_window_secs.max(1));
    Ok(PendingCheck::OnTrial(Trial {
        paths: host.paths.clone(),
        pending,
        window,
        deadline: Instant::now() + window,
    }))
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
        match mark_update_success(&self.paths, &self.pending) {
            Ok(()) => {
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

fn mark_update_success(paths: &StatePaths, pending: &PendingUpdate) -> Result<()> {
    let pending_path = paths.update_pending_file();
    if !pending_path.exists() {
        return Ok(());
    }
    if let Ok(bytes) = std::fs::read(&pending_path)
        && let Ok(current) = serde_json::from_slice::<PendingUpdate>(&bytes)
        && current.to_version != pending.to_version
    {
        return Ok(());
    }
    let _ = std::fs::remove_file(&pending_path);
    let prev = paths.update_previous_dir();
    if prev.exists() {
        let _ = std::fs::remove_dir_all(&prev);
    }
    Ok(())
}

fn rollback(host: &UpdateHost, pending: &PendingUpdate) -> Result<PendingCheck> {
    if !host.paths.update_previous_dir().exists() {
        tracing::error!("cannot roll back Core update: previous installation unit missing");
        let _ = std::fs::remove_file(host.paths.update_pending_file());
        return Ok(PendingCheck::NothingPending);
    }
    #[cfg(windows)]
    {
        let _ = pending;
        crate::core_update::schedule_rollback(&host.paths)?;
    }
    #[cfg(not(windows))]
    revert_to_previous(host, Some(pending))?;
    Ok(PendingCheck::RolledBack)
}

pub fn revert_to_previous_worker(host: &UpdateHost) -> Result<()> {
    revert_to_previous(host, None)
}

fn revert_to_previous(host: &UpdateHost, pending: Option<&PendingUpdate>) -> Result<()> {
    let paths = &host.paths;
    let previous = paths.update_previous_dir();
    ensure!(previous.exists(), "previous installation unit missing");

    restore_unit(&previous, &host.install_dir, core_unit_names())?;
    let _ = std::fs::remove_dir_all(&previous);
    let _ = std::fs::remove_file(paths.update_pending_file());

    if let Some(pending) = pending {
        tracing::warn!(restored = %pending.from_version, rejected = %pending.to_version, "reverted Core update; restarting service");
    } else {
        tracing::warn!("reverted Core update; restarting service");
    }
    #[cfg(windows)]
    let _ = tunnet_service::start(None);
    #[cfg(not(windows))]
    if let Err(error) = host.restart_service() {
        tracing::error!(?error, "could not restart into the restored version");
    }
    Ok(())
}

fn restore_unit(
    previous: &std::path::Path,
    install: &std::path::Path,
    names: &[&str],
) -> Result<()> {
    for name in names {
        let source = previous.join(name);
        if source.is_file() {
            replace_install_file(&source, &install.join(name))?;
        }
    }
    Ok(())
}

pub(crate) fn replace_install_file(src: &std::path::Path, dest: &std::path::Path) -> Result<()> {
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

#[cfg(windows)]
fn core_unit_names() -> &'static [&'static str] {
    &["tunnet.exe", "tunnetd.exe"]
}
#[cfg(not(windows))]
fn core_unit_names() -> &'static [&'static str] {
    &["tunnet", "tunnetd"]
}

fn write_pending(paths: &StatePaths, pending: &PendingUpdate) -> Result<()> {
    std::fs::create_dir_all(paths.update_dir())?;
    let json = serde_json::to_vec_pretty(pending)?;
    tunnet_common::persistence::atomic_write(paths.update_pending_file(), json)?;
    Ok(())
}

pub fn stage_pending(
    paths: &StatePaths,
    from: &str,
    to: &str,
    target_api_version: u32,
    health_window_secs: u64,
) -> Result<()> {
    std::fs::create_dir_all(paths.update_dir())?;
    write_pending(
        paths,
        &PendingUpdate {
            from_version: from.into(),
            to_version: to.into(),
            api_version: target_api_version,
            health_window_secs: if health_window_secs == 0 {
                DEFAULT_HEALTH_SECS
            } else {
                health_window_secs
            },
            boots: 0,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_restores_the_complete_previous_unit() {
        let temp = tempfile::tempdir().unwrap();
        let previous = temp.path().join("previous");
        let install = temp.path().join("bin");
        std::fs::create_dir_all(&previous).unwrap();
        std::fs::create_dir_all(&install).unwrap();
        for name in ["tunnet", "tunnetd"] {
            std::fs::write(previous.join(name), format!("old-{name}")).unwrap();
            std::fs::write(install.join(name), format!("new-{name}")).unwrap();
        }
        restore_unit(&previous, &install, &["tunnet", "tunnetd"]).unwrap();
        for name in ["tunnet", "tunnetd"] {
            assert_eq!(
                std::fs::read_to_string(install.join(name)).unwrap(),
                format!("old-{name}")
            );
        }
    }

    #[test]
    fn pending_update_records_the_target_api_version() {
        let temp = tempfile::tempdir().unwrap();
        let paths = StatePaths::resolve(Some(temp.path().to_str().unwrap()));
        let target_api_version = tunnet_common::local_api::API_VERSION + 1;

        stage_pending(&paths, "1.2.3", "2.0.0", target_api_version, 30).unwrap();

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
        stage_pending(&install.paths(), "old", "new", 1, 30).unwrap();

        revert_to_previous_worker(&install.host()).unwrap();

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
