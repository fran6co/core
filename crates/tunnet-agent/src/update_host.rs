//! The installation an update changes: its state, its binaries and its service.

use std::path::PathBuf;

#[cfg(not(windows))]
use anyhow::Context;
use anyhow::Result;
use tunnet_core::StatePaths;
#[cfg(not(windows))]
use tunnet_service::{RestartMode, ServiceCommand, ServiceManager};

pub(crate) struct UpdateHost {
    pub(crate) paths: StatePaths,
    pub(crate) install_dir: PathBuf,
    #[cfg(not(windows))]
    service: Box<dyn ServiceControl>,
}

/// Access to the service manager that supervises this daemon.
#[cfg(not(windows))]
pub(crate) trait ServiceControl: Send + Sync {
    /// `None` when the daemon is not installed as a service.
    fn manager(&self) -> Option<ServiceManager>;
    fn run(&self, command: &ServiceCommand) -> Result<()>;
}

#[cfg(not(windows))]
struct InstalledService;

#[cfg(not(windows))]
impl ServiceControl for InstalledService {
    fn manager(&self) -> Option<ServiceManager> {
        if cfg!(test) {
            panic!("a test reached the installed service");
        }
        ServiceManager::installed()
    }

    fn run(&self, command: &ServiceCommand) -> Result<()> {
        command.run()
    }
}

impl std::fmt::Debug for UpdateHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateHost")
            .field("install_dir", &self.install_dir)
            .finish_non_exhaustive()
    }
}

impl UpdateHost {
    /// The installation the running executable belongs to.
    pub(crate) fn current(paths: StatePaths) -> Result<Self> {
        #[cfg(windows)]
        let install_dir = tunnet_service::installed_bin_dir(None);
        #[cfg(not(windows))]
        let install_dir = std::env::current_exe()?
            .parent()
            .context("daemon executable has no parent")?
            .to_path_buf();
        Ok(Self {
            paths,
            install_dir,
            #[cfg(not(windows))]
            service: Box::new(InstalledService),
        })
    }

    #[cfg(not(windows))]
    pub(crate) fn restart_service(&self, mode: RestartMode) -> Result<()> {
        let Some(manager) = self.service.manager() else {
            tracing::info!("service not installed; binaries updated in place");
            return Ok(());
        };
        tracing::info!(?manager, ?mode, "restarting tunnet service");
        let mut result = Ok(());
        for command in tunnet_service::restart_commands(manager, mode) {
            result = self.service.run(&command);
        }
        result
    }
}
