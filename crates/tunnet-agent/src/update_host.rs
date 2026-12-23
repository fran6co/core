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

#[cfg(all(test, not(windows)))]
pub(crate) mod test_support {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::SystemTime;

    use parking_lot::Mutex;

    use super::*;

    pub(crate) const UNIT: [&str; 2] = ["tunnet", "tunnetd"];

    /// What the service manager was told, and the `tunnetd` it would start.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ServiceCall {
        pub(crate) command: String,
        pub(crate) installed: String,
    }

    struct RecordingService {
        manager: ServiceManager,
        install_dir: PathBuf,
        calls: Arc<Mutex<Vec<ServiceCall>>>,
    }

    impl ServiceControl for RecordingService {
        fn manager(&self) -> Option<ServiceManager> {
            Some(self.manager)
        }

        fn run(&self, command: &ServiceCommand) -> Result<()> {
            self.calls.lock().push(ServiceCall {
                command: command.to_string(),
                installed: read(&self.install_dir.join("tunnetd")),
            });
            Ok(())
        }
    }

    /// A daemon installation inside a temporary directory. Dropping it checks
    /// that the binaries next to the test executable were left alone.
    pub(crate) struct TestInstall {
        manager: ServiceManager,
        dir: tempfile::TempDir,
        calls: Arc<Mutex<Vec<ServiceCall>>>,
        real: Vec<Option<SystemTime>>,
    }

    impl TestInstall {
        pub(crate) fn new(manager: ServiceManager, version: &str) -> Self {
            let install = Self {
                manager,
                dir: tempfile::tempdir().unwrap(),
                calls: Arc::default(),
                real: real_binaries(),
            };
            write_unit(&install.install_dir(), version);
            install.paths().ensure().unwrap();
            install
        }

        pub(crate) fn host(&self) -> UpdateHost {
            UpdateHost {
                paths: self.paths(),
                install_dir: self.install_dir(),
                service: Box::new(RecordingService {
                    manager: self.manager,
                    install_dir: self.install_dir(),
                    calls: self.calls.clone(),
                }),
            }
        }

        pub(crate) fn paths(&self) -> StatePaths {
            StatePaths::from_dir(self.dir.path().join("state"))
        }

        fn install_dir(&self) -> PathBuf {
            self.dir.path().join("bin")
        }

        /// The version of every installed binary.
        pub(crate) fn installed(&self) -> [String; 2] {
            UNIT.map(|name| read(&self.install_dir().join(name)))
        }

        pub(crate) fn service_calls(&self) -> Vec<ServiceCall> {
            self.calls.lock().clone()
        }

        /// One restart, given once `version` was in place.
        pub(crate) fn assert_restarted_once_into(&self, version: &str) {
            let command = match self.manager {
                ServiceManager::Systemd => "systemctl --no-block restart tunnet",
                ServiceManager::Launchd => "launchctl kickstart -k system/com.tunnet.agent",
            };
            assert_eq!(
                self.service_calls(),
                [ServiceCall {
                    command: command.into(),
                    installed: version.into(),
                }]
            );
        }
    }

    impl Drop for TestInstall {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert_eq!(real_binaries(), self.real, "installed binaries changed");
            }
        }
    }

    /// Stand-in binaries whose content is their version.
    pub(crate) fn write_unit(dir: &Path, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        for name in UNIT {
            std::fs::write(dir.join(name), version).unwrap();
        }
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_else(|e| format!("{}: {e}", path.display()))
    }

    fn real_binaries() -> Vec<Option<SystemTime>> {
        let paths = StatePaths::from_dir(PathBuf::from("unused"));
        let dir = UpdateHost::current(paths).unwrap().install_dir;
        UNIT.iter()
            .map(|name| std::fs::metadata(dir.join(name)).ok()?.modified().ok())
            .collect()
    }
}
