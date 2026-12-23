//! The installation an update changes: its state, its binaries and its service.

#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(not(windows))]
use anyhow::Context;
use anyhow::Result;
#[cfg(windows)]
use tunnet_common::state_dir::Origin;
use tunnet_core::StatePaths;
#[cfg(not(windows))]
use tunnet_service::{ServiceCommand, ServiceManager};

pub(crate) struct UpdateHost {
    /// The version of this process.
    pub(crate) version: String,
    pub(crate) paths: StatePaths,
    pub(crate) install_dir: PathBuf,
    /// How long a new program may take to print its version.
    pub(crate) program_wait: Duration,
    pub(crate) service: Box<dyn ServiceControl>,
}

/// Access to the service manager that supervises this daemon.
#[cfg(not(windows))]
pub(crate) trait ServiceControl: Send + Sync {
    /// `None` when the daemon is not installed as a service.
    fn manager(&self) -> Option<ServiceManager>;
    fn run(&self, command: &ServiceCommand) -> Result<()>;
}

/// What the update worker does with the service whose programs it replaces.
#[cfg(windows)]
pub(crate) trait ServiceControl: Send + Sync {
    /// Stops it, and waits until the process `daemon` has ended.
    fn stop(&self, daemon: u32);
    /// Starts the installed one as it is.
    fn start(&self) -> Result<()>;
    /// Installs the programs that are in place, and starts it.
    fn install_and_start(&self) -> Result<()>;
    /// Where the state directory `dir` comes from, if it is not protected yet.
    fn origin_of(&self, dir: &Path) -> Origin;
}

struct InstalledService;

#[cfg(windows)]
impl ServiceControl for InstalledService {
    fn stop(&self, daemon: u32) {
        crate::core_update::stop_service_and_wait_for(daemon);
    }

    fn start(&self) -> Result<()> {
        tunnet_service::start_installed()
    }

    fn install_and_start(&self) -> Result<()> {
        tunnet_service::start(None)
    }

    fn origin_of(&self, dir: &Path) -> Origin {
        tunnet_service::origin_of(dir)
    }
}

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
            version: env!("CARGO_PKG_VERSION").into(),
            paths,
            install_dir,
            program_wait: Duration::from_secs(10),
            service: Box::new(InstalledService),
        })
    }

    /// Where the service has its programs and its log.
    #[cfg(windows)]
    pub(crate) fn system_dir(&self) -> PathBuf {
        let parent = self.install_dir.parent();
        parent.expect("the programs are in it").to_path_buf()
    }

    /// Starts the service, which the update worker has stopped.
    #[cfg(windows)]
    pub(crate) fn restart_service(&self) -> Result<()> {
        self.service.install_and_start()
    }

    #[cfg(not(windows))]
    pub(crate) fn restart_service(&self) -> Result<()> {
        let Some(manager) = self.service.manager() else {
            tracing::info!("service not installed; binaries updated in place");
            return Ok(());
        };
        tracing::info!(?manager, "restarting tunnet service");
        self.service.run(&tunnet_service::restart_command(manager))
    }
}

#[cfg(all(test, not(windows)))]
pub(crate) mod test_support {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::SystemTime;

    use parking_lot::Mutex;

    use super::*;
    use crate::unit_swap::PROGRAMS;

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
        refuses: bool,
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
            anyhow::ensure!(!self.refuses, "refused by the service manager");
            Ok(())
        }
    }

    /// A daemon installation inside a temporary directory. Dropping it checks
    /// that the binaries next to the test executable were left alone.
    pub(crate) struct TestInstall {
        manager: ServiceManager,
        dir: tempfile::TempDir,
        calls: Arc<Mutex<Vec<ServiceCall>>>,
        refuses_restarts: bool,
        real: Vec<Option<SystemTime>>,
    }

    impl TestInstall {
        pub(crate) fn new(manager: ServiceManager, version: &str) -> Self {
            let install = Self {
                manager,
                dir: tempfile::tempdir().unwrap(),
                calls: Arc::default(),
                refuses_restarts: false,
                real: real_binaries(),
            };
            write_unit(&install.install_dir(), version);
            install.paths().ensure().unwrap();
            install
        }

        pub(crate) fn refusing_restarts(mut self) -> Self {
            self.refuses_restarts = true;
            self
        }

        pub(crate) fn host(&self) -> UpdateHost {
            self.host_running(env!("CARGO_PKG_VERSION"))
        }

        /// The host as a process of that version sees it.
        pub(crate) fn host_running(&self, version: &str) -> UpdateHost {
            UpdateHost {
                version: version.into(),
                paths: self.paths(),
                install_dir: self.install_dir(),
                program_wait: Duration::from_secs(3),
                service: Box::new(RecordingService {
                    manager: self.manager,
                    install_dir: self.install_dir(),
                    calls: self.calls.clone(),
                    refuses: self.refuses_restarts,
                }),
            }
        }

        pub(crate) fn paths(&self) -> StatePaths {
            StatePaths::from_dir(self.dir.path().join("state"))
        }

        pub(crate) fn runtime_dir(&self) -> PathBuf {
            self.dir.path().join("run")
        }

        pub(crate) fn install_dir(&self) -> PathBuf {
            self.dir.path().join("bin")
        }

        /// The version of every installed binary.
        pub(crate) fn installed(&self) -> [String; 2] {
            PROGRAMS.map(|name| read(&self.install_dir().join(name)))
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

    /// A directory nothing can be written to until this is dropped.
    pub(crate) struct ReadOnly(PathBuf);

    impl ReadOnly {
        /// `None` for a user, such as root, whom permissions do not stop.
        pub(crate) fn new(dir: PathBuf) -> Option<Self> {
            use std::os::unix::fs::PermissionsExt;

            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let read_only = Self(dir);
            let probe = read_only.0.join("probe");
            if std::fs::write(&probe, "").is_ok() {
                std::fs::remove_file(probe).unwrap();
                return None;
            }
            Some(read_only)
        }
    }

    impl Drop for ReadOnly {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;

            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Stand-in programs that print their name and version.
    pub(crate) fn write_unit(dir: &Path, version: &str) {
        for name in PROGRAMS {
            write_program(dir, name, &format!("echo {name} {version}"));
        }
    }

    pub(crate) fn write_program(dir: &Path, name: &str, script: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The version a stand-in program would print.
    fn read(path: &Path) -> String {
        match std::fs::read_to_string(path) {
            Ok(script) => script.split_whitespace().last().unwrap_or("").into(),
            Err(error) => format!("{}: {error}", path.display()),
        }
    }

    fn real_binaries() -> Vec<Option<SystemTime>> {
        let paths = StatePaths::from_dir(PathBuf::from("unused"));
        let dir = UpdateHost::current(paths).unwrap().install_dir;
        PROGRAMS
            .iter()
            .map(|name| std::fs::metadata(dir.join(name)).ok()?.modified().ok())
            .collect()
    }
}
