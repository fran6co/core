//! Commands a running daemon gives the service manager that supervises it.

use anyhow::Context;

use crate::{LAUNCHD_LABEL, SERVICE_NAME, launchd_plist_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceManager {
    Systemd,
    Launchd,
}

impl ServiceManager {
    /// The manager the Tunnet service is installed in, if it is installed.
    pub fn installed() -> Option<Self> {
        if !crate::probe().installed {
            return None;
        }
        if cfg!(target_os = "linux") {
            Some(Self::Systemd)
        } else if cfg!(target_os = "macos") {
            Some(Self::Launchd)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartMode {
    Graceful,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCommand {
    program: &'static str,
    args: Vec<String>,
}

impl ServiceCommand {
    fn new<const N: usize>(program: &'static str, args: [&str; N]) -> Self {
        Self {
            program,
            args: args.map(str::to_owned).to_vec(),
        }
    }

    pub fn run(&self) -> anyhow::Result<()> {
        let status = std::process::Command::new(self.program)
            .args(&self.args)
            .status()
            .with_context(|| format!("run `{self}`"))?;
        anyhow::ensure!(status.success(), "`{self}` failed ({status})");
        Ok(())
    }
}

impl std::fmt::Display for ServiceCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.program, self.args.join(" "))
    }
}

/// Commands that restart the service, to be run in order.
pub fn restart_commands(manager: ServiceManager, mode: RestartMode) -> Vec<ServiceCommand> {
    match (manager, mode) {
        (ServiceManager::Systemd, RestartMode::Graceful) => {
            vec![ServiceCommand::new("systemctl", ["reload", SERVICE_NAME])]
        }
        (ServiceManager::Systemd, RestartMode::Full) => vec![
            ServiceCommand::new("systemctl", ["stop", SERVICE_NAME]),
            ServiceCommand::new("systemctl", ["start", SERVICE_NAME]),
        ],
        (ServiceManager::Launchd, _) => {
            let plist = launchd_plist_path().display().to_string();
            vec![
                ServiceCommand::new("launchctl", ["bootout", &format!("system/{LAUNCHD_LABEL}")]),
                ServiceCommand::new("launchctl", ["bootstrap", "system", &plist]),
            ]
        }
    }
}
