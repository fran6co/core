//! Commands a running daemon gives the service manager that supervises it.

use std::time::{Duration, Instant};

use anyhow::Context;

use crate::{LAUNCHD_LABEL, SERVICE_NAME};

/// How long a command may take before it is left to finish on its own.
const COMMAND_WAIT: Duration = Duration::from_secs(5);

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

    /// Fails if the manager refuses the command.
    ///
    /// A restart may not return before the calling daemon has stopped, and the
    /// daemon cannot stop while it waits here. So the wait is bounded, and a
    /// command still running after it counts as accepted.
    pub fn run(&self) -> anyhow::Result<()> {
        self.run_within(COMMAND_WAIT)
    }

    fn run_within(&self, wait: Duration) -> anyhow::Result<()> {
        let mut child = std::process::Command::new(self.program)
            .args(&self.args)
            .spawn()
            .with_context(|| format!("run `{self}`"))?;
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                anyhow::ensure!(status.success(), "`{self}` failed ({status})");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}

impl std::fmt::Display for ServiceCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.program, self.args.join(" "))
    }
}

/// The command that replaces the running daemon with the installed one.
///
/// It is a single command because the daemon gives it to its own manager: the
/// stop can end the daemon before it could ask for the start.
pub fn restart_command(manager: ServiceManager) -> ServiceCommand {
    match manager {
        ServiceManager::Systemd => {
            ServiceCommand::new("systemctl", ["--no-block", "restart", SERVICE_NAME])
        }
        ServiceManager::Launchd => ServiceCommand::new(
            "launchctl",
            ["kickstart", "-k", &format!("system/{LAUNCHD_LABEL}")],
        ),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_refused_command_is_an_error() {
        assert!(ServiceCommand::new("true", []).run().is_ok());
        assert!(ServiceCommand::new("false", []).run().is_err());
        assert!(
            ServiceCommand::new("tunnet-no-such-program", [])
                .run()
                .is_err()
        );
    }

    #[test]
    fn a_command_still_running_after_the_wait_counts_as_accepted() {
        // It fails in the end, so success can only come from not waiting for it.
        let command = ServiceCommand::new("sh", ["-c", "sleep 1; exit 1"]);
        let started = Instant::now();

        command.run_within(Duration::from_millis(100)).unwrap();

        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(command.run_within(COMMAND_WAIT).is_err());
    }
}
