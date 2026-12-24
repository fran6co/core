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

    /// Fails if the manager refuses the command or cannot do it.
    pub(crate) fn run_to_end(&self) -> anyhow::Result<()> {
        let status = std::process::Command::new(self.program)
            .args(&self.args)
            .status()
            .with_context(|| format!("run `{self}`"))?;
        anyhow::ensure!(status.success(), "`{self}` failed ({status})");
        Ok(())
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

/// Has the manager replace the running daemon, for a person who waits for it.
pub(crate) fn replace_daemon(
    manager: ServiceManager,
    run: impl Fn(&ServiceCommand) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let service = format!("system/{LAUNCHD_LABEL}");
    let plist = format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist");
    let [stop, start] = match manager {
        ServiceManager::Systemd => {
            ["stop", "start"].map(|verb| ServiceCommand::new("systemctl", [verb, SERVICE_NAME]))
        }
        ServiceManager::Launchd => [
            ServiceCommand::new("launchctl", ["bootout", &service]),
            ServiceCommand::new("launchctl", ["bootstrap", "system", &plist]),
        ],
    };
    run(&stop)?;
    run(&start)
}

#[cfg(all(test, unix))]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A shell over Tunnet's SSH is a child of the daemon, and ends with it.
    #[test]
    fn a_restart_does_not_need_the_shell_that_asked_for_it() {
        for manager in [ServiceManager::Systemd, ServiceManager::Launchd] {
            let service_runs = Cell::new(true);
            let shell_runs = Cell::new(true);
            let commands = Cell::new(0);
            let run = |command: &ServiceCommand| {
                if !shell_runs.get() {
                    return Ok(());
                }
                commands.set(commands.get() + 1);
                // Every one of them ends the daemon, or starts one that does not run.
                shell_runs.set(false);
                service_runs.set(match command.args[0].as_str() {
                    "restart" | "start" | "bootstrap" => true,
                    "kickstart" => command.args.contains(&"-k".into()),
                    "stop" | "bootout" => false,
                    other => panic!("{other}?"),
                });
                Ok(())
            };

            replace_daemon(manager, run).unwrap();

            assert_eq!(commands.get(), 1);
            assert!(service_runs.get(), "{manager:?} leaves the service stopped");
        }
    }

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
