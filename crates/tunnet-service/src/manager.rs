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
    #[cfg(not(windows))]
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
///
/// A single command here too: a shell over Tunnet's SSH ends with the daemon, and
/// whatever it was about to do is not done.
#[cfg(not(windows))]
pub(crate) fn replace_daemon(
    manager: ServiceManager,
    run: impl Fn(&ServiceCommand) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    run(&match manager {
        // It returns once the new daemon runs, so the old one does not answer after it.
        ServiceManager::Systemd => ServiceCommand::new("systemctl", ["restart", SERVICE_NAME]),
        ServiceManager::Launchd => restart_command(manager),
    })
}

/// Whether launchd runs the service as an earlier plist described it: it reads the
/// file only when it loads the service. `loaded` is what `launchctl print` says.
#[cfg(any(all(test, unix), target_os = "macos"))]
pub(crate) fn is_loaded_from_earlier_plist(loaded: &str, plist: &str) -> bool {
    ["program = ", "TUNNET_STATE_DIR => "].iter().any(|name| {
        let value = loaded
            .lines()
            .find_map(|line| line.trim().strip_prefix(name));
        value.is_some_and(|value| !plist.contains(&format!("<string>{value}</string>")))
    })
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
    fn launchd_loads_a_plist_again_only_if_it_differs() {
        let plist = |daemon, dir| {
            format!(
                "<array>\n<string>{daemon}</string>\n</array>\n\
                 <key>TUNNET_STATE_DIR</key>\n<string>{dir}</string>"
            )
        };
        let loaded = "system/com.tunnet.agent = {\n\tstate = running\n\n\
                      \tprogram = /usr/local/bin/tunnetd\n\
                      \tenvironment = {\n\t\tTUNNET_STATE_DIR => /var/lib/tunnet\n\t}\n}";
        let same = plist("/usr/local/bin/tunnetd", "/var/lib/tunnet");
        let other_dir = plist("/usr/local/bin/tunnetd", "/srv/tunnet");
        let other_daemon = plist("/opt/tunnetd", "/var/lib/tunnet");

        assert!(!is_loaded_from_earlier_plist(loaded, &same));
        assert!(is_loaded_from_earlier_plist(loaded, &other_dir));
        assert!(is_loaded_from_earlier_plist(loaded, &other_daemon));
        // Then the restart that needs no shell is the better guess.
        assert!(!is_loaded_from_earlier_plist("unknown", &same));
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
