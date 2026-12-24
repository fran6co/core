//! OS service install and control for Tunnet (`tunnetd`).
//!
//! This crate has no dependency on `tunnet-core` or `iroh`. State directories
//! use fixed system paths (`/var/lib/tunnet`, `%ProgramFiles%\Tunnet`).

// Targets with no service manager (Android embeds this crate) reach only the
// "not supported on this OS" arm, which bails: everything after it is
// unreachable by design, not neglect.
#![cfg_attr(
    not(any(windows, target_os = "linux", target_os = "macos")),
    allow(dead_code, unreachable_code, unused_variables)
)]

mod api_ready;
mod manager;
mod paths;

#[cfg(windows)]
mod win_service;

pub use api_ready::wait_for_local_api;
pub use manager::{ServiceCommand, ServiceManager, restart_command};
pub use paths::{resolve_state_dir, system_state_dir, wipe_state_dir};

#[cfg(windows)]
pub use win_service::InstalledService;

#[cfg(windows)]
pub use win_service::{args_for_clap, run_elevated, setup_elevation_capture};

/// Ensure this process can perform admin-only Local API / service ops.
///
/// - Windows: triggers UAC and relaunches elevated if needed
/// - Unix: requires root (`sudo`)
pub fn ensure_admin() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        win_service::ensure_process_elevated()
    }
    #[cfg(unix)]
    {
        if !is_admin() {
            anyhow::bail!(
                "this command needs root.\n\
                 Re-run with sudo, e.g.:\n  \
                 sudo tunnet <command>"
            );
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        Ok(())
    }
}

/// True when this process already has admin/root privileges.
pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        tunnet_common::windows_security::process_is_elevated().unwrap_or(false)
    }
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

const SERVICE_NAME: &str = "tunnet";
const LAUNCHD_LABEL: &str = "com.tunnet.agent";

/// The program that `install.sh` keeps next to the new ones on macOS, because the
/// Keychain gives the key of its state to no other.
pub const DAEMON_OF_V0_10_5: &str = "tunnetd.v0.10.5";

/// Snapshot of the OS-managed Tunnet service (systemd / launchd / SCM).
#[derive(Debug, Clone)]
pub struct ServiceProbe {
    pub installed: bool,
    pub active: bool,
    pub state: String,
}

impl ServiceProbe {
    pub fn not_installed() -> Self {
        Self {
            installed: false,
            active: false,
            state: "not-installed".into(),
        }
    }
}

/// Returns the state directory of the service.
pub fn install(state_dir: Option<&str>) -> anyhow::Result<std::path::PathBuf> {
    install_inner(state_dir, true)
}

/// Installs the service with the state that an earlier version left in
/// `%ProgramData%\tunnet`, although no service runs from there.
#[cfg(windows)]
pub fn take_over(state_dir: Option<&str>) -> anyhow::Result<()> {
    win_service::ensure_elevated()?;
    let installation = tunnet_common::installation::Installation::system();
    anyhow::ensure!(
        resolve_state_dir(state_dir) == installation.state_dir(),
        "nothing is taken over into a state directory that you chose"
    );
    let service = InstalledService::new(&installation.state_dir());
    warn_about(installation.take_over(&service, paths::stage_programs)?);
    Ok(())
}

#[cfg(windows)]
fn warn_about(not_used: Vec<tunnet_common::installation::NotUsed>) {
    for (entry, why) in not_used {
        eprintln!(
            "warning: {} of the earlier version stays there and is not used: {why}",
            entry.display()
        );
    }
}

fn install_inner(state_dir: Option<&str>, announce: bool) -> anyhow::Result<std::path::PathBuf> {
    #[cfg(windows)]
    {
        use tunnet_common::installation::{Installation, Service, require_closed};

        win_service::ensure_elevated()?;
        let installation = Installation::system();
        let state_dir = resolve_state_dir(state_dir);
        let service = InstalledService::new(&state_dir);
        let is_current = service.program()? == Some(installation.daemon())
            && !paths::daemon_outdated().unwrap_or(true);
        if is_current {
            require_closed(&state_dir)?;
            service.use_program(&installation.daemon())?;
        } else {
            let put_programs = paths::stage_programs;
            if !installation.daemon().is_file() {
                // With these two, a registered program that is the same is known as
                // a copy, and not taken for an earlier version.
                std::fs::create_dir_all(installation.programs())?;
                require_closed(&installation.state_dir())?;
                put_programs()?;
            }
            warn_about(installation.change_over(&service, &state_dir, put_programs)?);
        }
        if let Some(message) = state_not_taken_over() {
            eprintln!("warning: {message}");
        }
    }
    #[cfg(not(windows))]
    let exe = {
        let exe = paths::resolve_daemon_exe()?;
        exe.canonicalize().unwrap_or(exe).display().to_string()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let state_dir = &service_state_dir(state_dir, installed_registration().as_deref());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let state_dir = state_dir.as_deref();
    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            anyhow::bail!("service install needs root: sudo tunnet service install");
        }
        install_systemd(&exe, state_dir)?;
        let _ = run_cmd("systemctl", &["enable", SERVICE_NAME]);
    }
    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            anyhow::bail!("service install needs root: sudo tunnet service install");
        }
        install_launchd(&exe, state_dir)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (exe, state_dir);
        anyhow::bail!("service install is not supported on this OS");
    }
    let state_dir = resolve_state_dir(state_dir);
    if announce {
        println!("{}", installed_message(&state_dir, probe().active));
    }
    Ok(state_dir)
}

/// For the commands that a person is told to run.
const SUDO: &str = if cfg!(windows) { "" } else { "sudo " };

fn installed_message(state_dir: &std::path::Path, is_active: bool) -> String {
    let dir = state_dir.display();
    let next = if is_active {
        format!(
            "It runs already, as it was before. Replace it with `{SUDO}tunnet service restart`."
        )
    } else {
        format!("Start with `{SUDO}tunnet service start`.")
    };
    format!("Service installed (state dir {dir}). {next}")
}

/// What a person asked for before the daemon answered.
#[derive(Debug, Clone, Copy)]
enum Asked {
    Start,
    Restart,
}

/// `daemon` and `client` are their versions.
fn running_message(asked: Asked, daemon: &str, client: &str) -> String {
    if daemon == client {
        return format!("Service is running (v{daemon}).");
    }
    let advice = match asked {
        Asked::Start => {
            format!("If you upgraded, replace the running one: `{SUDO}tunnet service restart`")
        }
        Asked::Restart => format!(
            "The service starts another program. To have it start the one next to this client, \
             run `{SUDO}tunnet service install` and then `{SUDO}tunnet service restart`"
        ),
    };
    format!("Service is running v{daemon}, but this client is v{client}. {advice}")
}

/// Waits until the daemon answers, and says so.
fn report_running(asked: Asked) -> anyhow::Result<()> {
    let daemon = wait_for_local_api(std::time::Duration::from_secs(60))?;
    let message = running_message(asked, &daemon, env!("CARGO_PKG_VERSION"));
    println!("{message}");
    Ok(())
}

/// The state directories that a reset wipes: the chosen one, or else that of the
/// system and the one that the service uses.
pub fn state_dirs_to_reset(chosen: Option<&str>) -> Vec<std::path::PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let of_service = service_state_dir(None, installed_registration().as_deref());
    // There every process is told a chosen one by `TUNNET_STATE_DIR`.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let of_service = None::<String>;
    dirs_to_reset(chosen, of_service.as_deref())
}

fn dirs_to_reset(chosen: Option<&str>, of_service: Option<&str>) -> Vec<std::path::PathBuf> {
    if let Some(chosen) = chosen.filter(|dir| !dir.is_empty()) {
        return vec![resolve_state_dir(Some(chosen))];
    }
    let mut dirs = vec![system_state_dir()];
    let of_service = of_service.map(std::path::PathBuf::from);
    dirs.extend(of_service.filter(|dir| *dir != system_state_dir()));
    dirs
}

/// What to tell a person whose networks were not taken over from an earlier
/// version.
#[cfg(windows)]
pub fn state_not_taken_over() -> Option<String> {
    let installation = tunnet_common::installation::Installation::system();
    installation.state_not_taken_over(&InstalledService::new(&installation.state_dir()))
}

/// What to tell a person whose service does not run the installed program.
#[cfg(windows)]
pub fn runs_elsewhere() -> Option<String> {
    let installation = tunnet_common::installation::Installation::system();
    installation.runs_elsewhere(&InstalledService::new(&installation.state_dir()))
}

pub fn uninstall() -> anyhow::Result<()> {
    #[cfg(windows)]
    win_service::ensure_elevated()?;
    let _ = stop(None);
    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            anyhow::bail!("service uninstall needs root: sudo tunnet service uninstall");
        }
        uninstall_systemd()?;
    }
    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            anyhow::bail!("service uninstall needs root: sudo tunnet service uninstall");
        }
        uninstall_launchd()?;
    }
    #[cfg(windows)]
    {
        win_service::uninstall()?;
    }
    println!("Service uninstalled.");
    Ok(())
}

pub fn start(state_dir: Option<&str>) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            anyhow::bail!("starting the system service needs root: sudo tunnet service start");
        }
        println!("Starting tunnet service…");
        if linux_start_action(systemd_unit_presence()) == LinuxStartAction::InstallAndStart {
            install_inner(state_dir, false)?;
        }
        run_cmd("systemctl", &["start", SERVICE_NAME])?;
        // Best effort: a unit owned by the system config (NixOS) is enabled
        // there and may live on a read-only path.
        let _ = run_cmd("systemctl", &["enable", SERVICE_NAME]);
        report_running(Asked::Start)?;
    }
    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path();
        if !plist.exists() {
            if is_root() {
                println!("LaunchDaemon not found; installing…");
                install_inner(state_dir, false)?;
            } else {
                anyhow::bail!("starting the service needs root: sudo tunnet service start");
            }
        } else if is_root() {
            install_inner(state_dir, false)?;
        }
        if !is_root() {
            anyhow::bail!("starting the service needs root: sudo tunnet service start");
        }
        println!("Starting tunnet service…");
        run_cmd(
            "launchctl",
            &["bootstrap", "system", &plist.display().to_string()],
        )
        .or_else(|_| run_cmd("launchctl", &["load", "-w", &plist.display().to_string()]))?;
        report_running(Asked::Start)?;
    }
    #[cfg(windows)]
    {
        win_service::ensure_elevated()?;
        install_inner(state_dir, false).map_err(|e| {
            anyhow::anyhow!("{e:#}\nRun an elevated Command Prompt: tunnet service start")
        })?;
        println!("Starting tunnet service…");
        win_service::start_and_wait()?;
        report_running(Asked::Start)?;
    }
    Ok(())
}

pub fn stop(_state_dir: Option<&str>) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if !is_root() {
            anyhow::bail!("stopping the service needs root: sudo tunnet service stop");
        }
        if systemd_unit_presence() == SystemdUnitPresence::Missing {
            anyhow::bail!("service unit not installed (nothing to stop)");
        }
        run_cmd("systemctl", &["stop", SERVICE_NAME])?;
    }
    #[cfg(target_os = "macos")]
    {
        if !is_root() {
            anyhow::bail!("stopping the service needs root: sudo tunnet service stop");
        }
        let _ = run_cmd(
            "launchctl",
            &["bootout", &format!("system/{LAUNCHD_LABEL}")],
        );
        let plist = launchd_plist_path();
        let _ = run_cmd("launchctl", &["unload", &plist.display().to_string()]);
    }
    #[cfg(windows)]
    {
        win_service::ensure_elevated()?;
        win_service::stop_and_wait()?;
    }
    println!("Service stopped.");
    Ok(())
}

/// Best-effort stop used by `tunnet reset` before wiping state files.
/// No-op when the service is not installed; does not print.
pub fn stop_for_reset() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if systemd_unit_presence() == SystemdUnitPresence::Present {
            run_cmd("systemctl", &["stop", SERVICE_NAME])?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = run_cmd(
            "launchctl",
            &["bootout", &format!("system/{LAUNCHD_LABEL}")],
        );
        let plist = launchd_plist_path();
        if plist.exists() {
            let _ = run_cmd("launchctl", &["unload", &plist.display().to_string()]);
        }
    }
    #[cfg(windows)]
    {
        win_service::stop_and_wait()?;
    }
    Ok(())
}

pub fn restart(state_dir: Option<&str>) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        win_service::ensure_elevated()?;
        println!("Restarting tunnet service…");
        install_inner(state_dir, false)?;
        if win_service::probe().active {
            win_service::stop_and_wait()?;
        }
        win_service::start_and_wait()?;
        report_running(Asked::Restart)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        anyhow::ensure!(
            is_root(),
            "restarting the service needs root: sudo tunnet service restart"
        );
        let Some(manager) = ServiceManager::installed() else {
            return start(state_dir);
        };
        #[cfg(target_os = "linux")]
        // Best effort, as for a start.
        let _ = run_cmd("systemctl", &["enable", SERVICE_NAME]);
        #[cfg(target_os = "macos")]
        {
            install_inner(state_dir, false)?;
            let Some(loaded) = loaded_launchd_service() else {
                return start(state_dir);
            };
            let plist = std::fs::read_to_string(launchd_plist_path())?;
            if manager::is_loaded_from_earlier_plist(&loaded, &plist) {
                eprintln!(
                    "The service got another program or state directory, so it is stopped \
                     first. If this shell is connected through Tunnet, it can end before the \
                     start: then run `sudo tunnet service start` on the Mac itself."
                );
                stop(state_dir)?;
                return start(state_dir);
            }
        }
        println!(
            "Restarting tunnet service…\n\
             If this shell is connected through Tunnet, it can end now. The service starts \
             without it: connect again in a moment."
        );
        manager::replace_daemon(manager, ServiceCommand::run_to_end)?;
        report_running(Asked::Restart)?;
        Ok(())
    }
}

pub fn probe() -> ServiceProbe {
    #[cfg(target_os = "linux")]
    {
        if systemd_unit_presence() == SystemdUnitPresence::Missing {
            return ServiceProbe::not_installed();
        }
        let output = std::process::Command::new("systemctl")
            .args(["is-active", SERVICE_NAME])
            .output();
        let state = match output {
            Ok(o) => {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if s.is_empty() {
                    String::from_utf8_lossy(&o.stderr).trim().to_string()
                } else {
                    s
                }
            }
            Err(_) => "unknown".into(),
        };
        let state = if state.is_empty() {
            "unknown".into()
        } else {
            state
        };
        let active = state == "active";
        ServiceProbe {
            installed: true,
            active,
            state,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path();
        if !plist.exists() {
            return ServiceProbe::not_installed();
        }
        let ok = loaded_launchd_service().is_some();
        ServiceProbe {
            installed: true,
            active: ok,
            state: if ok {
                "active".into()
            } else {
                "inactive".into()
            },
        }
    }
    #[cfg(windows)]
    {
        win_service::probe()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        ServiceProbe {
            installed: false,
            active: false,
            state: "unsupported".into(),
        }
    }
}

pub fn status() -> anyhow::Result<()> {
    let p = probe();
    if !p.installed {
        println!("Tunnet service is not installed.");
        #[cfg(windows)]
        println!("Start it with `tunnet service start`");
        #[cfg(not(windows))]
        println!("Start it with `sudo tunnet service start`");
    } else if p.active {
        println!("running ({})", p.state);
    } else {
        println!("installed, not running ({})", p.state);
        #[cfg(windows)]
        println!("Start it with `tunnet service start`.");
        #[cfg(not(windows))]
        println!("Start it with `sudo tunnet service start`.");
    }
    Ok(())
}

/// After create / enroll / join: restart the service if installed.
pub fn reload_after_config(state_dir: Option<&str>) -> anyhow::Result<()> {
    let dir = resolve_state_dir(state_dir);
    let probe = probe();

    #[cfg(target_os = "linux")]
    {
        if !probe.installed {
            println!(
                "State written to {}. Start the agent with:\n  sudo tunnet service start",
                dir.display()
            );
            return Ok(());
        }
        if !is_root() {
            println!(
                "State written to {}.\nRun: sudo tunnet service restart",
                dir.display()
            );
            return Ok(());
        }
        let _ = run_cmd("systemctl", &["restart", SERVICE_NAME]);
        wait_for_local_api(std::time::Duration::from_secs(60))?;
        println!("Agent loading network from {}…", dir.display());
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        if !probe.installed {
            println!(
                "State written to {}. Start with: sudo tunnet service start",
                dir.display()
            );
            return Ok(());
        }
        if is_root() {
            // The daemon calls this too, and cannot stop while it waits.
            if probe.active {
                restart_command(ServiceManager::Launchd).run()?;
                wait_for_local_api(std::time::Duration::from_secs(60))?;
            } else {
                start(state_dir)?;
            }
            println!("Agent reloading from {}…", dir.display());
        } else {
            println!(
                "State written to {}.\nRun: sudo tunnet service restart",
                dir.display()
            );
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if probe.installed {
            if let Err(e) = install_inner(state_dir, false) {
                eprintln!("warning: refresh agent binary before reload: {e:#}");
            }
            let _ = win_service::stop_and_wait();
            win_service::start_and_wait()?;
            wait_for_local_api(std::time::Duration::from_secs(60))?;
            println!("Agent reloading from {}…", dir.display());
        } else {
            println!(
                "State written to {}. Start with: tunnet service start",
                dir.display()
            );
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (state_dir, dir, probe);
        Ok(())
    }
}

#[cfg(unix)]
pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_cmd(bin: &str, args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new(bin).args(args).status()?;
    if !status.success() {
        anyhow::bail!("{bin} {} failed with {status}", args.join(" "));
    }
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemdUnitPresence {
    Present,
    Missing,
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxStartAction {
    StartExisting,
    InstallAndStart,
}

#[cfg(any(test, target_os = "linux"))]
fn linux_start_action(presence: SystemdUnitPresence) -> LinuxStartAction {
    match presence {
        SystemdUnitPresence::Present => LinuxStartAction::StartExisting,
        SystemdUnitPresence::Missing => LinuxStartAction::InstallAndStart,
    }
}

#[cfg(any(test, target_os = "linux"))]
fn unit_presence_from_load_state(load_state: &str) -> Option<SystemdUnitPresence> {
    match load_state.trim() {
        "" => None,
        "not-found" => Some(SystemdUnitPresence::Missing),
        _ => Some(SystemdUnitPresence::Present),
    }
}

#[cfg(any(test, target_os = "linux"))]
fn unit_presence_in_dirs(dirs: &[&std::path::Path], unit_file: &str) -> SystemdUnitPresence {
    if dirs.iter().any(|dir| dir.join(unit_file).exists()) {
        SystemdUnitPresence::Present
    } else {
        SystemdUnitPresence::Missing
    }
}

#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

#[cfg(target_os = "linux")]
fn systemd_unit_presence() -> SystemdUnitPresence {
    let unit_file = format!("{SERVICE_NAME}.service");
    if let Ok(output) = std::process::Command::new("systemctl")
        .args(["show", "-p", "LoadState", "--value", &unit_file])
        .output()
        && output.status.success()
        && unit_presence_from_load_state(&String::from_utf8_lossy(&output.stdout))
            == Some(SystemdUnitPresence::Present)
    {
        return SystemdUnitPresence::Present;
    }
    let dirs: Vec<&std::path::Path> = SYSTEMD_UNIT_DIRS.iter().map(std::path::Path::new).collect();
    unit_presence_in_dirs(&dirs, &unit_file)
}

/// The state directory for the service: the chosen one, or else that in
/// `installed`, its present unit or plist.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn service_state_dir(chosen: Option<&str>, installed: Option<&str>) -> Option<String> {
    // The quotes can be around the whole assignment or around the value.
    let in_unit = |line: &str| {
        let variables = line.trim().strip_prefix("Environment=")?;
        let (before, value) = variables.rsplit_once("TUNNET_STATE_DIR=")?;
        let is_quote = |c: &char| ['"', '\''].contains(c);
        let around = before.chars().last().filter(is_quote);
        let inside = value.chars().next().filter(is_quote);
        let value = match (around, inside) {
            (Some(quote), _) => value.split(quote).next(),
            (None, Some(quote)) => value.split(quote).nth(1),
            (None, None) => value.split_whitespace().next(),
        };
        value.map(str::to_owned)
    };
    let in_plist = |plist: &str| {
        let (_, after) = plist.split_once("<key>TUNNET_STATE_DIR</key>")?;
        let value = after.trim_start().strip_prefix("<string>")?;
        Some(value.split_once("</string>")?.0.to_owned())
    };
    let kept = || {
        installed?
            .lines()
            // The last one counts for systemd.
            .rev()
            .find_map(in_unit)
            .or_else(|| in_plist(installed?))
    };
    let chosen = chosen.filter(|dir| !dir.is_empty()).map(str::to_owned);
    chosen.or_else(kept)
}

#[cfg(any(test, target_os = "linux"))]
pub fn render_systemd_unit(exe: &str, state_dir: Option<&str>) -> String {
    let dir = resolve_state_dir(state_dir).display().to_string();
    format!(
        "[Unit]\n\
         Description=Tunnet mesh agent\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=notify-reload\n\
         ExecStart={exe}\n\
         ExecReload=/bin/kill -HUP $MAINPID\n\
         Restart=always\n\
         RestartSec=2\n\
         KillMode=mixed\n\
         TimeoutStartSec=30\n\
         TimeoutStopSec=30\n\
         StateDirectory=tunnet\n\
         StateDirectoryMode=0711\n\
         RuntimeDirectory=tunnet\n\
         RuntimeDirectoryMode=0755\n\
         Environment=\"TUNNET_STATE_DIR={dir}\"\n\
         Environment=TUNNET_RUNTIME_DIR=/run/tunnet\n\
         Environment=TUNNET_SERVICE_MODE=1\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(target_os = "linux")]
const INSTALLED_UNIT: &str = "/etc/systemd/system/tunnet.service";

/// The unit or plist that this program writes, if it is there.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn installed_registration() -> Option<String> {
    #[cfg(target_os = "linux")]
    let path = INSTALLED_UNIT;
    #[cfg(target_os = "macos")]
    let path = launchd_plist_path();
    std::fs::read_to_string(path).ok()
}

#[cfg(target_os = "linux")]
fn install_systemd(exe: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    use anyhow::Context;
    let unit = render_systemd_unit(exe, state_dir);
    let path = std::path::Path::new(INSTALLED_UNIT);
    tunnet_common::persistence::atomic_write_shared(path, unit)
        .with_context(|| format!("write {}", path.display()))?;
    run_cmd("systemctl", &["daemon-reload"])?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_systemd() -> anyhow::Result<()> {
    let _ = run_cmd("systemctl", &["disable", SERVICE_NAME]);
    let path = std::path::Path::new(INSTALLED_UNIT);
    if path.exists() {
        std::fs::remove_file(path)?;
        let _ = run_cmd("systemctl", &["daemon-reload"]);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn launchd_plist_path() -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"))
}

/// What launchd says about the service, if it has loaded it.
#[cfg(target_os = "macos")]
fn loaded_launchd_service() -> Option<String> {
    let output = std::process::Command::new("launchctl")
        .args(["print", &format!("system/{LAUNCHD_LABEL}")])
        .output()
        .ok()?;
    let is_loaded = output.status.success();
    is_loaded.then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(any(test, target_os = "macos"))]
fn render_launchd_plist(exe: &str, state_dir: Option<&str>) -> String {
    let dir = resolve_state_dir(state_dir).display().to_string();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>2</integer>
  <key>EnvironmentVariables</key>
  <dict>
    <key>TUNNET_STATE_DIR</key>
    <string>{dir}</string>
  </dict>
</dict>
</plist>
"#
    )
}

#[cfg(target_os = "macos")]
fn install_launchd(exe: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    use anyhow::Context;
    let plist = render_launchd_plist(exe, state_dir);
    let path = launchd_plist_path();
    tunnet_common::persistence::atomic_write_shared(&path, plist)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_launchd() -> anyhow::Result<()> {
    let path = launchd_plist_path();
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_uses_tunnetd() {
        let unit = render_systemd_unit("/usr/bin/tunnetd", Some("/var/lib/tunnet"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("RestartSec=2"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("ExecStart=/usr/bin/tunnetd"));
        assert!(!unit.contains(" run"));
        assert!(unit.contains("Type=notify-reload"));
        assert!(unit.contains("TimeoutStartSec=30"));
        assert!(unit.contains("ExecReload=/bin/kill -HUP $MAINPID"));
        assert!(unit.contains("TUNNET_STATE_DIR=/var/lib/tunnet"));
        assert!(unit.contains("StateDirectory=tunnet"));
        // Others can open what is for them by its name, and cannot list the rest.
        assert!(unit.contains("StateDirectoryMode=0711"));
        assert!(unit.contains("RuntimeDirectory=tunnet"));
        assert!(unit.contains("RuntimeDirectoryMode=0755"));
        assert!(unit.contains("TUNNET_RUNTIME_DIR=/run/tunnet"));
        assert!(unit.contains("TUNNET_SERVICE_MODE=1"));
    }

    #[test]
    fn systemd_unit_defaults_system_state_dir() {
        let unit = render_systemd_unit("/usr/bin/tunnetd", None);
        let expected = format!("TUNNET_STATE_DIR={}", system_state_dir().display());
        assert!(unit.contains(&expected), "unit missing {expected}: {unit}");
    }

    /// `service start` does not replace a running daemon.
    #[test]
    fn nobody_takes_a_running_earlier_version_for_the_new_one() {
        let restart = format!("`{SUDO}tunnet service restart`");
        let start = format!("`{SUDO}tunnet service start`");

        let dir = std::path::Path::new("/srv/tunnet");
        let installed = installed_message(dir, true);
        assert!(installed.contains(&restart), "{installed}");
        assert!(!installed.contains(&start), "{installed}");
        let installed = installed_message(dir, false);
        assert!(installed.contains(&start), "{installed}");

        let started = running_message(Asked::Start, "0.10.5", "0.11.0");
        for part in ["0.10.5", "0.11.0", &restart] {
            assert!(started.contains(part), "{started}");
        }
        // Another restart would not help: the service starts another program.
        let restarted = running_message(Asked::Restart, "0.10.5", "0.11.0");
        for part in ["0.10.5", "0.11.0", "tunnet service install`"] {
            assert!(restarted.contains(part), "{restarted}");
        }
        for asked in [Asked::Start, Asked::Restart] {
            let same = running_message(asked, "0.11.0", "0.11.0");
            assert_eq!(same, "Service is running (v0.11.0).");
        }
    }

    #[test]
    fn a_reset_wipes_the_state_that_the_service_uses() {
        let system = system_state_dir();
        let chosen = std::path::PathBuf::from("/srv/tunnet");

        let both = [system.clone(), chosen.clone()];
        assert_eq!(dirs_to_reset(None, Some("/srv/tunnet")), both);
        assert_eq!(dirs_to_reset(Some(""), Some("/srv/tunnet")), both);
        for of_service in [None, system.to_str()] {
            let dirs = dirs_to_reset(None, of_service);
            assert_eq!(dirs, std::slice::from_ref(&system));
        }
        assert_eq!(dirs_to_reset(Some("/srv/tunnet"), Some("/other")), [chosen]);
    }

    /// `sudo` drops `TUNNET_STATE_DIR`, and an installation by hand does not name the
    /// directory again.
    #[test]
    fn a_new_registration_keeps_the_state_directory_of_the_service() {
        let unit = render_systemd_unit("/usr/bin/tunnetd", Some("/srv/tunnet"));
        let quoted = unit.replace(
            "Environment=TUNNET_STATE_DIR=/srv/tunnet",
            "Environment=\"TUNNET_STATE_DIR=/srv/tunnet\"",
        );
        let plist = render_launchd_plist("/usr/local/bin/tunnetd", Some("/srv/tunnet"));
        for installed in [&unit, &quoted, &plist] {
            let keep = |chosen| service_state_dir(chosen, Some(installed));
            assert_eq!(keep(None).as_deref(), Some("/srv/tunnet"), "{installed}");
            assert_eq!(keep(Some("")).as_deref(), Some("/srv/tunnet"));
            assert_eq!(keep(Some("/other")).as_deref(), Some("/other"));
        }
        // As in a unit that a person changed. The last one counts for systemd.
        let of = |lines: &str| service_state_dir(None, Some(lines));
        for (lines, dir) in [
            ("Environment=TUNNET_STATE_DIR=\"/srv/x\"", "/srv/x"),
            ("Environment=TUNNET_STATE_DIR='/srv/x y'", "/srv/x y"),
            ("Environment=A=1 TUNNET_STATE_DIR=/srv/x B=2", "/srv/x"),
            (
                "Environment=A=1 'TUNNET_STATE_DIR=/srv/x y' B=2",
                "/srv/x y",
            ),
            (
                "Environment=TUNNET_STATE_DIR=/a\nEnvironment=TUNNET_STATE_DIR=/b",
                "/b",
            ),
        ] {
            assert_eq!(of(lines).as_deref(), Some(dir), "{lines}");
        }
        // systemd takes only the first word if there are no quotes.
        let unit = render_systemd_unit("/usr/bin/tunnetd", Some("/srv/my dir"));
        assert!(
            unit.contains("\nEnvironment=\"TUNNET_STATE_DIR=/srv/my dir\"\n"),
            "{unit}"
        );
        assert_eq!(of(&unit).as_deref(), Some("/srv/my dir"));
        assert_eq!(service_state_dir(None, None), None);
        assert_eq!(service_state_dir(None, Some("[Unit]\n")), None);
    }

    #[test]
    fn load_state_maps_unit_presence() {
        assert_eq!(
            unit_presence_from_load_state("loaded\n"),
            Some(SystemdUnitPresence::Present)
        );
        assert_eq!(
            unit_presence_from_load_state("masked"),
            Some(SystemdUnitPresence::Present)
        );
        assert_eq!(
            unit_presence_from_load_state("not-found\n"),
            Some(SystemdUnitPresence::Missing)
        );
        assert_eq!(unit_presence_from_load_state("   \n"), None);
    }

    #[test]
    fn unit_presence_checks_any_systemd_unit_dir() {
        let base =
            std::env::temp_dir().join(format!("tunnet-service-unit-dirs-{}", std::process::id()));
        let etc_dir = base.join("etc-systemd");
        let usr_dir = base.join("usr-lib-systemd");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::create_dir_all(&usr_dir).unwrap();

        let dirs = [etc_dir.as_path(), usr_dir.as_path()];
        assert_eq!(
            unit_presence_in_dirs(&dirs, "tunnet.service"),
            SystemdUnitPresence::Missing
        );
        assert_eq!(
            linux_start_action(unit_presence_in_dirs(&dirs, "tunnet.service")),
            LinuxStartAction::InstallAndStart
        );

        std::fs::write(usr_dir.join("tunnet.service"), "[Unit]\n").unwrap();
        assert_eq!(
            unit_presence_in_dirs(&dirs, "tunnet.service"),
            SystemdUnitPresence::Present
        );
        assert_eq!(
            linux_start_action(unit_presence_in_dirs(&dirs, "tunnet.service")),
            LinuxStartAction::StartExisting
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
