//! Windows Service Control Manager integration for `tunnet-service`.

#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use tunnet_common::installation::Service;
use tunnet_common::windows_security::system_program;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    ERROR_PROCESS_ABORTED, ERROR_SERVICE_DOES_NOT_EXIST, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use crate::paths::system_state_dir;
use crate::{ServiceProbe, ServiceProbe as Probe};

pub const SERVICE_NAME: &str = "tunnet";
const SERVICE_DISPLAY_NAME: &str = "Tunnet Agent";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

pub fn service_log_path() -> PathBuf {
    system_state_dir().join("service.log")
}

/// The service of this machine.
pub struct InstalledService {
    state_dir: PathBuf,
    /// A process that has to end too when it stops.
    daemon: Option<u32>,
}

impl InstalledService {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.into(),
            daemon: None,
        }
    }

    pub fn with_daemon(self, daemon: u32) -> Self {
        Self {
            daemon: Some(daemon),
            ..self
        }
    }
}

impl Service for InstalledService {
    fn program(&self) -> anyhow::Result<Option<PathBuf>> {
        let config = match open_service(ServiceAccess::QUERY_CONFIG).and_then(|s| s.query_config())
        {
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
            {
                return Ok(None);
            }
            config => config.context("ask for the program of the tunnet service")?,
        };
        let command = config.executable_path.to_string_lossy();
        let program = tunnet_common::state_dir::program_of_service(&command);
        Ok(program.map(PathBuf::from))
    }

    fn stop(&self) -> anyhow::Result<bool> {
        let status = open_service(ServiceAccess::QUERY_STATUS).and_then(|s| s.query_status());
        let status = status.ok();
        let running = status.as_ref().and_then(|status| status.process_id);
        let process = self.daemon.or(running).map(RunningProcess::open);
        stop_and_wait()?;
        if let Some(process) = process {
            process.wait_until_it_ends()?;
        }
        Ok(status.is_some_and(|status| status.current_state != ServiceState::Stopped))
    }

    fn use_program(&self, program: &Path) -> anyhow::Result<()> {
        install(program, &self.state_dir)
    }

    /// Returns once it answers.
    fn start(&self) -> anyhow::Result<()> {
        start_and_wait()?;
        crate::wait_for_local_api(Duration::from_secs(60))
    }
}

/// `None` in it if the process has already ended.
struct RunningProcess(Option<OwnedHandle>);

impl RunningProcess {
    fn open(id: u32) -> Self {
        // SAFETY: a handle that is not null is new, and `OwnedHandle` closes it.
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, id);
            Self((!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle)))
        }
    }

    fn wait_until_it_ends(self) -> anyhow::Result<()> {
        let Some(process) = self.0 else {
            return Ok(());
        };
        // SAFETY: the handle is open.
        let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), 30_000) };
        anyhow::ensure!(waited == WAIT_OBJECT_0, "tunnetd does not end");
        Ok(())
    }
}

/// Sets or removes the variable that tells clients which state directory was
/// chosen.
fn set_state_dir_variable(state_dir: &Path) {
    const ENVIRONMENT: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    let is_chosen = state_dir != system_state_dir();
    let mut command;
    // SAFETY: no other thread of this process reads the environment yet.
    unsafe {
        if is_chosen {
            std::env::set_var("TUNNET_STATE_DIR", state_dir);
            command = std::process::Command::new(system_program("setx.exe"));
            command.arg("TUNNET_STATE_DIR").arg(state_dir).arg("/M");
        } else {
            std::env::remove_var("TUNNET_STATE_DIR");
            command = std::process::Command::new(system_program("reg.exe"));
            command.args(["delete", ENVIRONMENT, "/v", "TUNNET_STATE_DIR", "/f"]);
        }
    }
    let _ = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn install(exe: &Path, state_dir: &Path) -> anyhow::Result<()> {
    ensure_elevated()?;
    set_state_dir_variable(state_dir);
    register(SERVICE_NAME, exe)
}

/// Registers the service `name`, or changes what it runs.
fn register(name: &str, exe: &Path) -> anyhow::Result<()> {
    let manager =
        open_scm_admin(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service_info = ServiceInfo {
        name: OsString::from(name),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: SERVICE_TYPE,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.into(),
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    // Windows wants the right to start a service from whoever has it restarted.
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START;
    let service = match manager.open_service(name, access) {
        Ok(service) => {
            service
                .change_config(&service_info)
                .context("update existing tunnet service config")?;
            service
        }
        Err(_) => manager
            .create_service(&service_info, access)
            .context("create tunnet service")?,
    };
    let _ = service.set_description("Tunnet mesh agent");
    // For a daemon that crashes. Nothing else depends on it.
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(2),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::ZERO),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart]),
        })
        .context("have Windows start the tunnet service again if it ends")
}

pub fn uninstall() -> anyhow::Result<()> {
    let manager = open_scm_admin(ServiceManagerAccess::CONNECT)?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::DELETE | ServiceAccess::STOP)
        .context("open tunnet service")?;
    let _ = service.stop();
    let _ = wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(30));
    service.delete().context("delete tunnet service")?;
    Ok(())
}

pub fn probe() -> Probe {
    match open_service(ServiceAccess::QUERY_STATUS) {
        Ok(service) => match service.query_status() {
            Ok(status) => {
                let active = matches!(status.current_state, ServiceState::Running);
                let state = match status.current_state {
                    ServiceState::Stopped => "inactive",
                    ServiceState::StartPending => "starting",
                    ServiceState::StopPending => "stopping",
                    ServiceState::Running => "active",
                    ServiceState::ContinuePending => "continuing",
                    ServiceState::PausePending => "pausing",
                    ServiceState::Paused => "paused",
                };
                ServiceProbe {
                    installed: true,
                    active,
                    state: state.into(),
                }
            }
            Err(_) => ServiceProbe {
                installed: true,
                active: false,
                state: "unknown".into(),
            },
        },
        Err(_) => ServiceProbe::not_installed(),
    }
}

pub fn start_and_wait() -> anyhow::Result<()> {
    let service = open_service_admin(ServiceAccess::QUERY_STATUS | ServiceAccess::START)
        .context("open tunnet service (is it installed? run `tunnet service start`)")?;
    let status = service
        .query_status()
        .context("query tunnet service status")?;
    match status.current_state {
        ServiceState::Running => return Ok(()),
        ServiceState::StartPending => {}
        ServiceState::StopPending => {
            wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(30))
                .context("wait for tunnet service to finish stopping before start")?;
            service.start::<&str>(&[]).context("start tunnet service")?;
        }
        _ => {
            service.start::<&str>(&[]).context("start tunnet service")?;
        }
    }
    wait_for_running(&service, Duration::from_secs(90))?;
    Ok(())
}

fn wait_for_running(
    service: &windows_service::service::Service,
    timeout: Duration,
) -> anyhow::Result<()> {
    use windows_service::service::ServiceExitCode;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        let status = service.query_status().context("query service status")?;
        match status.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => {
                let win32 = match status.exit_code {
                    ServiceExitCode::Win32(c) => c,
                    ServiceExitCode::ServiceSpecific(c) => c,
                };
                let log = service_log_path();
                let why = match win32 {
                    ERROR_PROCESS_ABORTED => {
                        " Its process ended without a word, which Windows notes in the \
                         Application log of the Event Viewer."
                    }
                    _ => "",
                };
                anyhow::bail!(
                    "tunnet service exited during startup (win32={win32}).{why}\n\
                     Check {} or run interactively:\n\
                       tunnetd\n",
                    log.display()
                );
            }
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for tunnet service to become Running (last state: {:?}).\n\
                 Check {} for details.",
                status.current_state,
                service_log_path().display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn stop_and_wait() -> anyhow::Result<()> {
    if !probe().installed {
        return Ok(());
    }
    let service = open_service_admin(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
        .context("cannot stop tunnet service")?;
    let status = service
        .query_status()
        .context("query tunnet service status")?;
    match status.current_state {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => {}
        _ => {
            service.stop().context("stop tunnet service")?;
        }
    }
    wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(45))
        .context("wait for tunnet service to reach Stopped")?;
    Ok(())
}

fn open_scm_admin(access: ServiceManagerAccess) -> anyhow::Result<ServiceManager> {
    let access = access | ServiceManagerAccess::CREATE_SERVICE;
    match ServiceManager::local_computer(None::<&str>, access) {
        Ok(manager) => Ok(manager),
        Err(_) => {
            relaunch_elevated()?;
            unreachable!("relaunch_elevated exits on success")
        }
    }
}

pub fn ensure_elevated() -> anyhow::Result<()> {
    let _manager = open_scm_admin(ServiceManagerAccess::CONNECT)?;
    Ok(())
}

/// Relaunch via UAC when this process is not elevated.
/// Used for Local API lifecycle commands (reset / enroll / create).
pub fn ensure_process_elevated() -> anyhow::Result<()> {
    if crate::is_admin() {
        return Ok(());
    }
    relaunch_elevated()?;
    unreachable!("relaunch_elevated exits on success")
}

fn open_service(
    access: ServiceAccess,
) -> windows_service::Result<windows_service::service::Service> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    manager.open_service(SERVICE_NAME, access)
}

fn open_service_admin(access: ServiceAccess) -> anyhow::Result<windows_service::service::Service> {
    let manager = open_scm_admin(ServiceManagerAccess::CONNECT)?;
    manager
        .open_service(SERVICE_NAME, access)
        .context("open tunnet service")
}

fn relaunch_elevated() -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("resolve current executable")?;
    let out_file = std::env::temp_dir().join(format!("tunnet-elevated-{}.log", std::process::id()));
    let _ = std::fs::File::create(&out_file);

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    args.insert(0, out_file.to_string_lossy().into_owned());
    args.insert(0, "--tunnet-elevation-output".to_string());

    let hint = format!(
        "tunnet {}",
        std::env::args()
            .skip(1)
            .map(quote_cmd_arg)
            .collect::<Vec<_>>()
            .join(" ")
    );

    let exit_code = shell_execute_elevated(&exe, &args, Some(&hint))?;

    // Stream captured output from the elevated child (written via SetStdHandle).
    let mut offset = 0u64;
    let mut chunk = Vec::new();
    let mut captured = Vec::new();
    drain_capture_buf(&out_file, &mut offset, &mut chunk, &mut captured);
    if !captured.is_empty() {
        let mut stdout = std::io::stdout();
        let _ = std::io::Write::write_all(&mut stdout, &captured);
        let _ = std::io::Write::flush(&mut stdout);
    }
    let _ = std::fs::remove_file(&out_file);
    std::process::exit(exit_code);
}

/// Launch `exe` with `args` via UAC (`runas`) and wait for exit.
///
/// Unlike [`ensure_process_elevated`], this does **not** exit the calling process - suitable for GUI hosts.
pub fn run_elevated(
    exe: &std::path::Path,
    args: &[impl AsRef<std::ffi::OsStr>],
) -> anyhow::Result<i32> {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.as_ref().to_string_lossy().into_owned())
        .collect();
    let hint = format!(
        "{} {}",
        exe.display(),
        args.iter()
            .map(|a| quote_cmd_arg(a.clone()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    shell_execute_elevated(exe, &args, Some(&hint))
}

fn shell_execute_elevated(
    exe: &std::path::Path,
    args: &[String],
    hint: Option<&str>,
) -> anyhow::Result<i32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HWND, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    let args_str = args
        .iter()
        .cloned()
        .map(quote_cmd_arg)
        .collect::<Vec<_>>()
        .join(" ");
    let hint = hint.unwrap_or("elevated command");

    let verb: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let parameters: Vec<u16> = std::ffi::OsStr::new(&args_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = 0 as HWND;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.nShow = 0;

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 || info.hProcess.is_null() {
        anyhow::bail!(
            "UAC elevation failed or was cancelled.\n\
             Run manually in an elevated Command Prompt:\n  \
             {hint}"
        );
    }

    loop {
        let wait = unsafe { WaitForSingleObject(info.hProcess, 50) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
    }

    let exit_code = unsafe {
        let mut exit_code: u32 = 1;
        GetExitCodeProcess(info.hProcess, &mut exit_code);
        CloseHandle(info.hProcess);
        exit_code
    };

    Ok(exit_code as i32)
}

fn drain_capture_buf(
    path: &std::path::Path,
    offset: &mut u64,
    chunk: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut f) = std::fs::File::open(path) else {
        return;
    };
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    chunk.clear();
    if f.read_to_end(chunk).is_ok() && !chunk.is_empty() {
        out.extend_from_slice(chunk);
        *offset += chunk.len() as u64;
    }
}

fn quote_cmd_arg(arg: String) -> String {
    if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg
    }
}

fn wait_for_state(
    service: &windows_service::service::Service,
    want: ServiceState,
    timeout: Duration,
) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let status = service.query_status().context("query service status")?;
        if status.current_state == want {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for tunnet service to become {:?} (last state: {:?})",
                want,
                status.current_state
            );
        }
        let sleep = status
            .wait_hint
            .min(Duration::from_secs(2))
            .max(Duration::from_millis(200));
        std::thread::sleep(sleep);
    }
}

use std::sync::OnceLock;

const ELEVATION_OUTPUT_FLAG: &str = "--tunnet-elevation-output";

static FILTERED_ARGS: OnceLock<Vec<String>> = OnceLock::new();

/// Args for clap after stripping the elevation capture flag (call after [`setup_elevation_capture`]).
pub fn args_for_clap() -> Vec<String> {
    FILTERED_ARGS
        .get()
        .cloned()
        .unwrap_or_else(|| std::env::args().collect())
}

/// Capture stdout/stderr of an elevated relaunch into a temp file, then strip the flag from argv.
/// Must run before clap parses args.
pub fn setup_elevation_capture() {
    let mut args: Vec<String> = std::env::args().collect();
    let path = take_elevation_output_path(&mut args);
    let _ = FILTERED_ARGS.set(args);

    let Some(path) = path else {
        return;
    };

    let file = match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        Ok(f) => f,
        Err(_) => return,
    };

    unsafe {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{
            STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        };
        let handle = file.as_raw_handle();
        SetStdHandle(STD_OUTPUT_HANDLE, handle);
        SetStdHandle(STD_ERROR_HANDLE, handle);
    }

    std::mem::forget(file);

    let _ = std::thread::Builder::new()
        .name("elevation-flush".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(20));
                let _ = std::io::Write::flush(&mut std::io::stdout());
                let _ = std::io::Write::flush(&mut std::io::stderr());
            }
        });
}

fn take_elevation_output_path(args: &mut Vec<String>) -> Option<String> {
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == ELEVATION_OUTPUT_FLAG {
            if i + 1 < args.len() {
                let path = args[i + 1].clone();
                args.drain(i..=i + 1);
                return Some(path);
            }
            args.remove(i);
            return None;
        }
        if let Some(path) = arg.strip_prefix(&format!("{ELEVATION_OUTPUT_FLAG}=")) {
            let path = path.to_string();
            args.remove(i);
            return Some(path);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_starts_the_service_again_if_it_ends() {
        if !crate::is_admin() {
            assert!(std::env::var_os("CI").is_none(), "run this elevated");
            return;
        }
        let name = format!("tunnet-test-{}", std::process::id());
        // Changes it the second time.
        let registered = [(); 2].map(|()| register(&name, &system_program("hostname.exe")));
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT);
        let access = ServiceAccess::QUERY_CONFIG | ServiceAccess::DELETE;
        let service = manager.unwrap().open_service(&name, access).unwrap();
        let actions = service.get_failure_actions();
        service.delete().unwrap();

        assert!(registered.iter().all(Result::is_ok), "{registered:?}");
        let actions = actions.unwrap().actions.unwrap_or_default();
        let kinds: Vec<_> = actions.iter().map(|action| action.action_type).collect();
        assert_eq!(kinds, [ServiceActionType::Restart]);
    }
}
