//! Windows SCM integration for `tunnetd --service`.

#![cfg(windows)]

use std::ffi::OsString;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tunnet_common::installation::Installation;
use tunnet_core::StatePaths;
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;

use crate::daemon::DaemonCli;

pub const SERVICE_NAME: &str = "tunnet";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

define_windows_service!(ffi_service_main, service_main);

/// Enter the SCM dispatcher. Blocks until the service stops.
/// Must be called from the process entry point before a tokio runtime is built.
pub fn run_as_service() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("StartServiceCtrlDispatcher failed (run via `tunnet service start`, not console)")
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        eprintln!("tunnet service failed: {e:#}");
    }
}

fn run_service() -> anyhow::Result<()> {
    let (shutdown_tx, shutdown_rx) = mpsc::channel();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("RegisterServiceCtrlHandler")?;
    status_handle
        .set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(30),
            process_id: None,
        })
        .context("report StartPending")?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("create tokio runtime")?;

    let token = CancellationToken::new();

    let exit = runtime.block_on(async {
        let app_token = token.clone();
        let status_handle_stop = status_handle;
        tokio::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || shutdown_rx.recv()).await;
            token.cancel();
            let _ = status_handle_stop.set_service_status(ServiceStatus {
                service_type: SERVICE_TYPE,
                current_state: ServiceState::StopPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 1,
                wait_hint: Duration::from_secs(30),
                process_id: None,
            });
        });

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let mut agent = std::pin::pin!(run_agent_service(app_token, ready_tx));

        let mut checkpoint = 1u32;
        let mut ready_rx = ready_rx;
        loop {
            tokio::select! {
                result = &mut agent => {
                    return result;
                }
                ready = &mut ready_rx => {
                    if ready.is_err() {
                        tracing::warn!("agent exited before signaling Local API ready");
                    }
                    let _ = status_handle.set_service_status(ServiceStatus {
                        service_type: SERVICE_TYPE,
                        current_state: ServiceState::Running,
                        controls_accepted: ServiceControlAccept::STOP
                            | ServiceControlAccept::SHUTDOWN,
                        exit_code: ServiceExitCode::Win32(0),
                        checkpoint: 0,
                        wait_hint: Duration::default(),
                        process_id: None,
                    });
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    checkpoint = checkpoint.saturating_add(1);
                    let _ = status_handle.set_service_status(ServiceStatus {
                        service_type: SERVICE_TYPE,
                        current_state: ServiceState::StartPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::Win32(0),
                        checkpoint,
                        wait_hint: Duration::from_secs(30),
                        process_id: None,
                    });
                }
            }
        }

        agent.await
    });

    if let Err(ref e) = exit {
        log(&format!("FATAL: {e:#}"));
    }

    let win32_exit = if exit.is_ok() { 0 } else { 1 };
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(win32_exit),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    exit
}

async fn run_agent_service(
    shutdown: CancellationToken,
    on_ready: tokio::sync::oneshot::Sender<()>,
) -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();
    // SAFETY: service entry; no concurrent env readers yet.
    unsafe { std::env::set_var("TUNNET_SERVICE_MODE", "1") };
    // Do not pass `--service` here: main already routed us into the SCM path.
    // Parsing only daemon options avoids clap aborting before Local API binds.
    let cli = DaemonCli::parse_from(std::env::args().filter(|a| a != "--service"));
    if correct_service(&cli)? {
        log(
            "An older program, such as a desktop app, had the service run a copy of Tunnet in \
             another directory. The service starts again from its own directory now. If you \
             chose a state directory, set it again with `tunnet service install`",
        );
        // Whoever starts the service looks ten times a second whether it runs, and
        // then waits until it answers. The app would start it from the copy again
        // and again if it only saw it end.
        let _ = on_ready.send(());
        let seen = tokio::time::sleep(Duration::from_secs(1));
        if shutdown.run_until_cancelled(seen).await.is_none() {
            return Ok(());
        }
        // Windows starts a service again if it ends without saying so, and then
        // runs the program that it is registered with by now.
        std::process::exit(1);
    }
    // Own the log worker guard past daemon shutdown so the error below flushes.
    let _log_guard = crate::daemon::prepare(&cli)?;

    let result = crate::daemon::run_with_shutdown(
        cli.run,
        cli.state_dir.as_deref(),
        Some(shutdown),
        Some(on_ready),
    )
    .await;
    if let Err(ref e) = result {
        tracing::error!(error = %e, "agent service exiting with error");
        log(&format!("FATAL: {e:#}"));
    }
    result
}

/// Whether the service has to start again, because it ran a copy of the installed
/// program.
fn correct_service(cli: &DaemonCli) -> anyhow::Result<bool> {
    let paths = StatePaths::resolve(cli.state_dir.as_deref());
    let service = tunnet_service::InstalledService::new(paths.root());
    let running = std::env::current_exe()?;
    let installation = Installation::system();
    let corrected = installation.correct_service(&service, &running)?;
    if corrected && let Err(error) = installation.note_copy(&running) {
        log(&format!(
            "{} is not cleaned up: {error:#}",
            running.display()
        ));
    }
    Ok(corrected)
}

/// Writes to the log of the service, or to that of an earlier version if this one
/// has no state directory yet.
fn log(line: &str) {
    let Installation { old_dir, .. } = Installation::system();
    let _ = append_service_log(&StatePaths::system_dir(), line)
        .or_else(|_| append_service_log(&old_dir, line));
}

/// Writes to the log in `dir` without the logger, which may not have started.
pub(crate) fn append_service_log(dir: &Path, line: &str) -> std::io::Result<()> {
    tunnet_common::windows_security::append_line(dir, "service.log", line)
}
