//! Daemon entry (`tunnetd`) - run args and agent lifecycle.

use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;
use tunnet_core::{PersistedState, StatePaths};

use crate::auto_update::PendingCheck;
use crate::runtime::{AgentConfig, AgentRuntime};
use crate::update_host::UpdateHost;

#[derive(Parser, Debug)]
#[command(
    name = "tunnetd",
    about = "Tunnet mesh agent daemon",
    version = env!("CARGO_PKG_VERSION")
)]
pub struct DaemonCli {
    #[arg(long, env = "TUNNET_STATE_DIR")]
    pub state_dir: Option<String>,
    #[arg(long, env = "TUNNET_JSON_LOGS")]
    pub json_logs: bool,
    #[cfg(windows)]
    #[arg(long, hide = true)]
    pub service: bool,
    #[command(flatten)]
    pub run: RunArgs,
}

#[derive(Parser, Debug)]
pub struct RunArgs {
    #[arg(long, env = "TUNNET_IFNAME", default_value = "tunnet0")]
    pub ifname: String,
    #[cfg(feature = "managed")]
    #[arg(long, env = "TUNNET_POLL_SECS", default_value_t = 30)]
    pub poll_secs: u64,
    #[arg(long, env = "TUNNET_METRICS_BIND", default_value = "127.0.0.1:9100")]
    pub metrics_bind: String,
    #[arg(long, env = "TUNNET_DISABLE_GOSSIP")]
    pub disable_gossip: bool,
    #[arg(long, env = "TUNNET_RECORDER")]
    pub recorder: bool,
    #[arg(long, env = "TUNNET_NO_MDNS")]
    pub no_mdns: bool,
    #[arg(long, env = "TUNNET_RELAY_MODE")]
    pub relay_mode: Option<String>,
    #[arg(long, env = "TUNNET_RELAY_URLS")]
    pub relay_urls: Option<String>,
    /// Run with a relay policy looser than the Direct network's instead of
    /// refusing to start (one-off form of `network.allow-relay-divergence`).
    #[arg(long, env = "TUNNET_ALLOW_RELAY_DIVERGENCE")]
    pub allow_relay_divergence: bool,
    #[arg(long, env = "TUNNET_KEEP_ALIVE")]
    pub keep_alive: bool,
    #[arg(long, env = "TUNNET_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
    /// Name this node presents to peers.
    ///
    /// Falls back to `HOSTNAME`/`COMPUTERNAME`, then the machine's hostname.
    #[arg(skip)]
    pub hostname: Option<String>,
}

/// Starts logging, after making sure that only administrators can use what a
/// privileged daemon uses. Comes before everything that reads or writes there.
pub fn prepare(
    cli: &DaemonCli,
) -> anyhow::Result<Option<tracing_appender::non_blocking::WorkerGuard>> {
    #[cfg(windows)]
    if tunnet_core::ProcessRights::current() == tunnet_core::ProcessRights::Privileged {
        use tunnet_common::installation::{Installation, require_closed};

        let installation = Installation::system();
        let paths = StatePaths::resolve(cli.state_dir.as_deref());
        let service = tunnet_service::InstalledService::new(paths.root());
        let earlier = installation.earlier_version(&service, paths.root())?;
        anyhow::ensure!(
            earlier.is_none(),
            "an earlier version is installed. Install this one with `tunnet service install` \
             first, which takes over its networks"
        );
        // The first one also has the log if the state is elsewhere.
        for dir in [&installation.state_dir(), paths.root()] {
            require_closed(dir)?;
        }
    }
    let guard = init_logging(cli);
    #[cfg(windows)]
    if tunnet_core::ProcessRights::current() == tunnet_core::ProcessRights::Privileged
        && let Some(message) = tunnet_service::state_not_taken_over()
    {
        tracing::warn!("{message}");
    }
    Ok(guard)
}

fn init_logging(cli: &DaemonCli) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    #[cfg(windows)]
    if std::env::var_os("TUNNET_SERVICE_MODE").is_some() {
        return init_service_logging(filter);
    }

    let sub = tracing_subscriber::fmt().with_env_filter(filter);
    if cli.json_logs {
        let _ = sub.json().try_init();
    } else {
        let _ = sub.try_init();
    }
    None
}

/// Windows service log sink with a hard disk budget.
///
/// `service.log` is size-rotated with gzip compression and a fixed file count,
/// so disk usage is bounded regardless of event rate. The non-blocking layer
/// drops lines instead of stalling dataplane threads when the disk is slow.
/// The returned guard owns the background writer: dropping it flushes the
/// remaining lines, so the service runner holds it for process lifetime.
#[cfg(windows)]
fn init_service_logging(
    filter: tracing_subscriber::EnvFilter,
) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    // 8 MiB × (1 active + 10 rotated, compressed) ≈ ≤ 88 MiB on disk worst case.
    const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
    const MAX_FILES: usize = 10;
    const QUEUE_LINES: usize = 8192;

    let path = tunnet_core::StatePaths::system_dir().join("service.log");
    let (writer, guard) = service_log_pipeline(&path, MAX_FILE_BYTES, MAX_FILES, QUEUE_LINES);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(writer)
        .try_init();
    if let Err(error) = send_errors_to(&path) {
        tracing::warn!(%error, "a panic will not be in this log");
    }
    Some(guard)
}

/// Appends what this process writes to its error stream, which a service does
/// not have, to the file at `path`. That includes the message of a stack that is
/// used up, and that of a panic, also if the log has been rotated by then.
#[cfg(windows)]
fn send_errors_to(path: &std::path::Path) -> std::io::Result<()> {
    set_error_stream(path)?;
    let path = path.to_path_buf();
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = set_error_stream(&path);
        report(info);
    }));
    Ok(())
}

#[cfg(windows)]
fn set_error_stream(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};

    let log = std::fs::File::options()
        .append(true)
        .create(true)
        .open(path)?;
    // SAFETY: nobody closes the handle, so it stays valid.
    match unsafe { SetStdHandle(STD_ERROR_HANDLE, log.into_raw_handle()) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Size-rotated file appender behind a bounded lossy queue.
#[cfg(any(windows, test))]
fn service_log_pipeline(
    path: &std::path::Path,
    max_file_bytes: usize,
    max_files: usize,
    queue_lines: usize,
) -> (
    tracing_appender::non_blocking::NonBlocking,
    tracing_appender::non_blocking::WorkerGuard,
) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let appender = file_rotate::FileRotate::new(
        path,
        file_rotate::suffix::AppendCount::new(max_files),
        file_rotate::ContentLimit::Bytes(max_file_bytes),
        file_rotate::compression::Compression::OnRotate(0),
        None,
    );
    tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(true)
        .buffered_lines_limit(queue_lines)
        .finish(appender)
}

fn paths(cli_state_dir: Option<&str>) -> StatePaths {
    StatePaths::resolve(cli_state_dir)
}

pub async fn run(state_dir: Option<&str>, args: RunArgs) -> anyhow::Result<()> {
    run_with_shutdown(args, state_dir, None, None).await
}

pub async fn run_with_shutdown(
    args: RunArgs,
    state_dir: Option<&str>,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    on_ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> anyhow::Result<()> {
    let paths = paths(state_dir);
    paths.ensure()?;

    let config = agent_config(args, &paths);
    run_daemon(config, UpdateHost::current(paths)?, shutdown, on_ready).await
}

/// Runs the agent, under the health check of a pending update if there is one.
async fn run_daemon(
    config: AgentConfig,
    host: UpdateHost,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    on_ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> anyhow::Result<()> {
    let check = match crate::auto_update::check_pending(&host) {
        Ok(check) => check,
        Err(error) => {
            let error = error.context("a pending update can be neither confirmed nor undone");
            crate::core_update::report_failure(&host.paths, &error).await;
            PendingCheck::NothingPending
        }
    };
    #[cfg(unix)]
    if !matches!(check, PendingCheck::RolledBack) {
        let policy = tunnet_core::SealPolicy::from_env_and_flag(config.no_encrypt_state);
        let taken = crate::key_of_v0_10_5::take(&host, policy).await;
        if taken && !matches!(check, PendingCheck::OnTrial(_)) {
            // It was only needed for this. A record that cannot be deleted would
            // have a later start go back.
            crate::unit_swap::drop_previous(&host.paths);
        }
    }
    #[cfg(windows)]
    let installation = host.installation;
    let paths = host.paths;
    let loaded = Arc::new(Notify::new());
    // In a task, because the thread that this runs on can have a small stack:
    // Windows gives 1 MiB to that of a service. A load that blocks its thread
    // cannot keep a trial from ending either.
    let agent = {
        let (paths, loaded) = (paths.clone(), loaded.clone());
        || {
            AbortOnDropHandle::new(tokio::spawn(run_agent(
                config, paths, shutdown, on_ready, loaded,
            )))
        }
    };
    match check {
        #[cfg(not(windows))]
        PendingCheck::NothingPending => outcome(agent().await),
        // As long as an update would be on trial after one by hand.
        #[cfg(windows)]
        PendingCheck::NothingPending => {
            let finish = async {
                loaded.notified().await;
                let window = crate::auto_update::HEALTH_WINDOW_SECS;
                tokio::time::sleep(std::time::Duration::from_secs(window)).await;
                let service = tunnet_service::InstalledService::new(paths.root());
                crate::core_update::finish_move(installation, service, paths.clone()).await;
                std::future::pending().await
            };
            tokio::select! {
                result = agent() => outcome(result),
                () = finish => unreachable!("it never ends"),
            }
        }
        PendingCheck::RolledBack => {
            anyhow::bail!("this version of Tunnet was rolled back; the previous one is installed")
        }
        PendingCheck::OnTrial(trial) => {
            // The runtime treats unreadable state as belonging to no network.
            PersistedState::try_load(&paths).context("read network state")?;
            tokio::select! {
                result = agent() => outcome(result),
                failure = trial.failure(&loaded) => Err(failure),
            }
        }
    }
}

/// How the agent ended.
fn outcome(joined: Result<anyhow::Result<()>, tokio::task::JoinError>) -> anyhow::Result<()> {
    // Windows starts a service again only if its process ends without a report. The
    // other service managers do so whenever it ends.
    #[cfg(windows)]
    if joined.as_ref().is_err_and(|error| error.is_panic()) {
        std::process::abort();
    }
    joined.context("agent task")?
}

/// Notifies `loaded` once the Local API answers and the network, if this
/// daemon belongs to one, is up.
async fn run_agent(
    config: AgentConfig,
    paths: StatePaths,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    mut on_ready: Option<tokio::sync::oneshot::Sender<()>>,
    loaded: Arc<Notify>,
) -> anyhow::Result<()> {
    let runtime = AgentRuntime::start(config, shutdown.clone()).await?;
    let handle = runtime.handle();

    let (events_tx, _) = tokio::sync::broadcast::channel(256);
    let bootstrap = std::sync::Arc::new(
        crate::api_bootstrap::AgentBootstrapOps::new(paths.clone(), events_tx.clone())
            .with_handle(handle.clone()),
    );
    let api_server = tunnet_core::local_api::spawn_switching_api(
        tunnet_core::local_api::BootstrapApiState {
            bootstrap,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            events: events_tx,
        },
        handle.watch_mesh_api(),
        tunnet_core::local_api::AdminUsers::from_config_file(paths.config_toml_file()),
    )
    .await
    .context("start Local Management API")?;
    loaded.notify_one();
    if let Some(tx) = on_ready.take() {
        let _ = tx.send(());
    }
    #[cfg(all(unix, not(vpn_host)))]
    crate::sd_notify::ready("running");

    wait_for_host_shutdown(shutdown).await;

    api_server.shutdown().await;
    runtime.shutdown().await;
    Ok(())
}

fn agent_config(args: RunArgs, paths: &StatePaths) -> AgentConfig {
    let hostname = args
        .hostname
        .filter(|h| !h.trim().is_empty())
        .or_else(crate::runtime::default_hostname);
    AgentConfig {
        state_dir: paths.root().to_path_buf(),
        hostname,
        ifname: args.ifname,
        #[cfg(feature = "managed")]
        poll_secs: args.poll_secs,
        metrics_bind: args.metrics_bind,
        disable_gossip: args.disable_gossip,
        recorder: args.recorder,
        no_mdns: args.no_mdns,
        relay_mode: args.relay_mode,
        relay_urls: args.relay_urls,
        allow_relay_divergence: args.allow_relay_divergence,
        keep_alive: args.keep_alive,
        no_encrypt_state: args.no_encrypt_state,
        data_plane: crate::runtime::DataPlaneMode::Enabled,
        send: tunnet_core::SendConfig::default(),
        rights: tunnet_core::ProcessRights::current(),
    }
}

async fn wait_for_host_shutdown(shutdown: Option<tokio_util::sync::CancellationToken>) {
    #[cfg(all(unix, not(vpn_host)))]
    {
        match crate::upgrade::UpgradeGuard::install() {
            Ok(upgrade) => {
                if let Some(token) = shutdown {
                    tokio::select! {
                        reason = upgrade.wait() => {
                            tracing::info!(?reason, "shutdown signal; draining");
                        }
                        _ = token.cancelled() => {
                            tracing::info!("shutdown token; draining");
                        }
                    }
                } else {
                    let reason = upgrade.wait().await;
                    tracing::info!(?reason, "shutdown signal; draining");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "upgrade guard unavailable; waiting for stop");
                if let Some(token) = shutdown {
                    token.cancelled().await;
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
    }
    #[cfg(not(all(unix, not(vpn_host))))]
    {
        if let Some(token) = shutdown {
            token.cancelled().await;
            tracing::info!("service stop, shutting down");
        } else if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "ctrl-c listener failed");
        } else {
            tracing::info!("ctrl-c, shutting down");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::service_log_pipeline;

    fn dir_total_bytes(dir: &std::path::Path) -> (usize, u64) {
        let entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        let total = entries
            .iter()
            .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
            .sum();
        (entries.len(), total)
    }

    /// A synthetic log storm must stay within a deterministic disk budget:
    /// at most `MAX_FILES + 1` files of at most `MAX_FILE_BYTES` each.
    #[test]
    fn rotation_bounds_disk_under_log_storm() {
        const MAX_FILE_BYTES: usize = 1024;
        const MAX_FILES: usize = 3;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("service.log");
        let mut appender = file_rotate::FileRotate::new(
            &path,
            file_rotate::suffix::AppendCount::new(MAX_FILES),
            file_rotate::ContentLimit::Bytes(MAX_FILE_BYTES),
            file_rotate::compression::Compression::OnRotate(0),
            None,
        );
        let line = vec![b'x'; 256];
        for _ in 0..2000 {
            appender.write_all(&line).expect("write");
            appender.write_all(b"\n").expect("write");
        }
        appender.flush().ok();

        let (count, total) = dir_total_bytes(dir.path());
        assert!(
            count <= MAX_FILES + 1,
            "rotation must cap file count, found {count}"
        );
        assert!(
            total <= (MAX_FILES as u64 + 1) * MAX_FILE_BYTES as u64,
            "disk use must stay bounded, found {total} bytes"
        );
    }

    /// The composed pipeline (bounded lossy queue over rotation) swallows a
    /// multi-threaded storm without blocking and stays within budget.
    #[test]
    fn pipeline_absorbs_storm_without_blocking() {
        const MAX_FILE_BYTES: usize = 4096;
        const MAX_FILES: usize = 2;

        let dir = tempfile::tempdir().expect("tempdir");
        let (writer, guard) = service_log_pipeline(
            &dir.path().join("service.log"),
            MAX_FILE_BYTES,
            MAX_FILES,
            16,
        );
        let line = vec![b'y'; 128];
        std::thread::scope(|s| {
            for _ in 0..8 {
                let mut writer = writer.clone();
                let line = line.clone();
                s.spawn(move || {
                    for _ in 0..5000 {
                        let _ = writer.write_all(&line);
                        let _ = writer.write_all(b"\n");
                    }
                });
            }
        });
        drop(guard);

        let (count, total) = dir_total_bytes(dir.path());
        assert!(
            count <= MAX_FILES + 1,
            "rotation must cap file count, found {count}"
        );
        assert!(
            total <= (MAX_FILES as u64 + 1) * MAX_FILE_BYTES as u64,
            "disk use must stay bounded, found {total} bytes"
        );
    }

    /// Such as the message of a panic, which the test runner would catch.
    #[cfg(windows)]
    #[test]
    fn what_a_service_writes_to_its_error_stream_is_in_its_log() {
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, SetStdHandle};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("service.log");
        std::fs::write(&path, "before\n").unwrap();
        // SAFETY: it is put back as it was.
        let before = unsafe { GetStdHandle(STD_ERROR_HANDLE) };

        super::send_errors_to(&path).unwrap();
        std::io::stderr().write_all(b"why it ended\n").unwrap();
        // SAFETY: the handle is still open.
        unsafe { SetStdHandle(STD_ERROR_HANDLE, before) };

        let log = std::fs::read_to_string(&path).unwrap();
        assert_eq!(log, "before\nwhy it ended\n");
    }

    /// The log is renamed, packed and deleted once it is large.
    #[cfg(windows)]
    #[test]
    fn a_panic_is_in_the_log_that_is_written_now() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("service.log");
        std::fs::write(&path, "").unwrap();
        // What Rust does by itself, but the test runner cannot catch it.
        std::panic::set_hook(Box::new(|info| {
            let line = format!("{info}\n");
            std::io::stderr().write_all(line.as_bytes()).unwrap();
        }));
        super::send_errors_to(&path).unwrap();
        std::fs::rename(&path, dir.path().join("service.log.1")).unwrap();
        std::fs::write(&path, "after the rotation\n").unwrap();

        let panicked = std::thread::spawn(|| panic!("why it ended")).join();

        let _ = std::panic::take_hook();
        assert!(panicked.is_err());
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.starts_with("after the rotation\n"), "{log}");
        assert!(log.contains("why it ended"), "{log}");
    }

    /// The worker that goes back moves the directory of the log, and Windows moves
    /// none in which something is open.
    #[cfg(windows)]
    #[test]
    fn a_worker_does_not_keep_the_log_of_the_daemon_open() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, SetStdHandle};

        let dir = tempfile::tempdir().expect("tempdir");
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("service.log"), "").unwrap();
        let worker = dir.path().join("worker.cmd");
        let script = "@echo off\r\n\
            echo started> \"%~dp0started\"\r\n\
            %SystemRoot%\\System32\\ping.exe -n 60 127.0.0.1 > nul\r\n\
            echo ended> \"%~dp0ended\"\r\n";
        std::fs::write(&worker, script).unwrap();
        let paths = tunnet_core::StatePaths::from_dir(state.clone());

        // SAFETY: it is put back as it was.
        let before = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        super::send_errors_to(&state.join("service.log")).unwrap();
        crate::core_update::schedule_rollback(&worker, &paths).unwrap();
        // As if the daemon had ended.
        // SAFETY: nobody else has the handle of the log.
        unsafe {
            let log = GetStdHandle(STD_ERROR_HANDLE);
            SetStdHandle(STD_ERROR_HANDLE, before);
            CloseHandle(log);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !dir.path().join("started").exists() {
            assert!(std::time::Instant::now() < deadline, "it does not start");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let moved = std::fs::rename(&state, dir.path().join("moved"));

        assert!(
            !dir.path().join("ended").exists(),
            "it was too late to tell"
        );
        moved.unwrap();
    }

    /// Below capacity nothing is dropped: guard shutdown flushes every line.
    #[test]
    fn pipeline_flushes_everything_on_shutdown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("service.log");
        let (mut writer, guard) = service_log_pipeline(&path, 1024 * 1024, 2, 4096);
        for i in 0..100u32 {
            writeln!(writer, "line-{i:04}").expect("write");
        }
        drop(guard);

        let body = std::fs::read_to_string(&path).expect("read log");
        assert_eq!(body.lines().count(), 100);
        assert!(body.contains("line-0000"));
        assert!(body.contains("line-0099"));
    }
}

/// What the service managers see of a daemon that panics.
#[cfg(all(test, feature = "updater"))]
mod panic_tests {
    use std::process::Command;
    use std::sync::Arc;

    use tunnet_core::{PlatformSealer, SealError};

    use super::*;
    use crate::runtime::DataPlaneMode;
    use crate::state_of_v0_10_5;

    struct Panics;

    impl PlatformSealer for Panics {
        fn wrap(&self, _: &[u8]) -> Result<Vec<u8>, SealError> {
            panic!("while it seals")
        }

        fn unwrap(&self, _: &[u8]) -> Result<Vec<u8>, SealError> {
            panic!("while it loads")
        }
    }

    const STATE_DIR: &str = "TUNNET_TEST_DAEMON_THAT_PANICS";

    /// A daemon that panics while it loads its network.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a program that another test starts"]
    async fn a_daemon_that_panics() {
        let Some(dir) = std::env::var_os(STATE_DIR) else {
            return;
        };
        // Nobody needs an image of its memory.
        #[cfg(target_os = "linux")]
        // SAFETY: this only changes whether there is one.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
        };
        let paths = StatePaths::from_dir(dir.into());
        state_of_v0_10_5::unpack("coordinator", paths.root());
        state_of_v0_10_5::seal_with_keystore(&paths);
        tunnet_core::set_platform_sealer(Arc::new(Panics));
        let config = AgentConfig::new(paths.root()).with_data_plane(DataPlaneMode::Disabled);

        let ended = run_daemon(config, UpdateHost::current(paths).unwrap(), None, None).await;

        // A service of Windows then reports that it has stopped, and stays so. The
        // others look at the exit code.
        let is_started_again = ended.is_err() && cfg!(unix);
        std::process::exit(i32::from(is_started_again));
    }

    #[test]
    fn a_daemon_that_panics_is_started_again() {
        let dir = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "daemon::panic_tests::a_daemon_that_panics"])
            .args(["--ignored", "--nocapture"])
            .env(STATE_DIR, dir.path().join("state"))
            .output()
            .unwrap();

        let written = String::from_utf8_lossy(&output.stderr);
        assert!(written.contains("while it loads"), "{written}");
        assert!(!output.status.success(), "{written}");
    }
}

#[cfg(all(test, not(windows)))]
mod update_tests {
    use std::time::{Duration, Instant};

    use tokio::sync::{Mutex, MutexGuard, oneshot};
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;
    use tunnet_service::ServiceManager;

    use super::*;
    use crate::runtime::DataPlaneMode;
    use crate::state_of_v0_10_5;
    use crate::update_host::test_support::{ReadOnly, TestInstall, write_unit};

    /// Longer than any start below should take to end by itself.
    const PATIENCE: Duration = Duration::from_secs(10);

    /// The Local API endpoint is one per process.
    static ONE_DAEMON: Mutex<()> = Mutex::const_new(());

    /// An installation whose binaries were just replaced by this version.
    async fn updated_install(window: Duration) -> (TestInstall, MutexGuard<'static, ()>) {
        let guard = ONE_DAEMON.lock().await;
        let install = TestInstall::new(ServiceManager::Systemd, "new");
        tunnet_core::local_api::transport::set_api_path_override(
            install.runtime_dir().join("tunnetd.sock"),
        );
        write_unit(&install.paths().update_previous_dir(), "old");
        // Installed long before its first start.
        let pending = serde_json::json!({
            "installed_at_unix": 0,
            "from_version": "0.0.1",
            "to_version": env!("CARGO_PKG_VERSION"),
            "api_version": tunnet_common::local_api::API_VERSION,
            "health_window_secs": window.as_secs(),
            "boots": 0,
        });
        std::fs::write(install.paths().update_pending_file(), pending.to_string()).unwrap();
        (install, guard)
    }

    async fn join_a_network(install: &TestInstall) {
        let args = crate::cmds_direct::CreateArgs {
            hostname: Some("updated".into()),
            open: false,
            network_name: Some("update-test".into()),
            secret: None,
            cidr: None,
            no_encrypt_state: true,
        };
        let paths = install.paths();
        crate::cmds_direct::persist_direct_create(args, paths.root().to_str())
            .await
            .unwrap();
    }

    struct Daemon {
        task: JoinHandle<anyhow::Result<()>>,
        shutdown: CancellationToken,
        ready: oneshot::Receiver<()>,
    }

    impl Daemon {
        fn config(install: &TestInstall) -> AgentConfig {
            AgentConfig {
                metrics_bind: "127.0.0.1:0".into(),
                no_mdns: true,
                no_encrypt_state: true,
                send: tunnet_core::SendConfig {
                    inbox: Some(install.paths().root().join("inbox")),
                    ..Default::default()
                },
                ..AgentConfig::new(install.paths().root())
                    .with_hostname("updated")
                    .with_data_plane(DataPlaneMode::Disabled)
            }
        }

        fn start(install: &TestInstall) -> Self {
            let config = Self::config(install);
            let shutdown = CancellationToken::new();
            let (ready_tx, ready) = oneshot::channel();
            Self {
                task: tokio::spawn(run_daemon(
                    config,
                    install.host(),
                    Some(shutdown.clone()),
                    Some(ready_tx),
                )),
                shutdown,
                ready,
            }
        }

        /// `None` if the daemon had to be killed.
        async fn ended_by_itself(mut self) -> Option<anyhow::Result<()>> {
            match tokio::time::timeout(PATIENCE, &mut self.task).await {
                Ok(result) => Some(result.unwrap()),
                Err(_) => {
                    self.task.abort();
                    None
                }
            }
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap().unwrap();
        }
    }

    async fn wait_until(limit: Duration, condition: impl Fn() -> bool) -> bool {
        tokio::time::timeout(limit, async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    fn assert_undecided(install: &TestInstall) {
        assert_eq!(install.installed(), ["new", "new"]);
        assert_eq!(install.service_calls(), []);
        assert!(install.paths().update_pending_file().exists());
        assert!(install.paths().update_previous_dir().exists());
    }

    fn assert_rolled_back(install: &TestInstall) {
        assert_eq!(install.installed(), ["old", "old"]);
        assert!(!install.paths().update_pending_file().exists());
        install.assert_restarted_once_into("old");
    }

    fn assert_kept(install: &TestInstall) {
        assert_eq!(install.installed(), ["new", "new"]);
        assert_eq!(install.service_calls(), []);
        assert!(!install.paths().update_previous_dir().exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_cannot_load_its_network_is_rolled_back_at_its_next_start() {
        let (install, _guard) = updated_install(Duration::from_secs(30)).await;
        join_a_network(&install).await;
        std::fs::write(install.paths().secrets_file(), "unreadable").unwrap();

        let first = Daemon::start(&install).ended_by_itself().await;
        assert!(first.expect("the daemon stops").is_err());
        assert_undecided(&install);

        Daemon::start(&install).ended_by_itself().await;
        assert_rolled_back(&install);
    }

    /// A daemon of v0.10.5 that belongs to a network, updated to this version.
    async fn updated_from_v0_10_5(window: Duration) -> (TestInstall, MutexGuard<'static, ()>) {
        let (install, guard) = updated_install(window).await;
        state_of_v0_10_5::unpack("coordinator", install.paths().root());
        (install, guard)
    }

    /// Something that changes the saved secrets.
    fn save_a_relay_token(paths: &StatePaths) {
        tunnet_core::store_relay_auth(paths, "https://new.example.com", "new").unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn v0_10_5_finds_its_networks_after_an_update_that_goes_back() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        let before = state_of_v0_10_5::files(&paths);
        assert_eq!(before.len(), 3);

        let mut first = Daemon::start(&install);
        (&mut first.ready).await.expect("the new version starts");
        save_a_relay_token(&paths);
        assert_ne!(state_of_v0_10_5::files(&paths), before);
        create_another_network(&paths).await;
        first.stop().await;
        assert_undecided(&install);
        Daemon::start(&install).ended_by_itself().await;

        assert_rolled_back(&install);
        assert_eq!(state_of_v0_10_5::files(&paths), before);
        assert!(!paths.update_previous_dir().exists());
    }

    /// Fails unless `daemon` starts with the network of v0.10.5.
    async fn assert_starts_with_its_network(daemon: &mut Daemon, paths: &StatePaths) {
        if (&mut daemon.ready).await.is_err() {
            let ended = (&mut daemon.task).await.unwrap();
            panic!("the new version does not start: {:#}", ended.unwrap_err());
        }
        let policy = tunnet_core::SealPolicy::from_env_and_flag(false);
        let (_, state, _) = tunnet_core::load_agent(paths, policy).unwrap();
        let network = &state.direct_networks()[0];
        assert!(network.coordinator_signing_key.is_some());
        let copies = state_of_v0_10_5::copies_of_secrets(paths.root());
        let left: Vec<_> = copies
            .iter()
            .filter(|copy| !copy.starts_with("update/previous/"))
            .collect();
        assert_eq!(left, ["state.enc"], "a copy in plain form can be left");
    }

    /// Only the program that stored it gets the key from the Keychain of macOS.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_update_has_the_program_of_v0_10_5_take_the_key_from_the_keychain() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        state_of_v0_10_5::seal_with_keychain(&paths);
        state_of_v0_10_5::install_stand_in(&paths.update_previous_dir().join("tunnetd"));
        let before = state_of_v0_10_5::files(&paths);

        let mut first = Daemon::start(&install);
        assert_starts_with_its_network(&mut first, &paths).await;
        first.stop().await;

        // And v0.10.5 can still go on with that key.
        Daemon::start(&install).ended_by_itself().await;
        assert_rolled_back(&install);
        assert_eq!(state_of_v0_10_5::files(&paths), before);
    }

    /// The program with the key has to outlive whatever ends the update before the
    /// key is taken.
    async fn assert_takes_the_key_and_cleans_up(install: &TestInstall) {
        let paths = install.paths();
        let mut daemon = Daemon::start(install);
        assert_starts_with_its_network(&mut daemon, &paths).await;
        daemon.stop().await;

        let mut daemon = Daemon::start(install);
        (&mut daemon.ready).await.expect("it starts again");
        assert!(!paths.update_previous_dir().exists());
        assert!(!paths.update_pending_file().exists());
        daemon.stop().await;
    }

    fn count_a_failed_start(paths: &StatePaths) {
        let record = std::fs::read_to_string(paths.update_pending_file()).unwrap();
        let record = record.replace("\"boots\":0", "\"boots\":1");
        assert!(record.contains("\"boots\":1"), "{record}");
        std::fs::write(paths.update_pending_file(), record).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_rollback_that_fails_leaves_the_program_that_gets_the_key() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        state_of_v0_10_5::seal_with_keychain(&paths);
        state_of_v0_10_5::install_stand_in(&paths.update_previous_dir().join("tunnetd"));
        count_a_failed_start(&paths);
        let Some(_programs) = ReadOnly::new(install.install_dir()) else {
            return;
        };

        assert_takes_the_key_and_cleans_up(&install).await;
        assert_eq!(install.installed(), ["new", "new"]);
    }

    /// The next start would go back, over what was saved since.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_goes_back_once_the_key_is_taken_after_an_update_has_failed() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        state_of_v0_10_5::seal_with_keychain(&paths);
        state_of_v0_10_5::install_stand_in(&paths.update_previous_dir().join("tunnetd"));
        count_a_failed_start(&paths);
        let (Some(update), Some(programs)) = (
            ReadOnly::new(paths.update_dir()),
            ReadOnly::new(install.install_dir()),
        ) else {
            return;
        };

        // The update cannot be undone, and its record cannot be deleted.
        let mut daemon = Daemon::start(&install);
        assert_starts_with_its_network(&mut daemon, &paths).await;
        save_a_relay_token(&paths);
        daemon.stop().await;
        drop((update, programs));
        assert!(paths.update_pending_file().exists());

        let mut daemon = Daemon::start(&install);
        let started = (&mut daemon.ready).await;
        assert_eq!(install.installed(), ["new", "new"]);
        started.expect("it starts again");
        assert_eq!(tunnet_core::load_relay_auth(&paths).unwrap().len(), 2);
        daemon.stop().await;
    }

    /// v0.10.5 replaces the programs before it records that it did.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_update_cut_short_before_its_record_leaves_the_program_that_gets_the_key() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        state_of_v0_10_5::seal_with_keychain(&paths);
        state_of_v0_10_5::install_stand_in(&paths.update_previous_dir().join("tunnetd"));
        std::fs::remove_file(paths.update_pending_file()).unwrap();

        assert_takes_the_key_and_cleans_up(&install).await;
    }

    /// Windows gives a service's own thread, and the main thread, 1 MiB. In debug
    /// builds, starting a network needs more.
    #[test]
    fn a_daemon_with_a_network_starts_on_the_small_stack_of_a_windows_service() {
        let start = || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let _guard = ONE_DAEMON.lock().await;
                let install = TestInstall::new(ServiceManager::Systemd, "new");
                tunnet_core::local_api::transport::set_api_path_override(
                    install.runtime_dir().join("tunnetd.sock"),
                );
                state_of_v0_10_5::unpack("coordinator", install.paths().root());
                let shutdown = CancellationToken::new();
                let (ready_tx, ready) = oneshot::channel();
                let daemon = run_daemon(
                    Daemon::config(&install),
                    install.host(),
                    Some(shutdown.clone()),
                    Some(ready_tx),
                );
                let stop = async {
                    ready.await.expect("the daemon starts");
                    shutdown.cancel();
                };
                tokio::join!(daemon, stop).0.unwrap();
            });
        };
        let thread = std::thread::Builder::new().stack_size(1 << 20);
        thread.spawn(start).unwrap().join().unwrap();
    }

    /// `install.sh` keeps that program next to the one that it installs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_installed_by_hand_takes_the_key_with_the_program_kept_for_it() {
        let _guard = ONE_DAEMON.lock().await;
        let install = TestInstall::new(ServiceManager::Launchd, "new");
        tunnet_core::local_api::transport::set_api_path_override(
            install.runtime_dir().join("tunnetd.sock"),
        );
        let paths = install.paths();
        state_of_v0_10_5::unpack("coordinator", paths.root());
        state_of_v0_10_5::seal_with_keychain(&paths);
        let kept = install.install_dir().join("tunnetd.v0.10.5");
        state_of_v0_10_5::install_stand_in(&kept);

        let mut daemon = Daemon::start(&install);
        assert_starts_with_its_network(&mut daemon, &paths).await;

        assert!(!kept.exists(), "it is not needed any more");
        daemon.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_gets_no_key_says_what_to_do_and_changes_nothing() {
        let (install, _guard) = updated_from_v0_10_5(Duration::from_secs(3600)).await;
        let paths = install.paths();
        state_of_v0_10_5::seal_with_keychain(&paths);
        let before = state_of_v0_10_5::files(&paths);

        let ended = Daemon::start(&install).ended_by_itself().await;

        let error = format!("{:#}", ended.expect("it ends").unwrap_err());
        assert!(error.contains("install v0.10.5 again"), "{error}");
        assert_eq!(state_of_v0_10_5::files(&paths), before);
        let copies = state_of_v0_10_5::copies_of_secrets(paths.root());
        assert_eq!(copies, ["state.enc", "state.enc.meta"]);
    }

    async fn create_another_network(paths: &StatePaths) {
        let args = crate::cmds_direct::CreateArgs {
            hostname: Some("updated".into()),
            open: false,
            network_name: Some("made-by-the-new-version".into()),
            secret: None,
            cidr: None,
            no_encrypt_state: true,
        };
        crate::cmds_direct::persist_direct_create(args, paths.root().to_str())
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_of_v0_10_5_is_left_once_an_update_is_kept() {
        let window = Duration::from_secs(5);
        let (install, _guard) = updated_from_v0_10_5(window).await;
        let paths = install.paths();

        // During the trial, when the old state is still needed.
        let mut first = Daemon::start(&install);
        (&mut first.ready).await.expect("the new version starts");
        save_a_relay_token(&paths);
        let decided = wait_until(window + PATIENCE, || !paths.update_previous_dir().exists());
        assert!(decided.await, "the update was never marked healthy");

        assert_kept(&install);
        assert!(!paths.update_pending_file().exists());
        assert_eq!(
            state_of_v0_10_5::copies_of_secrets(paths.root()),
            ["state.enc"]
        );
        let tokens = tunnet_core::load_relay_auth(&paths).unwrap();
        assert_eq!(tokens.len(), 2);
        first.stop().await;
    }

    /// Makes loading block for as long as nothing writes to `tunnet.toml`.
    struct BlockedConfig(std::path::PathBuf);

    impl BlockedConfig {
        fn new(paths: &StatePaths) -> Self {
            use std::os::unix::ffi::OsStrExt;

            let path = paths.config_toml_file();
            let _ = std::fs::remove_file(&path);
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_path` is a valid C string for the duration of the call.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            Self(path)
        }
    }

    impl Drop for BlockedConfig {
        /// Frees the blocked threads, which the test runtime waits for.
        fn drop(&mut self) {
            use std::os::unix::fs::OpenOptionsExt;

            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&self.0);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_hangs_while_loading_is_rolled_back() {
        let (install, _guard) = updated_install(Duration::from_secs(1)).await;
        join_a_network(&install).await;
        let _blocked = BlockedConfig::new(&install.paths());

        let first = Daemon::start(&install).ended_by_itself().await;
        assert_undecided(&install);

        Daemon::start(&install).ended_by_itself().await;
        assert_rolled_back(&install);
        // launchd has no start timeout, so the daemon has to give up itself.
        assert!(first.expect("the daemon gives up").is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_cannot_read_its_network_state_is_rolled_back() {
        let (install, _guard) = updated_install(Duration::from_secs(1)).await;
        join_a_network(&install).await;
        std::fs::write(install.paths().state_file(), "unreadable").unwrap();

        let first = Daemon::start(&install).ended_by_itself().await;
        assert_undecided(&install);

        Daemon::start(&install).ended_by_itself().await;
        assert_rolled_back(&install);
        assert!(first.expect("the daemon gives up").is_err());
    }

    async fn is_kept_after_its_first_health_window(
        install: &TestInstall,
        window: Duration,
        loading: Duration,
    ) {
        let started = Instant::now();
        let mut daemon = Daemon::start(install);
        let pending = install.paths().update_pending_file();
        let saved = install.paths().update_previous_dir();

        // The saved programs go last, just after the record.
        let decided = wait_until(window + loading, || !pending.exists() && !saved.exists()).await;
        let elapsed = started.elapsed();

        assert!(decided, "the update was never marked healthy");
        assert!(elapsed >= window, "marked healthy after only {elapsed:?}");
        assert!(daemon.ready.try_recv().is_ok(), "the Local API is not up");
        assert_kept(install);
        daemon.stop().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_that_loads_and_stays_up_is_kept() {
        let window = Duration::from_secs(5);
        let (install, _guard) = updated_install(window).await;
        join_a_network(&install).await;
        is_kept_after_its_first_health_window(&install, window, PATIENCE).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_without_a_network_to_load_is_kept() {
        let window = Duration::from_secs(1);
        let (install, _guard) = updated_install(window).await;
        is_kept_after_its_first_health_window(&install, window, PATIENCE).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_update_that_cannot_be_undone_is_an_error_in_the_status() {
        use tunnet_common::local_api::CoreUpdatePhase;

        let (install, _guard) = updated_install(Duration::from_secs(1)).await;
        let (Some(_state), Some(_programs)) = (
            ReadOnly::new(install.paths().update_dir()),
            ReadOnly::new(install.install_dir()),
        ) else {
            return;
        };

        let mut daemon = Daemon::start(&install);
        tokio::time::timeout(PATIENCE, &mut daemon.ready)
            .await
            .expect("the daemon starts")
            .unwrap();

        let (events, _) = tokio::sync::broadcast::channel(1);
        let updater = crate::core_update::CoreUpdater::shared(install.paths(), events);
        assert_eq!(updater.status().await.phase, CoreUpdatePhase::Error);
        assert_undecided(&install);
        daemon.stop().await;
    }
}
