use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, ensure};
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;
use tunnet_common::local_api::{CoreUpdatePhase, CoreUpdateStatus, LocalEvent};
use tunnet_core::StatePaths;
use tunnet_update::{ArchiveFormat, CoreArtifact, CoreManifest};

use crate::auto_update::{PendingUpdate, ensure_nothing_pending};
use crate::unit_swap::{self, PROGRAMS};
use crate::update_host::UpdateHost;

pub struct CoreUpdater {
    paths: StatePaths,
    status: tokio::sync::RwLock<CoreUpdateStatus>,
    /// Held from the start of a request until its activation has ended.
    operation: Arc<tokio::sync::Mutex<()>>,
    events: parking_lot::RwLock<tokio::sync::broadcast::Sender<LocalEvent>>,
}

static GLOBAL: OnceLock<Arc<CoreUpdater>> = OnceLock::new();

impl CoreUpdater {
    pub fn shared(
        paths: StatePaths,
        events: tokio::sync::broadcast::Sender<LocalEvent>,
    ) -> Arc<Self> {
        let updater = GLOBAL
            .get_or_init(|| Arc::new(Self::new(paths, events.clone())))
            .clone();
        *updater.events.write() = events;
        updater
    }

    fn new(paths: StatePaths, events: tokio::sync::broadcast::Sender<LocalEvent>) -> Self {
        let health_check = paths.update_pending_file().exists();
        Self {
            paths,
            status: tokio::sync::RwLock::new(CoreUpdateStatus {
                phase: if health_check {
                    CoreUpdatePhase::HealthCheck
                } else {
                    CoreUpdatePhase::Idle
                },
                current_version: env!("CARGO_PKG_VERSION").into(),
                available_version: None,
                api_version: tunnet_common::local_api::API_VERSION,
                downloaded: 0,
                total: None,
                error: None,
            }),
            operation: Arc::default(),
            events: parking_lot::RwLock::new(events),
        }
    }

    pub async fn status(&self) -> CoreUpdateStatus {
        self.status.read().await.clone()
    }

    async fn set(&self, phase: CoreUpdatePhase, mutate: impl FnOnce(&mut CoreUpdateStatus)) {
        let mut status = self.status.write().await;
        status.phase = phase;
        mutate(&mut status);
        let _ = self.events.read().send(LocalEvent::CoreUpdateChanged {
            status: status.clone(),
        });
    }

    pub async fn check(&self) -> anyhow::Result<CoreUpdateStatus> {
        self.check_channel(self.fetch_manifest()).await
    }

    async fn check_channel(
        &self,
        channel: impl Future<Output = anyhow::Result<(Vec<u8>, CoreManifest)>>,
    ) -> anyhow::Result<CoreUpdateStatus> {
        let _guard = self.operation.lock().await;
        if ensure_nothing_pending(&self.paths).is_err() {
            // No other update is possible until this one is dealt with.
            return Ok(self.status().await);
        }
        self.set(CoreUpdatePhase::Checking, |s| s.error = None)
            .await;
        match channel.await {
            Ok((_, manifest)) => {
                let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
                let target = semver::Version::parse(manifest.version.trim_start_matches('v'))?;
                self.set(
                    if target > current {
                        CoreUpdatePhase::Available
                    } else {
                        CoreUpdatePhase::Idle
                    },
                    |s| s.available_version = (target > current).then_some(manifest.version),
                )
                .await;
                Ok(self.status().await)
            }
            Err(error) => {
                self.fail(&error).await;
                Ok(self.status().await)
            }
        }
    }

    pub async fn stage_and_activate(
        self: &Arc<Self>,
        force: bool,
    ) -> anyhow::Result<CoreUpdateStatus> {
        self.update(self.stage(force), self.activation()).await
    }

    /// Runs `stage`, then `activate` in the background.
    async fn update(
        self: &Arc<Self>,
        stage: impl Future<Output = anyhow::Result<()>>,
        activate: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<CoreUpdateStatus> {
        let guard = self.operation.clone().lock_owned().await;
        ensure_nothing_pending(&self.paths)?;
        if let Err(error) = stage.await {
            self.fail(&error).await;
            return Err(error);
        }
        self.set(CoreUpdatePhase::Activating, |_| {}).await;
        let updater = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(error) = activate.await {
                tracing::error!(?error, "Core activation failed");
                updater.fail(&error).await;
            }
        });
        Ok(self.status().await)
    }

    async fn stage(&self, force: bool) -> anyhow::Result<()> {
        self.set(CoreUpdatePhase::Checking, |s| {
            s.error = None;
            s.downloaded = 0;
            s.total = None;
        })
        .await;
        let (raw, manifest) = self.fetch_manifest().await?;
        let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
        let target = semver::Version::parse(manifest.version.trim_start_matches('v'))?;
        ensure_upgrade_allowed(&current, &target, force)?;
        let artifact = tunnet_update::current_artifact(&manifest)?.clone();
        let stage = self.paths.update_staging_dir();
        if stage.exists() {
            std::fs::remove_dir_all(&stage)?;
        }
        std::fs::create_dir_all(&stage)?;
        std::fs::write(stage.join("core-manifest.json"), raw)?;
        self.set(CoreUpdatePhase::Downloading, |s| {
            s.available_version = Some(manifest.version.clone())
        })
        .await;
        let response =
            tunnet_update::download_client(concat!("tunnetd/", env!("CARGO_PKG_VERSION")))?
                .get(&artifact.url)
                .send()
                .await?
                .error_for_status()?;
        let total = response.content_length();
        let archive = stage.join(artifact.staged_file_name());
        let mut file = tokio::fs::File::create(&archive).await?;
        let mut stream = response.bytes_stream();
        let mut downloaded = 0;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            file.write_all(&chunk).await?;
            downloaded += chunk.len() as u64;
            self.set(CoreUpdatePhase::Downloading, |s| {
                s.downloaded = downloaded;
                s.total = total;
            })
            .await;
        }
        file.flush().await?;
        self.set(CoreUpdatePhase::Verifying, |_| {}).await;
        tunnet_update::verify_artifact(&archive, &manifest, &artifact, "tunnetd").await?;
        let payload = stage.join("payload");
        std::fs::create_dir_all(&payload)?;
        extract_archive(artifact.archive_format(), &archive, &payload)?;
        let root = payload_root(&payload)?;
        for name in PROGRAMS {
            ensure!(root.join(name).is_file(), "Core archive is missing {name}");
        }
        std::fs::write(
            stage.join("target-version"),
            manifest.version.trim_start_matches('v'),
        )?;
        self.set(CoreUpdatePhase::Staged, |_| {}).await;
        Ok(())
    }

    async fn fetch_manifest(&self) -> anyhow::Result<(Vec<u8>, CoreManifest)> {
        tunnet_update::fetch_manifest(concat!("tunnetd/", env!("CARGO_PKG_VERSION"))).await
    }

    #[cfg(windows)]
    fn activation(&self) -> impl Future<Output = anyhow::Result<()>> + Send + use<> {
        let paths = self.paths.clone();
        async move {
            // Here and not in the worker, which is itself the new program.
            let host = UpdateHost::current(paths.clone())?;
            check_programs(&host, &staged_manifest(&paths)?).await?;
            let worker = paths.update_staging_dir().join("tunnet-update-worker.exe");
            std::fs::copy(staged_payload(&paths)?.join("tunnetd.exe"), &worker)?;
            // A worker that succeeds ends this process before it exits itself.
            let status = tokio::process::Command::new(worker)
                .arg("--activate-core-update")
                .arg(paths.root())
                .arg(std::process::id().to_string())
                .creation_flags(0x08000000)
                .status()
                .await?;
            ensure!(
                status.success(),
                "the update worker failed ({status}); service.log says why"
            );
            Ok(())
        }
    }

    #[cfg(not(windows))]
    fn activation(&self) -> impl Future<Output = anyhow::Result<()>> + Send + use<> {
        let paths = self.paths.clone();
        async move {
            // Lets the reply to the request out before the restart.
            tokio::time::sleep(Duration::from_millis(500)).await;
            activate_staged(&UpdateHost::current(paths)?, verify_release).await
        }
    }

    async fn fail(&self, error: &anyhow::Error) {
        self.set(CoreUpdatePhase::Error, |s| {
            s.error = Some(format!("{error:#}"))
        })
        .await;
    }
}

fn ensure_upgrade_allowed(
    current: &semver::Version,
    target: &semver::Version,
    force: bool,
) -> anyhow::Result<()> {
    ensure!(target >= current, "refusing to downgrade Tunnet Core");
    ensure!(
        force || target > current,
        "Tunnet Core is already up to date"
    );
    Ok(())
}

/// Shows a problem with a pending update in the update status.
pub async fn report_failure(paths: &StatePaths, error: &anyhow::Error) {
    tracing::error!(?error, "pending Core update failed");
    // The Local API brings its own event channel when it starts.
    let (events, _) = tokio::sync::broadcast::channel(1);
    GLOBAL
        .get_or_init(|| Arc::new(CoreUpdater::new(paths.clone(), events)))
        .fail(error)
        .await;
}

pub async fn publish_complete() {
    if let Some(updater) = GLOBAL.get() {
        updater
            .set(CoreUpdatePhase::Complete, |status| {
                status.current_version = env!("CARGO_PKG_VERSION").into();
                status.available_version = None;
                status.error = None;
            })
            .await;
    }
}

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Runs this process as the update worker if its arguments say so. The daemon
/// starts a copy of itself for this, because it cannot replace its own program
/// while it runs.
#[cfg(windows)]
pub fn maybe_run_activation_worker() -> anyhow::Result<bool> {
    let args: Vec<_> = std::env::args_os().collect();
    let task = match args.get(1).and_then(|v| v.to_str()) {
        Some("--activate-core-update") => WorkerTask::Activate,
        Some("--rollback-core-update") => WorkerTask::RollBack,
        _ => return Ok(false),
    };
    let state = args
        .get(2)
        .context("activation worker missing state directory")?;
    let parent: u32 = args
        .get(3)
        .and_then(|v| v.to_str())
        .context("activation worker missing parent PID")?
        .parse()?;
    let host = UpdateHost::current(StatePaths::resolve(Some(&state.to_string_lossy())))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run_worker(&host, task, parent, verify_release))?;
    Ok(true)
}

#[cfg(windows)]
enum WorkerTask {
    Activate,
    RollBack,
}

/// Replaces the programs of the service that the process `daemon` runs. Nobody
/// reads what the worker writes to its error stream, so the log says why it
/// failed.
#[cfg(windows)]
async fn run_worker(
    host: &UpdateHost,
    task: WorkerTask,
    daemon: u32,
    verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let done = replace_programs(host, task, daemon, verify).await;
    if let Err(error) = &done {
        log(host, &format!("the update worker failed: {error:#}"));
    }
    done
}

#[cfg(windows)]
async fn replace_programs(
    host: &UpdateHost,
    task: WorkerTask,
    daemon: u32,
    verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let update = match task {
        // While the service still runs, because it may need the network.
        WorkerTask::Activate => Some(VerifiedUpdate::load(&host.paths, verify).await?),
        WorkerTask::RollBack => None,
    };
    host.service.stop(daemon);
    let ready = protect_dirs(host).and_then(|()| match &update {
        Some(update) => update.stage_again(&host.paths),
        None => Ok(()),
    });
    if let Err(error) = ready {
        // As it was: to install it again would need the same protection first.
        if let Err(error) = host.service.start() {
            log(host, &format!("the service did not start again: {error:#}"));
        }
        return Err(error);
    }
    match update {
        Some(update) => activate_verified(host, &update.manifest),
        None => crate::auto_update::revert_to_previous(host),
    }
}

/// Protects the directories of the stopped service.
#[cfg(windows)]
fn protect_dirs(host: &UpdateHost) -> anyhow::Result<()> {
    for dir in [&host.system_dir(), host.paths.root()] {
        let made_anew = tunnet_common::state_dir::protect(dir, host.service.origin_of(dir))?;
        for line in tunnet_common::state_dir::report(&made_anew) {
            log(host, &line);
        }
    }
    Ok(())
}

/// A staged update in a directory that only administrators can use. The daemon
/// that staged it may be older than the protection of its own directory, so
/// others may have put files there or have them open.
#[cfg(windows)]
struct VerifiedUpdate {
    dir: PathBuf,
    manifest: CoreManifest,
}

#[cfg(windows)]
impl VerifiedUpdate {
    async fn load(
        paths: &StatePaths,
        verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let raw = std::fs::read(paths.update_staging_dir().join("core-manifest.json"))?;
        let dir = std::env::temp_dir().join(format!("tunnet-update-{}", uuid::Uuid::new_v4()));
        tunnet_common::windows_security::create_private_dir(&dir)?;
        let update = Self {
            manifest: tunnet_update::parse_manifest(&raw)?,
            dir,
        };
        let artifact = tunnet_update::current_artifact(&update.manifest)?;
        let archive = artifact.staged_file_name();
        std::fs::copy(
            paths.update_staging_dir().join(&archive),
            update.dir.join(&archive),
        )?;
        verify_staged(&update.dir, &update.manifest, artifact, verify).await?;
        Ok(update)
    }

    /// Unpacks the update again if the protection moved away what was staged.
    fn stage_again(&self, paths: &StatePaths) -> anyhow::Result<()> {
        ensure_nothing_pending(paths)?;
        if staged_payload(paths).is_ok() {
            return Ok(());
        }
        let payload = paths.update_staging_dir().join("payload");
        std::fs::create_dir_all(&payload)?;
        let artifact = tunnet_update::current_artifact(&self.manifest)?;
        let archive = self.dir.join(artifact.staged_file_name());
        extract_archive(artifact.archive_format(), &archive, &payload)
    }
}

#[cfg(windows)]
impl Drop for VerifiedUpdate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(windows)]
fn log(host: &UpdateHost, line: &str) {
    crate::win_service::append_service_log(&host.system_dir(), line);
}

#[cfg(windows)]
pub fn schedule_rollback(paths: &StatePaths) -> anyhow::Result<()> {
    let previous = paths.update_previous_dir();
    let worker = paths.update_dir().join("tunnet-rollback-worker.exe");
    std::fs::copy(previous.join("tunnetd.exe"), &worker)?;
    std::process::Command::new(worker)
        .arg("--rollback-core-update")
        .arg(paths.root())
        .arg(std::process::id().to_string())
        .creation_flags(0x08000000)
        .spawn()?;
    Ok(())
}

#[cfg(not(windows))]
async fn activate_staged(
    host: &UpdateHost,
    verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let manifest = load_staged_and_verify(&host.paths, verify).await?;
    check_programs(host, &manifest).await?;
    activate_verified(host, &manifest)
}

/// Proves that the staged programs run on this machine. A program that does not
/// could never start to roll itself back.
async fn check_programs(host: &UpdateHost, manifest: &CoreManifest) -> anyhow::Result<()> {
    let payload = staged_payload(&host.paths)?;
    for program in PROGRAMS {
        check_program(
            &payload.join(program),
            target_version(manifest),
            host.program_wait,
        )
        .await
        .with_context(|| format!("the new {program} does not run here"))?;
    }
    Ok(())
}

async fn check_program(program: &Path, version: &str, wait: Duration) -> anyhow::Result<()> {
    let output = tokio::process::Command::new(program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(wait, output)
        .await
        .with_context(|| format!("`--version` did not finish within {}s", wait.as_secs()))??;
    ensure!(
        output.status.success(),
        "`--version` failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    // Only the version itself is required of the output of a later release.
    let printed = String::from_utf8_lossy(&output.stdout);
    ensure!(
        printed.split_whitespace().any(|word| word == version),
        "expected version {version}, but it reports `{}`",
        printed.trim()
    );
    Ok(())
}

async fn verify_release(
    archive: &Path,
    manifest: &CoreManifest,
    artifact: &CoreArtifact,
) -> anyhow::Result<()> {
    tunnet_update::verify_artifact(archive, manifest, artifact, "tunnetd-worker").await
}

fn staged_manifest(paths: &StatePaths) -> anyhow::Result<CoreManifest> {
    let raw = std::fs::read(paths.update_staging_dir().join("core-manifest.json"))?;
    tunnet_update::parse_manifest(&raw)
}

#[cfg(not(windows))]
async fn load_staged_and_verify(
    paths: &StatePaths,
    verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
) -> anyhow::Result<CoreManifest> {
    ensure_nothing_pending(paths)?;
    let stage = paths.update_staging_dir();
    let manifest = staged_manifest(paths)?;
    let artifact = tunnet_update::current_artifact(&manifest)?;
    verify_staged(&stage, &manifest, artifact, verify).await?;
    Ok(manifest)
}

async fn verify_staged(
    stage: &Path,
    manifest: &CoreManifest,
    artifact: &CoreArtifact,
    verify: impl AsyncFnOnce(&Path, &CoreManifest, &CoreArtifact) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    verify(&stage.join(artifact.staged_file_name()), manifest, artifact).await
}

fn activate_verified(host: &UpdateHost, manifest: &CoreManifest) -> anyhow::Result<()> {
    let payload = staged_payload(&host.paths)?;
    let pending = PendingUpdate::new(
        &host.version,
        target_version(manifest),
        manifest.api_version,
    );
    unit_swap::activate(host, &payload, pending)
}

fn target_version(manifest: &CoreManifest) -> &str {
    manifest.version.trim_start_matches('v')
}

pub(crate) fn staged_payload(paths: &StatePaths) -> anyhow::Result<PathBuf> {
    payload_root(&paths.update_staging_dir().join("payload"))
}

/// Unpacks `archive` into `dest`. A single top-level directory is kept for
/// tarballs and stripped for zips; `payload_root` accepts both layouts.
fn extract_archive(format: ArchiveFormat, archive: &Path, dest: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(archive)?;
    match format {
        ArchiveFormat::Zip => zip::ZipArchive::new(file)?
            .extract_unwrapped_root_dir(dest, zip::read::root_dir_common_filter)
            .context("extract Core zip archive"),
        ArchiveFormat::TarGz => tar::Archive::new(flate2::read::GzDecoder::new(file))
            .unpack(dest)
            .context("extract Core tar.gz archive"),
    }
}

fn payload_root(root: &Path) -> anyhow::Result<PathBuf> {
    if root.join(PROGRAMS[0]).is_file() {
        return Ok(root.into());
    }
    for entry in std::fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() && path.join(PROGRAMS[0]).is_file() {
            return Ok(path);
        }
    }
    anyhow::bail!("Core archive has no payload directory")
}

#[cfg(windows)]
fn process_is_running(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        CloseHandle(handle);
        true
    }
}

#[cfg(windows)]
pub(crate) fn stop_service_and_wait_for(daemon: u32) {
    let _ = tunnet_service::stop(None);
    for _ in 0..100 {
        if !process_is_running(daemon) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    const ROOT: &str = "tunnet-headless-1.2.3-target";

    fn write_tar_gz(path: &Path) {
        let gz = flate2::write::GzEncoder::new(
            std::fs::File::create(path).unwrap(),
            flate2::Compression::default(),
        );
        let mut tar = tar::Builder::new(gz);
        for name in PROGRAMS {
            let body = format!("{name} binary");
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, format!("{ROOT}/{name}"), body.as_bytes())
                .unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    fn write_zip(path: &Path) {
        let mut zip = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
        let options = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
        zip.add_directory(format!("{ROOT}/"), options).unwrap();
        for name in PROGRAMS {
            zip.start_file(format!("{ROOT}/{name}"), options).unwrap();
            zip.write_all(format!("{name} binary").as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }

    fn assert_payload(payload: &Path) {
        let root = payload_root(payload).unwrap();
        for name in PROGRAMS {
            let path = root.join(name);
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                format!("{name} binary")
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o111, 0o111, "{name} is not executable");
            }
        }
    }

    #[test]
    fn extracts_both_release_archive_formats() {
        for (format, write) in [
            (ArchiveFormat::TarGz, write_tar_gz as fn(&Path)),
            (ArchiveFormat::Zip, write_zip),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join(format!("core.{}", format.extension()));
            write(&archive);
            let payload = dir.path().join("payload");
            std::fs::create_dir_all(&payload).unwrap();
            extract_archive(format, &archive, &payload).unwrap();
            assert_payload(&payload);
        }
    }

    #[test]
    fn rejects_archive_in_the_wrong_format() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("core.tar.gz");
        write_tar_gz(&archive);
        let payload = dir.path().join("payload");
        std::fs::create_dir_all(&payload).unwrap();
        assert!(extract_archive(ArchiveFormat::Zip, &archive, &payload).is_err());
    }

    #[test]
    fn upgrade_policy_never_allows_downgrades() {
        let current = semver::Version::new(2, 0, 0);
        let older = semver::Version::new(1, 9, 9);
        let same = current.clone();
        let newer = semver::Version::new(2, 0, 1);

        assert!(ensure_upgrade_allowed(&current, &older, false).is_err());
        assert!(ensure_upgrade_allowed(&current, &older, true).is_err());
        assert!(ensure_upgrade_allowed(&current, &same, false).is_err());
        assert!(ensure_upgrade_allowed(&current, &same, true).is_ok());
        assert!(ensure_upgrade_allowed(&current, &newer, false).is_ok());
    }
}

#[cfg(all(test, not(windows)))]
mod activation_tests {
    use sha2::{Digest, Sha256};
    use tunnet_service::ServiceManager;

    use super::*;
    use crate::update_host::test_support::{ReadOnly, TestInstall, write_program, write_unit};

    const ARCHIVE: &[u8] = b"release archive";
    const NEW: &str = "99.0.0";

    fn release(platform: &str, arch: &str, environment: &str, asset: &str) -> CoreManifest {
        CoreManifest {
            schema_version: 1,
            version: NEW.into(),
            api_version: tunnet_common::local_api::API_VERSION,
            artifacts: vec![CoreArtifact {
                platform: platform.into(),
                arch: arch.into(),
                environment: (!environment.is_empty()).then(|| environment.into()),
                url: format!(
                    "https://github.com/tunnetio/core/releases/download/v99.0.0/tunnet-headless-99.0.0-{asset}"
                ),
                sha256: hex::encode(Sha256::digest(ARCHIVE)),
            }],
        }
    }

    fn release_for_this_platform() -> CoreManifest {
        let arch = std::env::consts::ARCH;
        if cfg!(target_os = "macos") {
            release("macos", arch, "", &format!("{arch}-apple-darwin.tar.gz"))
        } else {
            let env = if cfg!(target_env = "musl") {
                "musl"
            } else {
                "gnu"
            };
            let asset = format!("{arch}-unknown-linux-{env}.tar.gz");
            release("linux", arch, env, &asset)
        }
    }

    /// Leaves the staging directory as `CoreUpdater::stage` does.
    fn stage_release(paths: &StatePaths, manifest: &CoreManifest, archive: &[u8]) {
        let stage = paths.update_staging_dir();
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(
            stage.join("core-manifest.json"),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
        let extension = manifest.artifacts[0].archive_format().extension();
        std::fs::write(stage.join(format!("core.{extension}")), archive).unwrap();
        write_unit(&stage.join("payload"), NEW);
    }

    /// Stands in for the attestation lookup, which needs the network.
    async fn matches_digest(
        archive: &Path,
        _: &CoreManifest,
        artifact: &CoreArtifact,
    ) -> anyhow::Result<()> {
        let bytes = std::fs::read(archive)
            .with_context(|| format!("open staged archive {}", archive.display()))?;
        ensure!(hex::encode(Sha256::digest(bytes)) == artifact.sha256);
        Ok(())
    }

    async fn loads_staged_archive(manifest: &CoreManifest) -> anyhow::Result<()> {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), manifest, ARCHIVE);
        verify_staged(
            &install.paths().update_staging_dir(),
            manifest,
            &manifest.artifacts[0],
            matches_digest,
        )
        .await
    }

    #[tokio::test]
    async fn a_staged_tarball_is_loaded() {
        for (platform, arch, env, asset) in [
            ("linux", "x86_64", "gnu", "x86_64-unknown-linux-gnu.tar.gz"),
            ("macos", "aarch64", "", "aarch64-apple-darwin.tar.gz"),
        ] {
            loads_staged_archive(&release(platform, arch, env, asset))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_staged_zip_is_loaded() {
        let manifest = release("windows", "x86_64", "msvc", "x86_64-pc-windows-msvc.zip");
        loads_staged_archive(&manifest).await.unwrap();
    }

    #[tokio::test]
    async fn a_staged_update_is_activated() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);

        activate_staged(&install.host(), matches_digest)
            .await
            .unwrap();

        assert_eq!(install.installed(), [NEW, NEW]);
        assert!(install.paths().update_pending_file().exists());
    }

    async fn activation_restarts_once(manager: ServiceManager) {
        let install = TestInstall::new(manager, "old");
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);

        activate_staged(&install.host(), matches_digest)
            .await
            .unwrap();

        install.assert_restarted_once_into(NEW);
    }

    #[tokio::test]
    async fn an_update_restarts_the_systemd_service_once() {
        activation_restarts_once(ServiceManager::Systemd).await;
    }

    #[tokio::test]
    async fn an_update_restarts_the_launchd_service_once() {
        activation_restarts_once(ServiceManager::Launchd).await;
    }

    fn assert_not_activated(install: &TestInstall) {
        assert_eq!(install.installed(), ["old", "old"]);
        assert_eq!(install.service_calls(), []);
        assert!(!install.paths().update_pending_file().exists());
    }

    #[tokio::test]
    async fn an_archive_with_the_wrong_digest_is_not_activated() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), b"tampered");

        // The digest is compared before the attestation lookup, so this never
        // reaches the network.
        let error = activate_staged(&install.host(), verify_release)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("SHA-256 mismatch"), "{error:#}");
        assert_not_activated(&install);
    }

    #[tokio::test]
    async fn an_archive_without_a_valid_attestation_is_not_activated() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);

        let error = activate_staged(&install.host(), async |_: &Path, _: &_, _: &_| {
            anyhow::bail!("no valid attestation")
        })
        .await
        .unwrap_err();

        assert_eq!(error.to_string(), "no valid attestation");
        assert_not_activated(&install);
    }

    /// Activates a release in which one program runs `script` instead.
    async fn activation_with_a_program_that(script: &str, reason: &str) {
        for program in PROGRAMS {
            let install = TestInstall::new(ServiceManager::Systemd, "old");
            let paths = install.paths();
            stage_release(&paths, &release_for_this_platform(), ARCHIVE);
            write_program(&paths.update_staging_dir().join("payload"), program, script);

            let error = activate_staged(&install.host(), matches_digest)
                .await
                .expect_err("the update is refused");

            let error = format!("{error:#}");
            assert!(error.contains(program) && error.contains(reason), "{error}");
            assert_not_activated(&install);
        }
    }

    #[tokio::test]
    async fn a_program_that_cannot_run_is_not_installed() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        let paths = install.paths();
        stage_release(&paths, &release_for_this_platform(), ARCHIVE);
        let daemon = paths.update_staging_dir().join("payload/tunnetd");
        std::fs::write(daemon, "#!/no/such/loader\n").unwrap();

        let result = activate_staged(&install.host(), matches_digest).await;

        assert!(result.is_err(), "the update is refused");
        assert_not_activated(&install);
    }

    #[tokio::test]
    async fn a_program_that_fails_is_not_installed() {
        activation_with_a_program_that("echo no libc >&2; exit 1", "no libc").await;
    }

    #[tokio::test]
    async fn a_program_that_hangs_is_not_installed() {
        activation_with_a_program_that("exec sleep 60", "did not finish").await;
    }

    #[tokio::test]
    async fn a_program_of_another_version_is_not_installed() {
        activation_with_a_program_that("echo program 98.0.0", "98.0.0").await;
    }

    fn updater(paths: StatePaths) -> Arc<CoreUpdater> {
        let (events, _) = tokio::sync::broadcast::channel(8);
        Arc::new(CoreUpdater::new(paths, events))
    }

    fn record_pending_update(paths: &StatePaths) {
        let pending = PendingUpdate::new("old", NEW, tunnet_common::local_api::API_VERSION);
        crate::auto_update::write_pending(paths, &pending).unwrap();
    }

    /// Requests an update and tells whether it got as far as staging.
    async fn request(updater: &Arc<CoreUpdater>) -> (anyhow::Result<CoreUpdateStatus>, bool) {
        let mut staged = false;
        let stage = async {
            staged = true;
            Ok(())
        };
        let result = updater.update(stage, async { Ok(()) }).await;
        (result, staged)
    }

    #[tokio::test]
    async fn a_request_is_refused_while_an_update_is_pending() {
        let install = TestInstall::new(ServiceManager::Systemd, NEW);
        record_pending_update(&install.paths());
        let updater = updater(install.paths());

        let (result, staged) = request(&updater).await;

        assert!(result.is_err() && !staged);
        // The update on trial is still what the status is about.
        let status = updater.status().await;
        assert_eq!(status.phase, CoreUpdatePhase::HealthCheck);
        assert_eq!(status.error, None);
    }

    #[tokio::test]
    async fn a_request_waits_for_the_activation_before_it() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        let paths = install.paths();
        let updater = updater(install.paths());
        let activate = async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            record_pending_update(&paths);
            Ok(())
        };
        updater.update(async { Ok(()) }, activate).await.unwrap();

        let (result, staged) = request(&updater).await;

        assert!(result.is_err() && !staged);
    }

    #[tokio::test]
    async fn an_activation_keeps_the_saved_version_of_a_pending_one() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        let paths = install.paths();
        stage_release(&paths, &release_for_this_platform(), ARCHIVE);
        activate_staged(&install.host(), matches_digest)
            .await
            .unwrap();
        let saved =
            || std::fs::read_to_string(paths.update_previous_dir().join("tunnetd")).unwrap();
        assert!(saved().contains("tunnetd old"));

        let second = activate_staged(&install.host(), matches_digest).await;

        assert!(saved().contains("tunnetd old"), "{}", saved());
        assert!(second.is_err());
        assert!(paths.update_pending_file().exists());
        assert_eq!(install.installed(), [NEW, NEW]);
    }

    /// Requests an update whose activation fails, and returns the reason the
    /// status then gives.
    async fn reported_failure(install: &TestInstall) -> String {
        let updater = updater(install.paths());
        let host = install.host();
        let activate = async move { activate_staged(&host, matches_digest).await };
        updater.update(async { Ok(()) }, activate).await.unwrap();

        for _ in 0..200 {
            let status = updater.status().await;
            if status.phase == CoreUpdatePhase::Error {
                return status.error.unwrap_or_default();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the status stays at {:?}", updater.status().await.phase);
    }

    #[tokio::test]
    async fn a_failed_activation_is_an_error_in_the_status() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), b"tampered");

        reported_failure(&install).await;
        assert_not_activated(&install);
    }

    #[tokio::test]
    async fn a_refused_restart_is_an_error_in_the_status() {
        let install = TestInstall::new(ServiceManager::Systemd, "old").refusing_restarts();
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);

        let error = reported_failure(&install).await;

        assert!(error.contains("refused by the service manager"), "{error}");
        install.assert_restarted_once_into(NEW);
        assert_eq!(install.installed(), ["old", "old"]);
        assert!(!install.paths().update_pending_file().exists());
    }

    #[tokio::test]
    async fn an_update_that_cannot_be_installed_leaves_nothing_behind() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);
        let Some(_read_only) = ReadOnly::new(install.install_dir()) else {
            return;
        };

        let error = reported_failure(&install).await;

        assert!(error.contains("Permission denied"), "{error}");
        assert_not_activated(&install);
        assert!(!install.paths().update_previous_dir().exists());
        // Later updates are allowed.
        let (result, staged) = request(&updater(install.paths())).await;
        assert!(result.is_ok() && staged);
    }

    #[tokio::test]
    async fn an_update_that_cannot_save_the_old_programs_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt;

        let install = TestInstall::new(ServiceManager::Systemd, "old");
        stage_release(&install.paths(), &release_for_this_platform(), ARCHIVE);
        let daemon = install.install_dir().join("tunnetd");
        let allow = |mode| std::fs::set_permissions(&daemon, PermissionsExt::from_mode(mode));
        allow(0o000).unwrap();
        if std::fs::read(&daemon).is_ok() {
            // Permissions do not stop root.
            return;
        }

        reported_failure(&install).await;

        allow(0o755).unwrap();
        assert_not_activated(&install);
        assert!(!install.paths().update_previous_dir().exists());
    }

    #[tokio::test]
    async fn checking_the_channel_keeps_the_error_of_a_pending_update() {
        let install = TestInstall::new(ServiceManager::Systemd, "old");
        record_pending_update(&install.paths());
        let updater = updater(install.paths());
        updater.fail(&anyhow::anyhow!("cannot be undone")).await;

        let channel = async { Ok((Vec::new(), release_for_this_platform())) };
        let status = updater.check_channel(channel).await.unwrap();

        assert_eq!(status.phase, CoreUpdatePhase::Error);
        assert_eq!(status.error.as_deref(), Some("cannot be undone"));
    }
}

#[cfg(all(test, windows))]
mod worker_tests {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Command;

    use parking_lot::Mutex;
    use tunnet_common::state_dir::Origin;
    use tunnet_common::windows_test::{OrdinaryAccount, describe, program_data};

    use super::*;
    use crate::update_host::ServiceControl;

    /// The daemon that the worker replaces.
    const DAEMON: u32 = 7;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        Stop(u32),
        Start,
        InstallAndStart,
    }

    struct RecordingService(Arc<Mutex<Vec<Call>>>);

    impl ServiceControl for RecordingService {
        fn stop(&self, daemon: u32) {
            self.0.lock().push(Call::Stop(daemon));
        }

        fn start(&self) -> anyhow::Result<()> {
            self.0.lock().push(Call::Start);
            Ok(())
        }

        fn install_and_start(&self) -> anyhow::Result<()> {
            self.0.lock().push(Call::InstallAndStart);
            Ok(())
        }

        fn origin_of(&self, _: &Path) -> Origin {
            Origin::EarlierVersion
        }
    }

    /// An installation of an earlier version, whose daemon has staged an update.
    struct Machine {
        user: OrdinaryAccount,
        state_dir: PathBuf,
        host: UpdateHost,
        calls: Arc<Mutex<Vec<Call>>>,
        dir: tempfile::TempDir,
    }

    impl Machine {
        fn new() -> Option<Self> {
            let user = OrdinaryAccount::create()?;
            let dir = tempfile::tempdir().unwrap();
            let state_dir = program_data(dir.path()).join("tunnet");
            let paths = StatePaths::from_dir(state_dir.clone());
            let bin = state_dir.join("bin");
            let stage = paths.update_staging_dir();
            for (dir, version) in [(&bin, "old"), (&stage.join("payload"), "new")] {
                std::fs::create_dir_all(dir).unwrap();
                for program in PROGRAMS {
                    std::fs::write(dir.join(program), version).unwrap();
                }
            }
            std::fs::write(paths.state_file(), "networks").unwrap();
            let mut zip =
                zip::ZipWriter::new(std::fs::File::create(stage.join("core.zip")).unwrap());
            for program in PROGRAMS {
                let options = zip::write::SimpleFileOptions::default();
                zip.start_file(format!("release/{program}"), options)
                    .unwrap();
                std::io::Write::write_all(&mut zip, b"new").unwrap();
            }
            zip.finish().unwrap();
            let arch = std::env::consts::ARCH;
            let manifest = CoreManifest {
                schema_version: 1,
                version: "99.0.0".into(),
                api_version: tunnet_common::local_api::API_VERSION,
                artifacts: vec![CoreArtifact {
                    platform: "windows".into(),
                    arch: arch.into(),
                    environment: Some("msvc".into()),
                    url: format!(
                        "https://github.com/tunnetio/core/releases/download/v99.0.0/tunnet-headless-99.0.0-{arch}-pc-windows-msvc.zip"
                    ),
                    sha256: "0".repeat(64),
                }],
            };
            let manifest = serde_json::to_vec(&manifest).unwrap();
            std::fs::write(stage.join("core-manifest.json"), manifest).unwrap();
            let calls = Arc::default();
            let host = UpdateHost {
                version: "1.0.0".into(),
                paths,
                install_dir: bin,
                program_wait: Duration::from_secs(1),
                service: Box::new(RecordingService(Arc::clone(&calls))),
            };
            Some(Self {
                user,
                state_dir,
                host,
                calls,
                dir,
            })
        }

        async fn activate(&self) -> anyhow::Result<()> {
            let genuine = async |_: &Path, _: &_, _: &_| Ok(());
            run_worker(&self.host, WorkerTask::Activate, DAEMON, genuine).await
        }

        async fn activate_forged(&self) -> anyhow::Result<()> {
            let forged = async |_: &Path, _: &_, _: &_| anyhow::bail!("no valid attestation");
            run_worker(&self.host, WorkerTask::Activate, DAEMON, forged).await
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().clone()
        }

        fn read(&self, name: &str) -> Option<String> {
            std::fs::read_to_string(self.state_dir.join(name)).ok()
        }

        fn installed(&self) -> [Option<String>; 2] {
            PROGRAMS.map(|program| self.read(&format!("bin\\{program}")))
        }

        /// Plants a file, and keeps it open in a way that prevents a move.
        fn plant_and_hold(&self, name: &str) -> std::fs::File {
            let path = self.state_dir.join(name);
            let open = self.user.act(|| {
                std::fs::write(&path, "planted").unwrap();
                OpenOptions::new().read(true).share_mode(0).open(&path)
            });
            open.unwrap()
        }

        fn log(&self) -> String {
            self.read("service.log").unwrap_or_default()
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = tunnet_common::state_dir::forget(&self.state_dir);
        }
    }

    fn version(version: &str) -> [Option<String>; 2] {
        [Some(version.into()), Some(version.into())]
    }

    #[tokio::test]
    async fn an_update_keeps_the_state_and_moves_away_what_others_could_change() {
        let Some(machine) = Machine::new() else {
            return;
        };
        // An administrator's file, in a directory at the top of a disk.
        let elsewhere = machine.dir.path().join("ProgramData").join("other");
        std::fs::create_dir(&elsewhere).unwrap();
        let granted = Command::new("icacls")
            .arg(&elsewhere)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(granted.status.success(), "{granted:?}");
        let file = elsewhere.join("file");
        std::fs::write(&file, "by an administrator").unwrap();
        let config = machine.state_dir.join("tunnet.toml");
        machine.user.act(|| {
            std::fs::write(&file, "planted").unwrap();
            std::fs::rename(&file, &config).unwrap();
        });

        machine.activate().await.unwrap();

        let log = machine.log();
        assert_eq!(machine.installed(), version("new"), "{log}");
        assert_eq!(
            machine.calls(),
            [Call::Stop(DAEMON), Call::InstallAndStart],
            "{log}"
        );
        assert_eq!(machine.read("state.json").as_deref(), Some("networks"));
        assert!(!config.exists(), "{}\nlog:\n{log}", describe(&config));
        assert!(log.contains("tunnet.toml is not used"), "{log}");
        // The new version finds all it needs to go back.
        assert!(tunnet_common::state_dir::is_protected(&machine.state_dir));
        for program in PROGRAMS {
            let saved = machine.read(&format!("update\\previous\\{program}"));
            assert_eq!(saved.as_deref(), Some("old"), "{program}\n{log}");
        }
        assert!(machine.host.paths.update_pending_file().exists(), "{log}");
    }

    #[tokio::test]
    async fn a_service_that_cannot_be_protected_during_an_update_starts_as_it_was() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let _open = machine.plant_and_hold("tunnet.toml");

        let error = machine.activate().await.unwrap_err();

        // To install it means to protect the directory first, which fails too.
        let details = format!("{error:#}\nlog:\n{}", machine.log());
        assert_eq!(
            machine.calls(),
            [Call::Stop(DAEMON), Call::Start],
            "{details}"
        );
        assert_eq!(machine.installed(), version("old"), "{details}");
        assert!(machine.log().contains("tunnet.toml"), "{details}");
    }

    #[tokio::test]
    async fn an_update_that_fails_before_it_stops_the_service_says_why_in_the_log() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let error = machine.activate_forged().await.unwrap_err();

        let log = machine.log();
        assert_eq!(machine.calls(), [], "{error:#}");
        assert_eq!(machine.installed(), version("old"), "{error:#}");
        let reason = "no valid attestation";
        assert!(log.contains(reason), "log: {log}\nerror: {error:#}");
    }
}
