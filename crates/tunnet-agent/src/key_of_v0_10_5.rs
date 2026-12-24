//! Takes over the state of v0.10.5 on macOS, where the Keychain gives its key
//! only to the `tunnetd` that stored it, by the hash of its code.
//!
//! That program runs once more, on a copy that has only the secrets. So it
//! starts without a network, and answers its Local API on a socket of its own.
//! `tunnet logout` makes it save the secrets again, here without the Keychain.
//! The login is lost, because no other request saves without starting more.
//!
//! If v0.10.5 stored a key after its program was replaced, this version gets that
//! one. It then saves the state once, because the next version would not.
//!
//! To drop the state of v0.10.5, delete this module too.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tunnet_core::secret_store::{
    copy_secrets_of_v0_10_5, is_key_withheld, is_taken_over, save_while_key_is_given,
    take_secrets_of_v0_10_5,
};
use tunnet_core::{SealPolicy, StatePaths};

use crate::unit_swap::KEPT;
use crate::update_host::UpdateHost;

/// It needs less than a second. An update that hangs has to end on its own, in
/// the time that a new version has to start.
const LIMIT: Duration = Duration::from_secs(10);

/// The name of the directory for the copy of the secrets.
const PRIVATE: &str = "v0.10.5-key";

/// Returns whether it did. If it fails, the daemon cannot load its state, and says
/// what to do.
pub(crate) async fn take(host: &UpdateHost, policy: SealPolicy) -> bool {
    take_within(LIMIT, host, policy).await
}

async fn take_within(limit: Duration, host: &UpdateHost, policy: SealPolicy) -> bool {
    if host.paths.root().iter().any(|name| name == PRIVATE) {
        // This is the program that is run for the key.
        return false;
    }
    let private = Private(host.paths.root().join(PRIVATE));
    // A process that was killed can have left it.
    private.delete();
    // The next version would not get the key that this one gets.
    let saved = match save_while_key_is_given(&host.paths, policy) {
        Ok(saved) => saved,
        Err(error) => {
            tracing::error!(
                ?error,
                "the state of v0.10.5 is not saved in the present format"
            );
            false
        }
    };
    let kept = host.install_dir.join(KEPT);
    if is_taken_over(&host.paths) {
        let _ = std::fs::remove_file(&kept);
    }
    if !is_key_withheld(&host.paths) {
        return saved;
    }
    let previous = host.paths.update_previous_dir().join("tunnetd");
    for program in [&kept, &previous].into_iter().filter(|path| path.is_file()) {
        let taken = take_with(program, &private, limit, &host.paths, policy).await;
        private.delete();
        match taken {
            Ok(()) => {
                tracing::warn!(
                    "took over the state of v0.10.5, whose key was in the Keychain, except for \
                     the login: run `tunnet login` again if you need it"
                );
                let _ = std::fs::remove_file(&kept);
                return true;
            }
            Err(error) => {
                let program = program.display();
                tracing::error!(?error, "{program} did not give the key of the state");
            }
        }
    }
    false
}

/// A directory that nobody else can enter. For a moment it holds the secrets in
/// plain form.
struct Private(PathBuf);

impl Private {
    fn delete(&self) {
        if self.0.exists()
            && let Err(error) = std::fs::remove_dir_all(&self.0)
        {
            let dir = self.0.display();
            tracing::error!(?error, "delete {dir} yourself: it can hold secrets");
        }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        self.delete();
    }
}

async fn take_with(
    program: &Path,
    private: &Private,
    limit: Duration,
    paths: &StatePaths,
    policy: SealPolicy,
) -> Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(&private.0)?;
    let copy = StatePaths::from_dir(private.0.join("state"));
    copy.ensure()?;
    copy_secrets_of_v0_10_5(paths, &copy)?;
    // It lets everyone into the directory of its socket.
    std::fs::create_dir(private.0.join("ipc"))?;
    let socket = private.0.join("ipc").join("s");
    let log = private.0.join("log");
    let output = std::fs::File::create(&log)?;
    let mut daemon = tokio::process::Command::new(program)
        .env_clear()
        // Says which Keychain is meant.
        .envs(std::env::var_os("HOME").map(|home| ("HOME", home)))
        .env("TUNNET_STATE_DIR", copy.root())
        .env("TUNNET_API_PATH", &socket)
        .env("TUNNET_NO_ENCRYPT_STATE", "true")
        .current_dir(copy.root())
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output)
        .kill_on_drop(true)
        .spawn()?;
    let saved = tokio::select! {
        saved = tokio::time::timeout(limit, save_again(&socket)) => {
            saved.context("it did not answer in time").flatten()
        }
        ended = daemon.wait() => ended
            .map_err(Into::into)
            .and_then(|status| anyhow::bail!("it ended: {status}")),
    };
    let _ = daemon.kill().await;
    saved.with_context(|| {
        let log = std::fs::read_to_string(&log).unwrap_or_default();
        format!("it wrote: {}", log.trim())
    })?;
    take_secrets_of_v0_10_5(paths, &copy, policy)
}

/// `tunnet logout`, once there is something that answers.
async fn save_again(socket: &Path) -> Result<()> {
    let mut stream = loop {
        match UnixStream::connect(socket).await {
            Ok(stream) => break stream,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    let request = b"POST /v1/auth/logout HTTP/1.1\r\nhost: tunnet\r\nconnection: close\r\n\r\n";
    stream.write_all(request).await?;
    let mut answer = [0; 1024];
    let length = stream.read(&mut answer).await?;
    let answer = String::from_utf8_lossy(&answer[..length]);
    ensure!(answer.starts_with("HTTP/1.1 200 "), "it answered: {answer}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use tunnet_service::ServiceManager;

    use super::*;
    use crate::state_of_v0_10_5::{
        copies_of_secrets, files, install_stand_in, seal_with_keychain, unpack,
    };
    use crate::update_host::test_support::{TestInstall, write_program};

    const PLAINTEXT: SealPolicy = SealPolicy {
        allow_encrypt: false,
    };

    fn installed_by_hand(state_of: &str) -> TestInstall {
        let install = TestInstall::new(ServiceManager::Launchd, "new");
        unpack(state_of, install.paths().root());
        seal_with_keychain(&install.paths());
        install
    }

    async fn assert_not_taken(install: &TestInstall, limit: Duration) {
        let before = files(&install.paths());

        take_within(limit, &install.host(), PLAINTEXT).await;

        assert_eq!(files(&install.paths()), before);
        let copies = copies_of_secrets(install.paths().root());
        assert_eq!(copies, ["state.enc", "state.enc.meta"]);
        assert!(install.install_dir().join(KEPT).exists());
    }

    /// As with a dialog of the Keychain that nobody sees.
    #[tokio::test]
    async fn a_program_that_hangs_or_ends_changes_nothing() {
        for script in ["kill -STOP $$", "exit 1"] {
            let install = installed_by_hand("coordinator");
            write_program(&install.install_dir(), KEPT, script);
            assert_not_taken(&install, Duration::from_millis(500)).await;
        }
    }

    /// The secrets are those of the coordinator.
    #[tokio::test]
    async fn secrets_of_another_node_are_not_taken() {
        let install = installed_by_hand("member");
        install_stand_in(&install.install_dir().join(KEPT));
        assert_not_taken(&install, LIMIT).await;
    }

    /// v0.10.5 saves a new network in `state.json` first, and may end there.
    #[tokio::test]
    async fn a_network_without_saved_secrets_does_not_hold_up_the_others() {
        let install = installed_by_hand("coordinator");
        let state_file = install.paths().state_file();
        let state = std::fs::read(&state_file).unwrap();
        let mut state: serde_json::Value = serde_json::from_slice(&state).unwrap();
        let networks = state["networks"].as_array_mut().unwrap();
        let mut unfinished = networks[0].clone();
        unfinished["network_id"] = "6b8c5cfa-0000-4000-8000-000000000105".into();
        networks.push(unfinished);
        std::fs::write(&state_file, state.to_string()).unwrap();
        install_stand_in(&install.install_dir().join(KEPT));

        take(&install.host(), PLAINTEXT).await;

        assert_eq!(copies_of_secrets(install.paths().root()), ["state.enc"]);
        let (secrets, _) = tunnet_core::secret_store::load_secrets(&install.paths()).unwrap();
        assert_eq!(secrets.networks.len(), 1);
    }

    /// A reset wipes the state, not the programs.
    #[tokio::test]
    async fn the_kept_program_goes_once_there_is_no_state_that_needs_it() {
        let install = TestInstall::new(ServiceManager::Launchd, "new");
        let kept = install.install_dir().join(KEPT);
        write_program(&install.install_dir(), KEPT, "exit 1");

        take(&install.host(), PLAINTEXT).await;

        assert!(!kept.exists());
    }

    /// As for a daemon that a person starts without `sudo`.
    #[tokio::test]
    async fn the_kept_program_stays_if_the_state_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;

        let install = installed_by_hand("coordinator");
        let kept = install.install_dir().join(KEPT);
        write_program(&install.install_dir(), KEPT, "exit 1");
        let secrets = install.paths().secrets_file();
        std::fs::set_permissions(&secrets, PermissionsExt::from_mode(0o000)).unwrap();
        if std::fs::read(&secrets).is_ok() {
            // Permissions do not stop root.
            return;
        }

        take(&install.host(), PLAINTEXT).await;

        assert!(kept.exists());
    }

    /// The error then says to put it back, and the program is needed again.
    #[tokio::test]
    async fn the_kept_program_stays_if_only_a_part_of_the_state_is_gone() {
        let install = installed_by_hand("coordinator");
        write_program(&install.install_dir(), KEPT, "exit 1");
        std::fs::remove_file(install.paths().root().join("state.enc.meta")).unwrap();

        take(&install.host(), PLAINTEXT).await;

        assert!(install.install_dir().join(KEPT).exists());
    }

    /// If it is not that of v0.10.5, it finds itself there, and would run itself
    /// again and again.
    #[tokio::test]
    async fn a_program_that_is_run_for_the_key_runs_no_other() {
        let install = installed_by_hand("coordinator");
        install_stand_in(&install.install_dir().join(KEPT));
        let copy = StatePaths::from_dir(install.paths().root().join("v0.10.5-key/state"));
        copy.ensure().unwrap();
        copy_secrets_of_v0_10_5(&install.paths(), &copy).unwrap();
        let before = files(&copy);
        let host = UpdateHost {
            paths: copy.clone(),
            ..install.host()
        };

        assert!(!take(&host, PLAINTEXT).await);

        assert_eq!(files(&copy), before);
    }

    #[tokio::test]
    async fn secrets_in_plain_form_that_a_crash_left_are_deleted() {
        let install = TestInstall::new(ServiceManager::Launchd, "new");
        let paths = install.paths();
        unpack("coordinator", &paths.root().join("v0.10.5-key/state"));

        take(&install.host(), PLAINTEXT).await;

        assert_eq!(copies_of_secrets(paths.root()), [""; 0]);
    }
}
