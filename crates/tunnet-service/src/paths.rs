use std::path::{Path, PathBuf};

use tunnet_common::send::INBOX_DIR_NAME;
use tunnet_common::state_dir::SET_ASIDE_DIR;
#[cfg(windows)]
use tunnet_common::state_dir::{Origin, protect, report};

/// System-wide state directory used by the Tunnet service.
pub fn system_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/tunnet")
    }
    #[cfg(windows)]
    {
        let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(base).join("tunnet")
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("./tunnet-state")
    }
}

pub fn resolve_state_dir(state_dir: Option<&str>) -> PathBuf {
    state_dir
        .map(PathBuf::from)
        .unwrap_or_else(system_state_dir)
}

fn daemon_name() -> &'static str {
    if cfg!(windows) {
        "tunnetd.exe"
    } else {
        "tunnetd"
    }
}

#[cfg(windows)]
fn cli_name() -> &'static str {
    "tunnet.exe"
}

/// Canonical directory for service/daemon binaries on Windows.
///
/// Layout (Windows): `%ProgramData%\tunnet\bin\` holds the *active* copies of
/// `tunnet.exe` and `tunnetd.exe`. SCM always points at `tunnetd.exe` here.
/// The desktop app may live under Program Files / NSIS `$INSTDIR`;
/// install/update paths must stage into this directory via [`stage_daemon_exe`]
/// so users never have competing "active" daemon copies.
#[cfg(windows)]
pub fn installed_bin_dir(state_dir: Option<&str>) -> PathBuf {
    resolve_state_dir(state_dir).join("bin")
}

#[cfg(windows)]
pub fn installed_daemon_exe(state_dir: Option<&str>) -> PathBuf {
    installed_bin_dir(state_dir).join(daemon_name())
}

fn path_is_release(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "release")
}

/// Whether `dir` is where Cargo puts programs.
fn is_build_dir(dir: &Path) -> bool {
    ["debug", "release"]
        .iter()
        .any(|profile| dir.ends_with(Path::new("target").join(profile)))
}

/// The daemon next to a client in `start`. A client that was built there also
/// finds newer ones in the build directories of the workspaces around it.
fn newest_workspace_daemon(start: &Path, name: &str) -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    let mut consider = |path: PathBuf| {
        if !path.is_file() {
            return;
        }
        let Ok(modified) = std::fs::metadata(&path).and_then(|m| m.modified()) else {
            return;
        };
        let take = match &best {
            None => true,
            Some((best_time, best_path)) => {
                modified > *best_time
                    || (modified == *best_time
                        && path_is_release(&path)
                        && !path_is_release(best_path))
            }
        };
        if take {
            best = Some((modified, path));
        }
    };

    consider(start.join(name));
    if is_build_dir(start) {
        for ancestor in start.ancestors() {
            for profile in ["debug", "release"] {
                consider(ancestor.join("target").join(profile).join(name));
            }
        }
    }
    best.map(|(_, path)| path)
}

pub fn resolve_daemon_exe() -> anyhow::Result<PathBuf> {
    let name = daemon_name();
    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
        && let Some(found) = newest_workspace_daemon(dir, name)
    {
        return Ok(found);
    }
    if let Some(path) = find_on_path(name) {
        return Ok(path);
    }
    #[cfg(windows)]
    {
        let staged = installed_daemon_exe(None);
        if staged.is_file() {
            return Ok(staged);
        }
    }
    anyhow::bail!("could not find {name}; place it next to tunnet or on PATH")
}

#[cfg(windows)]
pub fn daemon_outdated(state_dir: Option<&str>) -> anyhow::Result<bool> {
    let source = resolve_daemon_exe()?;
    let dest = installed_daemon_exe(state_dir);
    // Source may already *be* the staged binary (e.g. running from ProgramData).
    let source_canon = source.canonicalize().unwrap_or_else(|_| source.clone());
    let dest_canon = dest.canonicalize().unwrap_or_else(|_| dest.clone());
    if source_canon == dest_canon {
        return Ok(false);
    }
    if !dest.is_file() {
        return Ok(true);
    }
    Ok(!same_artifact(&source, &dest))
}

/// Stage daemon and CLI into [`installed_bin_dir`] and return the
/// staged `tunnetd` path. This is the only path SCM should run.
#[cfg(windows)]
pub fn stage_daemon_exe(state_dir: Option<&str>) -> anyhow::Result<PathBuf> {
    let source = resolve_daemon_exe()?;
    let origin = crate::origin_of(&resolve_state_dir(state_dir));
    stage_from(&source.canonicalize().unwrap_or(source), state_dir, origin)
}

#[cfg(windows)]
fn stage_from(source: &Path, state_dir: Option<&str>, origin: Origin) -> anyhow::Result<PathBuf> {
    // The service will run what is in there.
    protect_and_print(&resolve_state_dir(state_dir), origin)?;
    let dest_dir = installed_bin_dir(state_dir);
    std::fs::create_dir_all(&dest_dir)
        .map_err(|e| anyhow::anyhow!("create {}: {e}", dest_dir.display()))?;
    let dest = installed_daemon_exe(state_dir);

    let source_is_dest = source
        .canonicalize()
        .ok()
        .zip(dest.canonicalize().ok())
        .is_some_and(|(a, b)| a == b);
    if !source_is_dest {
        tunnet_common::persistence::atomic_copy(source, &dest).map_err(|error| {
            anyhow::anyhow!("copy {} to {}: {error}", source.display(), dest.display())
        })?;
    }

    if let Some(dir) = source.parent() {
        let cli = dir.join(cli_name());
        if cli.is_file() {
            let cli_dest = dest_dir.join(cli_name());
            tunnet_common::persistence::atomic_copy(&cli, &cli_dest).map_err(|error| {
                anyhow::anyhow!("copy {} to {}: {error}", cli.display(), cli_dest.display())
            })?;
        }
    }

    Ok(dest)
}

/// Protects the state directory, and tells the person who runs a command what
/// became of it.
#[cfg(windows)]
pub(crate) fn protect_and_print(state_dir: &Path, origin: Origin) -> anyhow::Result<()> {
    for line in report(&protect(state_dir, origin)?) {
        eprintln!("warning: {line}");
    }
    Ok(())
}

/// Wipe enrollment/config state under `dir`, preserving `bin/` (staged service
/// binaries), the default inbox of a privileged daemon, and what was set aside.
pub fn wipe_state_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    // Or it might empty another directory.
    #[cfg(windows)]
    if crate::is_admin() {
        protect_and_print(dir, crate::origin_of(dir))?;
    }
    for entry in
        std::fs::read_dir(dir).map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
        let path = entry.path();
        let name = entry.file_name();
        if ["bin", INBOX_DIR_NAME, SET_ASIDE_DIR]
            .iter()
            .any(|kept| name == *kept)
        {
            continue;
        }
        if path.is_dir() {
            std::fs::remove_dir_all(&path).map_err(|e| {
                anyhow::anyhow!("wipe {} (is tunnetd still running?): {e}", path.display())
            })?;
        } else {
            std::fs::remove_file(&path).map_err(|e| {
                anyhow::anyhow!("wipe {} (is tunnetd still running?): {e}", path.display())
            })?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn same_artifact(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    if ma.len() != mb.len() {
        return false;
    }
    match (ma.modified(), mb.modified()) {
        (Ok(ta), Ok(tb)) => ta == tb,
        _ => false,
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{newest_workspace_daemon, system_state_dir, wipe_state_dir};

    fn test_root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "tunnet-ws-daemon-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn daemon_name_for_tests() -> &'static str {
        if cfg!(windows) {
            "tunnetd.exe"
        } else {
            "tunnetd"
        }
    }

    #[test]
    fn workspace_daemon_is_found_from_nested_desktop_target() {
        let root = test_root();
        let name = daemon_name_for_tests();
        let daemon = root.join("target").join("debug").join(name);
        std::fs::create_dir_all(daemon.parent().unwrap()).unwrap();
        std::fs::write(&daemon, b"daemon").unwrap();
        let desktop_dir = root
            .join("apps")
            .join("desktop")
            .join("src-tauri")
            .join("target")
            .join("debug");
        std::fs::create_dir_all(&desktop_dir).unwrap();
        let found = newest_workspace_daemon(&desktop_dir, name);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.as_deref(), Some(daemon.as_path()));
    }

    /// Any account can make such a directory at the top of a disk, or in
    /// `%ProgramData%`, and its newer program would run as the service.
    #[test]
    fn an_installed_client_takes_the_daemon_next_to_it_only() {
        let root = test_root();
        let name = daemon_name_for_tests();
        let bin = root.join("tunnet").join("bin");
        let planted = root.join("target").join("debug").join(name);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
        std::fs::write(&planted, b"planted").unwrap();

        let without_a_daemon = newest_workspace_daemon(&bin, name);
        let installed = bin.join(name);
        std::fs::write(&installed, b"daemon").unwrap();
        let long_ago = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
        let file = std::fs::File::options().write(true).open(&installed);
        file.unwrap().set_modified(long_ago).unwrap();
        let with_a_daemon = newest_workspace_daemon(&bin, name);

        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(without_a_daemon, None);
        assert_eq!(with_a_daemon, Some(installed));
    }

    #[test]
    fn newer_release_tunnetd_wins_over_stale_debug_sibling() {
        let root = test_root();
        let name = daemon_name_for_tests();
        let debug_dir = root.join("target").join("debug");
        let release_dir = root.join("target").join("release");
        std::fs::create_dir_all(&debug_dir).unwrap();
        std::fs::create_dir_all(&release_dir).unwrap();
        let debug = debug_dir.join(name);
        let release = release_dir.join(name);
        std::fs::write(&debug, b"old").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::write(&release, b"new").unwrap();
        let found = newest_workspace_daemon(&debug_dir, name);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.as_deref(), Some(release.as_path()));
    }

    #[test]
    fn a_reset_keeps_the_programs_the_received_files_and_what_was_set_aside() {
        let state = test_root();
        // As the installation did. Otherwise the reset does not trust it.
        #[cfg(windows)]
        if crate::is_admin() {
            super::protect(&state, super::Origin::Unknown).unwrap();
        }
        let program = format!("bin/{}", daemon_name_for_tests());
        for file in [
            program.as_str(),
            "inbox/photo.jpg",
            "inbox/album/1.jpg",
            "set-aside/1/state.json",
            "state.json",
            "blobs/blobs.db",
        ] {
            let path = state.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, file).unwrap();
        }

        let wiped = wipe_state_dir(&state);

        let kept = |file: &str| std::fs::read_to_string(state.join(file)).ok();
        let received = [kept("inbox/photo.jpg"), kept("inbox/album/1.jpg")];
        let kept_program = kept(&program);
        let set_aside = kept("set-aside/1/state.json");
        let state_left = [state.join("state.json"), state.join("blobs")].map(|path| path.exists());
        #[cfg(windows)]
        let _ = tunnet_common::state_dir::forget(&state);
        std::fs::remove_dir_all(&state).unwrap();
        wiped.unwrap();
        assert_eq!(kept_program.as_deref(), Some(program.as_str()));
        assert_eq!(set_aside.as_deref(), Some("set-aside/1/state.json"));
        assert_eq!(state_left, [false, false]);
        assert_eq!(
            received.each_ref().map(Option::as_deref),
            [Some("inbox/photo.jpg"), Some("inbox/album/1.jpg")]
        );
    }

    #[test]
    fn system_dir_matches_platform() {
        #[cfg(unix)]
        assert_eq!(
            system_state_dir(),
            std::path::PathBuf::from("/var/lib/tunnet")
        );
        #[cfg(windows)]
        {
            let dir = system_state_dir();
            assert!(dir.ends_with("tunnet"), "got {}", dir.display());
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use tunnet_common::windows_test::{
        CLOSED_STATE_DIR, Forged, OrdinaryAccount, describe, program_data,
    };

    use super::*;

    struct Machine {
        user: OrdinaryAccount,
        /// The `tunnetd.exe` to install.
        source: PathBuf,
        state_dir: PathBuf,
        _dir: tempfile::TempDir,
    }

    impl Machine {
        fn new() -> Option<Self> {
            let user = OrdinaryAccount::create()?;
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join(daemon_name());
            std::fs::write(&source, "daemon").unwrap();
            Some(Self {
                user,
                source,
                state_dir: program_data(dir.path()).join("tunnet"),
                _dir: dir,
            })
        }

        fn install(&self, origin: Origin) -> anyhow::Result<PathBuf> {
            stage_from(&self.source, self.state_dir.to_str(), origin)
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = tunnet_common::state_dir::forget(&self.state_dir);
        }
    }

    #[test]
    fn an_ordinary_account_cannot_add_to_the_state_directory_after_an_installation() {
        let Some(machine) = Machine::new() else {
            return;
        };

        let installed = machine.install(Origin::Unknown).unwrap();

        for dir in [&machine.state_dir, &machine.state_dir.join("bin")] {
            let added = machine
                .user
                .act(|| std::fs::write(dir.join("added.dll"), ""));
            assert!(added.is_err(), "added to {}", describe(dir));
        }
        // Everyone runs the client from there.
        let program = machine.user.act(|| std::fs::read_to_string(installed));
        assert_eq!(program.unwrap(), "daemon");
    }

    #[test]
    fn a_first_installation_does_not_use_the_state_directory_of_an_ordinary_account() {
        let Some(machine) = Machine::new() else {
            return;
        };
        machine.user.act(|| {
            std::fs::create_dir_all(machine.state_dir.join("bin")).unwrap();
            std::fs::write(machine.state_dir.join("tunnet.toml"), "planted").unwrap();
        });

        let installed = machine.install(Origin::Unknown).unwrap();

        assert_eq!(std::fs::read_to_string(installed).unwrap(), "daemon");
        assert!(!machine.state_dir.join("tunnet.toml").exists());
        let added = machine
            .user
            .act(|| std::fs::write(machine.state_dir.join("added"), ""));
        assert!(added.is_err(), "{}", describe(&machine.state_dir));
    }

    /// Of an existing installation, because it may hold networks.
    #[test]
    fn an_installation_refuses_the_state_directory_of_an_ordinary_account() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let bin = machine.state_dir.join("bin");
        machine.user.act(|| std::fs::create_dir_all(&bin)).unwrap();

        let installed = machine.install(Origin::EarlierVersion);

        let program = bin.join(daemon_name());
        assert!(!program.exists(), "{installed:?} {}", describe(&program));
        let error = installed.unwrap_err().to_string();
        assert!(error.contains("belongs to"), "{error}");
    }

    #[test]
    fn a_library_planted_next_to_the_programs_is_gone_after_an_installation() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let bin = machine.state_dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let planted = bin.join("version.dll");
        machine
            .user
            .act(|| std::fs::write(&planted, "planted"))
            .unwrap();

        let installed = machine.install(Origin::EarlierVersion).unwrap();

        assert!(
            !planted.exists(),
            "the daemon could load {}",
            describe(&planted)
        );
        assert_eq!(std::fs::read_to_string(installed).unwrap(), "daemon");
    }
    #[test]
    fn a_reset_does_not_empty_the_directory_that_a_link_leads_to() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let elsewhere = machine.source.with_file_name("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let document = elsewhere.join("document");
        std::fs::write(&document, "document").unwrap();
        std::os::windows::fs::symlink_dir(&elsewhere, &machine.state_dir).unwrap();

        let wiped = wipe_state_dir(&machine.state_dir);

        assert!(document.exists(), "deleted through the link: {wiped:?}");
        let link = std::fs::symlink_metadata(&machine.state_dir).unwrap();
        assert!(!link.is_symlink(), "{}", describe(&machine.state_dir));
    }
    /// Such a directory passes every check of its owner and access list.
    #[test]
    fn a_first_installation_does_not_use_a_forged_state_directory() {
        let Some(machine) = Machine::new() else {
            return;
        };
        let from = machine.source.with_file_name("forged");
        let forged = Forged::dir(
            &machine.user,
            &from,
            &machine.state_dir,
            CLOSED_STATE_DIR,
            |dir| {
                std::fs::write(dir.join("tunnet.toml"), "planted").unwrap();
            },
        );

        let installed = machine.install(Origin::Unknown).unwrap();

        assert!(!machine.state_dir.join("tunnet.toml").exists());
        forged.open_up(&machine.user);
        let changed = machine.user.act(|| {
            (
                std::fs::write(machine.state_dir.join("added"), ""),
                std::fs::rename(installed.parent().unwrap(), machine.state_dir.join("old")),
            )
        });
        assert!(
            changed.0.is_err() && changed.1.is_err(),
            "{changed:?} {}",
            describe(&machine.state_dir)
        );
        assert_eq!(std::fs::read_to_string(installed).unwrap(), "daemon");
    }
}
