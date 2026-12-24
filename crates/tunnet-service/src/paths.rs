use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use tunnet_common::installation::Installation;
use tunnet_common::send::INBOX_DIR_NAME;
use tunnet_common::state_dir::LEFT_BEHIND;

/// System-wide state directory used by the Tunnet service.
pub fn system_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/tunnet")
    }
    #[cfg(windows)]
    {
        Installation::system().state_dir()
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("./tunnet-state")
    }
}

pub fn resolve_state_dir(state_dir: Option<&str>) -> PathBuf {
    #[cfg(windows)]
    return Installation::system().choose(state_dir);
    #[cfg(not(windows))]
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
    #[cfg(windows)]
    let (installed, open_dir) = {
        let installation = Installation::system();
        (
            Some(installation.daemon()),
            Some(installation.old_dir.join("bin")),
        )
    };
    #[cfg(not(windows))]
    let (installed, open_dir) = (None, None::<PathBuf>);
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(path) = installed_or_on_path(name, installed, open_dir.as_deref(), &search_path) {
        return Ok(path);
    }
    anyhow::bail!("could not find {name}; place it next to tunnet or on PATH")
}

#[cfg(windows)]
pub fn daemon_outdated() -> anyhow::Result<bool> {
    let source = resolve_daemon_exe()?;
    let dest = Installation::system().daemon();
    // Source may already *be* the staged binary.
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

/// Copies the daemon and the client to where the service and people run them. The
/// desktop app may be elsewhere, but only these are the active ones.
#[cfg(windows)]
pub(crate) fn stage_programs() -> anyhow::Result<()> {
    let source = resolve_daemon_exe()?;
    let source = source.canonicalize().unwrap_or(source);
    let installation = Installation::system();
    let bin = installation.programs();
    let is_installed = installation
        .daemon()
        .canonicalize()
        .is_ok_and(|installed| installed == source);
    if is_installed {
        return Ok(());
    }
    let client = source.with_file_name(cli_name());
    for program in [source, client] {
        let Some(name) = program.file_name().filter(|_| program.is_file()) else {
            continue;
        };
        let to = bin.join(name);
        tunnet_common::persistence::atomic_copy(&program, &to).map_err(|error| {
            anyhow::anyhow!("copy {} to {}: {error}", program.display(), to.display())
        })?;
    }
    Ok(())
}

/// Wipes the state in `dir`, and what belongs to it elsewhere if it is that of the
/// system. What stays is `bin/`, where a client may be installed, the default inbox
/// of a privileged daemon, and the note that an earlier version still has to be
/// cleaned up.
pub fn wipe_state_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    // The state of an earlier version is wiped too.
    #[cfg(windows)]
    if dir == system_state_dir() {
        let installation = Installation::system();
        if let Err(error) = installation.finish(&crate::InstalledService::new(dir)) {
            eprintln!("warning: {error:#}");
        }
    }
    for entry in
        std::fs::read_dir(dir).map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
        let path = entry.path();
        let name = entry.file_name();
        if ["bin", INBOX_DIR_NAME, LEFT_BEHIND]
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
    // Last, so that the state in use is wiped also if one of these cannot be.
    #[cfg(windows)]
    if dir == system_state_dir() {
        let installation = Installation::system();
        installation
            .wipe_earlier_states()
            .map_err(|e| anyhow::anyhow!("wipe {}: {e}", installation.dir.display()))?;
    }
    // A daemon that starts deletes it, but there may be no service. That of a service
    // with another state directory still needs it.
    #[cfg(target_os = "macos")]
    if crate::state_dirs_to_reset(None)
        .last()
        .is_some_and(|used| used == dir)
        && let Some(programs) = std::env::current_exe()?.parent()
    {
        let _ = std::fs::remove_file(programs.join(crate::DAEMON_OF_V0_10_5));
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

/// The daemon for a client that has none next to it, such as the desktop app. It is
/// about to run with all rights, so it never comes from `open_dir`.
fn installed_or_on_path(
    name: &str,
    installed: Option<PathBuf>,
    open_dir: Option<&Path>,
    search_path: &OsStr,
) -> Option<PathBuf> {
    let open_dir = open_dir.and_then(|dir| dir.canonicalize().ok());
    let on_path = std::env::split_paths(search_path)
        .filter(|dir| open_dir.is_none() || dir.canonicalize().ok() != open_dir)
        .map(|dir| dir.join(name));
    installed
        .into_iter()
        .chain(on_path)
        .find(|candidate| candidate.is_file())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{installed_or_on_path, newest_workspace_daemon, system_state_dir, wipe_state_dir};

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

    /// Every account can add directories to its own search path, and the machine's
    /// can still name the open directory of an earlier version.
    #[test]
    fn the_installed_daemon_comes_before_the_search_path() {
        let dir = tempfile::tempdir().unwrap();
        let name = daemon_name_for_tests();
        let [installed, old, other] = ["installed", "old", "other"].map(|bin| {
            let bin = dir.path().join(bin);
            std::fs::create_dir(&bin).unwrap();
            std::fs::write(bin.join(name), "daemon").unwrap();
            bin
        });
        let installed = installed.join(name);
        let search_path = std::env::join_paths([&old, &other]).unwrap();
        let find = || installed_or_on_path(name, Some(installed.clone()), Some(&old), &search_path);

        assert_eq!(find(), Some(installed.clone()));
        std::fs::remove_file(&installed).unwrap();
        assert_eq!(find(), Some(other.join(name)));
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
    fn a_reset_keeps_only_the_installed_programs_and_the_received_files() {
        let state = test_root();
        let program = format!("bin/{}", daemon_name_for_tests());
        for file in [
            program.as_str(),
            "inbox/photo.jpg",
            "inbox/album/1.jpg",
            "state.json",
            "state.enc",
            "tunnet.toml",
            "blobs/blobs.db",
            "transfers/blobs.db",
            "uploads/1/part",
            "update/previous/state.enc",
            "v0.10.5-key/state/state.enc",
        ] {
            let path = state.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, file).unwrap();
        }

        let wiped = wipe_state_dir(&state);

        let kept = |file: &str| std::fs::read_to_string(state.join(file)).ok();
        let received = [kept("inbox/photo.jpg"), kept("inbox/album/1.jpg")];
        let kept_program = kept(&program);
        let mut left: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        std::fs::remove_dir_all(&state).unwrap();
        wiped.unwrap();
        assert_eq!(kept_program.as_deref(), Some(program.as_str()));
        assert_eq!(left, ["bin", "inbox"]);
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
            assert!(dir.ends_with("Tunnet\\state"), "got {}", dir.display());
        }
    }
}
