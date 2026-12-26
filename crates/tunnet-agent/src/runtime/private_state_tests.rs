//! What other accounts of this computer can read in the state directory, judged
//! by the modes of all that a real start leaves there.

use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::{AgentConfig, AgentLifecycle, AgentRuntime, CreateRequest, DataPlaneMode};

/// What may be at the top of a state directory, and whether others may read it.
/// Whoever adds a name decides that here.
const NAMES: [(&str, bool); 31] = [
    ("inbox", true),
    ("known_hosts", true),
    // Where a client may be installed.
    ("bin", true),
    // Scripts of an administrator, who also says who may read them.
    ("posture.d", true),
    ("blobs", false),
    ("connect_pending.json", false),
    ("direct_approved.json", false),
    ("direct_authority", false),
    ("direct_invites", false),
    ("direct_members_cache.json", false),
    ("direct_pending", false),
    ("direct_pending_kick", false),
    ("direct_relay_config", false),
    ("docs", false),
    ("firewall_pending", false),
    ("identity.hex", false),
    ("ip_overrides.json", false),
    ("recordings", false),
    ("routing_cache.json", false),
    ("runtime", false),
    ("ssh_host_ed25519_key", false),
    ("state.enc", false),
    ("state.enc.meta", false),
    ("state.json", false),
    (".state.json.x7Kq2B", false),
    ("transfers", false),
    ("tunnet.toml", false),
    ("update", false),
    ("uploads", false),
    ("upgrade_notice.json", false),
    ("v0.10.5-key", false),
];

const DIRECTORIES: [&str; 17] = [
    "bin",
    "blobs",
    "direct_authority",
    "direct_invites",
    "direct_pending",
    "direct_pending_kick",
    "direct_relay_config",
    "docs",
    "firewall_pending",
    "inbox",
    "posture.d",
    "recordings",
    "runtime",
    "transfers",
    "update",
    "uploads",
    "v0.10.5-key",
];

/// No version up to 0.10.5 has these, so they are closed from the start.
const NEW: [&str; 3] = ["transfers", "uploads", "v0.10.5-key"];

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Every file and directory below `dir`, and whether others get to it.
fn below(dir: &Path, reachable: bool, found: &mut Vec<(PathBuf, bool)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        found.push((path.clone(), reachable));
        if entry.file_type().unwrap().is_dir() {
            below(&path, reachable && mode(&path) & 0o011 != 0, found);
        }
    }
}

/// Fails if others can read or change something in `state_dir` that they should
/// not, or if something there is not in [`NAMES`].
#[track_caller]
fn assert_private(state_dir: &Path) {
    let mut found = Vec::new();
    below(state_dir, mode(state_dir) & 0o011 != 0, &mut found);
    let mut open = Vec::new();
    if mode(state_dir) & 0o066 != 0 {
        open.push(format!(". {:o}", mode(state_dir)));
    }
    for (path, reachable) in found {
        let relative = path.strip_prefix(state_dir).unwrap();
        let first = relative.iter().next().unwrap().to_str().unwrap();
        let Some((_, is_public)) = NAMES.iter().find(|(name, _)| *name == first) else {
            panic!("may others read {first}? Say so in NAMES");
        };
        let not_for_others = if *is_public { 0o022 } else { 0o066 };
        if reachable && mode(&path) & not_for_others != 0 {
            open.push(format!("{} {:o}", relative.display(), mode(&path)));
        }
    }
    open.sort();
    assert!(open.is_empty(), "open to others: {open:#?}");
}

/// Gives everything the modes that v0.10.5 left with the usual umask.
fn open_like_v0_10_5(state_dir: &Path) {
    set_mode(state_dir, 0o755);
    let mut found = Vec::new();
    below(state_dir, true, &mut found);
    for (path, _) in found {
        let is_sealed = ["state.enc", "ssh_host_ed25519_key"]
            .iter()
            .any(|name| path == state_dir.join(name));
        let mode = match path.is_dir() {
            true => 0o755,
            false if is_sealed => 0o600,
            false => 0o644,
        };
        set_mode(&path, mode);
    }
}

struct Machine {
    dir: tempfile::TempDir,
}

impl Machine {
    fn new() -> Self {
        // SAFETY: umask has no preconditions. It is the usual one, and what others
        // may read does not depend on a stricter one of whoever runs the tests.
        unsafe { libc::umask(0o022) };
        let machine = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir(machine.state_dir()).unwrap();
        machine
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.state_dir().join(name)
    }

    fn put(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "content").unwrap();
        set_mode(&path, mode);
        path
    }

    async fn start(&self) -> AgentRuntime {
        let mut config = AgentConfig::new(self.state_dir())
            .with_hostname("laptop")
            .with_data_plane(DataPlaneMode::Disabled);
        config.recorder = true;
        config.no_mdns = true;
        config.send.inbox = Some(self.dir.path().join("received"));
        AgentRuntime::start(config, None).await.expect("start")
    }

    async fn start_and_stop(&self) {
        self.start().await.shutdown().await;
    }

    /// Runs a daemon that creates a network.
    async fn create_network(&self) {
        let runtime = self.start().await;
        let request = CreateRequest {
            hostname: Some("laptop".into()),
            network_name: Some("home".into()),
            no_encrypt_state: true,
            ..CreateRequest::default()
        };
        runtime.handle().create(request).await.expect("create");
        runtime.shutdown().await;
    }
}

#[tokio::test]
async fn others_cannot_read_what_a_new_daemon_makes() {
    let machine = Machine::new();

    machine.create_network().await;

    for name in [
        "state.json",
        "docs/docs.redb",
        "blobs/blobs.db",
        "transfers/blobs.db",
    ] {
        assert!(machine.path(name).is_file(), "{name} was not made");
    }
    assert_private(&machine.state_dir());
}

#[tokio::test]
async fn a_start_closes_what_an_earlier_version_left_open() {
    let machine = Machine::new();
    machine.create_network().await;
    for path in NEW.map(|name| machine.path(name)) {
        if path.exists() {
            std::fs::remove_dir_all(path).unwrap();
        }
    }
    for (name, _) in NAMES {
        if NEW.contains(&name) || machine.path(name).exists() {
            continue;
        }
        match DIRECTORIES.contains(&name) {
            true => machine.put(&format!("{name}/file"), 0o644),
            false => machine.put(name, 0o644),
        };
    }
    open_like_v0_10_5(&machine.state_dir());
    let second_name = machine.dir.path().join("second name");
    std::fs::hard_link(machine.path("docs/docs.redb"), &second_name).unwrap();

    let runtime = machine.start().await;

    let lifecycle = runtime.handle().snapshot().await.lifecycle;
    assert_eq!(lifecycle, AgentLifecycle::Running);
    assert_private(&machine.state_dir());
    assert_eq!(mode(&second_name), 0o600, "it is open under another name");
    runtime.shutdown().await;
    assert_private(&machine.state_dir());
}

/// The state may be in a format that this version cannot open.
#[tokio::test]
async fn state_that_does_not_open_is_closed_too() {
    let machine = Machine::new();
    for name in ["state.enc", "state.json", "docs/docs.redb"] {
        machine.put(name, 0o644);
    }

    let mut config = AgentConfig::new(machine.state_dir());
    config.data_plane = DataPlaneMode::Disabled;
    if let Ok(runtime) = AgentRuntime::start(config, None).await {
        runtime.shutdown().await;
    }

    assert_private(&machine.state_dir());
}

/// `ssh` runs as the person who connects, and everyone may open received files.
#[tokio::test]
async fn others_still_read_ssh_hosts_and_received_files() {
    let machine = Machine::new();
    let public = ["known_hosts", "inbox/album/photo.jpg", "bin/tunnet"];
    for name in public {
        machine.put(name, 0o644);
    }

    machine.start_and_stop().await;

    let mut found = Vec::new();
    below(
        &machine.state_dir(),
        mode(&machine.state_dir()) & 0o001 != 0,
        &mut found,
    );
    for name in public {
        let path = machine.path(name);
        assert!(found.contains(&(path.clone(), true)), "{name} is cut off");
        assert_eq!(mode(&path), 0o644, "{name}");
    }
    assert_eq!(mode(&machine.path("inbox/album")), 0o755);
}

/// The home of a daemon with its own account can be its state directory, and an
/// administrator may have chosen an inbox in there.
#[tokio::test]
async fn what_tunnet_did_not_make_keeps_its_mode() {
    let machine = Machine::new();
    let others = machine.put("Tunnet/inbox/photo.jpg", 0o644);

    machine.start_and_stop().await;

    assert_eq!(mode(&others), 0o644);
    assert_eq!(mode(&machine.path("Tunnet")), 0o755);
}

/// The programs of the previous version get the mode of the copy when an update
/// is undone, and everyone runs them.
#[tokio::test]
async fn a_rollback_still_installs_programs_that_everyone_can_run() {
    let machine = Machine::new();
    let program = machine.put("update/previous/tunnet", 0o755);

    machine.start_and_stop().await;

    assert_eq!(mode(&program), 0o755);
}

/// NixOS or an administrator may close it further than Tunnet does.
#[tokio::test]
async fn a_start_never_opens_the_state_directory() {
    for (before, after) in [(0o755, 0o711), (0o750, 0o710), (0o700, 0o700)] {
        let machine = Machine::new();
        set_mode(&machine.state_dir(), before);

        machine.start_and_stop().await;

        assert_eq!(mode(&machine.state_dir()), after, "from {before:o}");
    }
}

#[tokio::test]
async fn a_start_does_not_follow_links_in_the_state_directory() {
    let machine = Machine::new();
    let outside = machine.dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let file = outside.join("file");
    std::fs::write(&file, "").unwrap();
    set_mode(&file, 0o644);
    symlink(&outside, machine.path("docs")).unwrap();
    symlink(&file, machine.path("identity.hex")).unwrap();
    std::fs::create_dir(machine.path("recordings")).unwrap();
    symlink(&file, machine.path("recordings/index.sqlite")).unwrap();

    machine.start_and_stop().await;

    assert_eq!(mode(&outside), 0o755);
    assert_eq!(mode(&file), 0o644);
}

#[tokio::test]
async fn what_cannot_be_closed_stops_neither_the_start_nor_the_rest() {
    let machine = Machine::new();
    // This process cannot open it to change its mode.
    let stubborn = machine.put("routing_cache.json", 0o044);
    if std::fs::read(&stubborn).is_ok() {
        return; // Permissions do not stop root.
    }
    let secret = machine.put("upgrade_notice.json", 0o644);

    machine.start_and_stop().await;

    assert_eq!(mode(&secret), 0o600);
}
