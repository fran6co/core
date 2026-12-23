//! Peer identity and role checks for Local Management API connections.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tunnet_common::local_api::permissions::{
    DATA_PLANE_WRITE, DIAG_READ, DNS_READ, EVENTS_READ, FIREWALL_WRITE, LIFECYCLE, NETWORK_ADMIT,
    NETWORK_INVITE, POLICY_WRITE, ROUTES_READ, SEND, SERVE, SSH, STATUS_READ, TUNNEL,
};
use tunnet_common::local_api::{ApiError, ApiErrorCode};

use crate::local_account::{self, LocalAccount};

/// OS-level identity of the connecting peer, as verified from the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIdentity {
    /// root (Unix), or Administrators / SYSTEM with an elevated token (Windows).
    Elevated,
    /// The same OS user as the daemon process. Lets a user-mode `tunnetd`
    /// accept lifecycle commands from its owner without a second elevation.
    Owner,
    /// A verified local user listed in `[local_api] admin_users`.
    AdminUser,
    /// A verified, unprivileged local user other than the daemon's owner.
    OtherUser,
    /// The peer's credentials could not be read. Treated as least privileged.
    Unverified,
}

/// Authorization role derived from [`PeerIdentity`], ordered by privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalRole {
    Observer,
    Operator,
    /// Operator plus network invite / admit and firewall / policy writes.
    NetworkAdmin,
    SystemAdmin,
}

const NETWORK_ADMIN_CAPS: [&str; 4] = [NETWORK_INVITE, NETWORK_ADMIT, FIREWALL_WRITE, POLICY_WRITE];

impl LocalRole {
    pub fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = vec![STATUS_READ, EVENTS_READ, DNS_READ, ROUTES_READ, DIAG_READ];
        if *self >= LocalRole::Operator {
            caps.extend([DATA_PLANE_WRITE, SEND, SSH, SERVE, TUNNEL]);
        }
        if *self >= LocalRole::NetworkAdmin {
            caps.extend(NETWORK_ADMIN_CAPS);
        }
        if *self == LocalRole::SystemAdmin {
            caps.push(LIFECYCLE);
        }
        caps
    }
}

impl PeerIdentity {
    /// Classify a peer whose OS credentials were read successfully.
    /// `is_admin_user` is consulted only for a peer that is neither elevated
    /// nor the daemon's owner.
    fn verified(elevated: bool, same_user: bool, is_admin_user: impl FnOnce() -> bool) -> Self {
        if elevated {
            PeerIdentity::Elevated
        } else if same_user {
            PeerIdentity::Owner
        } else if is_admin_user() {
            PeerIdentity::AdminUser
        } else {
            PeerIdentity::OtherUser
        }
    }

    pub fn role(&self) -> LocalRole {
        match self {
            PeerIdentity::Elevated | PeerIdentity::Owner => LocalRole::SystemAdmin,
            PeerIdentity::AdminUser => LocalRole::NetworkAdmin,
            PeerIdentity::OtherUser => LocalRole::Operator,
            PeerIdentity::Unverified => LocalRole::Observer,
        }
    }

    pub fn capabilities(&self) -> Vec<&'static str> {
        self.role().capabilities()
    }

    pub fn require_cap(&self, cap: &str) -> Result<(), ApiError> {
        if self.capabilities().contains(&cap) {
            return Ok(());
        }
        // SystemAdmin holds every capability, so elevation always resolves a denial.
        Err(ApiError {
            code: ApiErrorCode::Denied,
            message: elevated_required_message(cap),
        })
    }

    /// Require at least `status.read`.
    pub fn require_standard(&self) -> Result<(), ApiError> {
        self.require_cap(STATUS_READ)
    }

    /// Require `lifecycle` (enroll / reset / create / replace the identity /
    /// change the send settings).
    pub fn require_elevated(&self) -> Result<(), ApiError> {
        self.require_cap(LIFECYCLE)
    }
}

fn elevated_required_message(cap: &str) -> String {
    #[cfg(windows)]
    let hint = "re-run from an elevated prompt, or approve UAC";
    #[cfg(not(windows))]
    let hint = "re-run with sudo";
    if NETWORK_ADMIN_CAPS.contains(&cap) {
        format!(
            "elevated privileges required for {cap} ({hint}, or list this user in \
             [local_api] admin_users in tunnet.toml)"
        )
    } else {
        format!("elevated privileges required for {cap} ({hint})")
    }
}

/// `[local_api] admin_users` from `tunnet.toml`. The file is re-read when it
/// changes, so edits apply to the next connection without a reload. The list
/// is ignored unless the file is owned by root / SYSTEM / Administrators (or
/// the daemon's own user) and, on Unix, not writable by group or others: an
/// unprivileged user who can create or edit the file must not grant itself
/// admin rights.
#[derive(Clone)]
pub struct AdminUsers {
    source: AdminUsersSource,
}

#[derive(Clone)]
enum AdminUsersSource {
    File {
        path: PathBuf,
        cache: Arc<Mutex<Option<CachedNames>>>,
    },
    #[cfg(test)]
    Fixed(Arc<[String]>),
}

/// Names parsed from `tunnet.toml` as of `stamp`.
struct CachedNames {
    stamp: FileStamp,
    names: Arc<[String]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    mode: u32,
}

impl FileStamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            uid: meta.uid(),
            #[cfg(unix)]
            mode: meta.mode(),
        }
    }
}

impl AdminUsers {
    /// Read the allowlist from `path` (normally [`crate::StatePaths::config_toml_file`]).
    pub fn from_config_file(path: PathBuf) -> Self {
        Self {
            source: AdminUsersSource::File {
                path,
                cache: Arc::default(),
            },
        }
    }

    #[cfg(test)]
    fn fixed(users: &[&str]) -> Self {
        Self {
            source: AdminUsersSource::Fixed(users.iter().map(|u| u.to_string()).collect()),
        }
    }

    /// Current configured account names. A missing or invalid `tunnet.toml`
    /// yields an empty list.
    fn names(&self) -> Arc<[String]> {
        match &self.source {
            #[cfg(test)]
            AdminUsersSource::Fixed(users) => users.clone(),
            AdminUsersSource::File { path, cache } => {
                let Ok(meta) = std::fs::metadata(path) else {
                    return Arc::from([]);
                };
                let stamp = FileStamp::of(&meta);
                let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cached) = cache.as_ref()
                    && cached.stamp == stamp
                {
                    return cached.names.clone();
                }
                let loaded = config_file_trusted(path, &meta)
                    .and_then(|()| crate::TunnetConfig::load_path(path));
                let users: Arc<[String]> = match loaded {
                    Ok(cfg) => cfg
                        .local_api
                        .admin_users
                        .iter()
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect(),
                    Err(e) => {
                        tracing::warn!(?e, "cannot read [local_api] admin_users; granting none");
                        Arc::from([])
                    }
                };
                *cache = Some(CachedNames {
                    stamp,
                    names: users.clone(),
                });
                users
            }
        }
    }

    /// True when any configured name resolves to an account accepted by `matches`.
    fn contains(&self, matches: impl Fn(&LocalAccount) -> bool) -> bool {
        self.names()
            .iter()
            .filter_map(|name| local_account::resolve(name))
            .any(|account| matches(&account))
    }
}

#[cfg(unix)]
fn config_file_trusted(path: &Path, meta: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let daemon_uid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        meta.uid() == 0 || meta.uid() == daemon_uid,
        "{} is owned by uid {}, not root or the daemon user",
        path.display(),
        meta.uid()
    );
    anyhow::ensure!(
        meta.mode() & 0o022 == 0,
        "{} is writable by group or others",
        path.display()
    );
    Ok(())
}

#[cfg(windows)]
fn config_file_trusted(path: &Path, _meta: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` is NUL-terminated; `owner` points into `descriptor`,
    // which is freed with LocalFree after its last use.
    unsafe {
        let rc = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut descriptor,
        );
        anyhow::ensure!(
            rc == ERROR_SUCCESS,
            "GetNamedSecurityInfoW({}): error {}",
            path.display(),
            rc.0
        );
        let trusted = IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        anyhow::ensure!(
            trusted,
            "{} is not owned by SYSTEM or Administrators",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn config_file_trusted(_path: &Path, _meta: &std::fs::Metadata) -> anyhow::Result<()> {
    anyhow::bail!("config ownership cannot be verified on this platform")
}

/// Extract peer credentials from an accepted Unix stream (`SO_PEERCRED`).
#[cfg(unix)]
pub fn peer_identity_from_unix(
    stream: &tokio::net::UnixStream,
    admin_users: &AdminUsers,
) -> PeerIdentity {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let daemon_uid = unsafe { libc::geteuid() };
    let peer_uid = stream.peer_cred().map(|cred| cred.uid());
    if let Err(e) = &peer_uid {
        tracing::warn!(?e, "failed to read SO_PEERCRED; treating as unverified");
    }
    classify_unix(peer_uid.ok(), daemon_uid, admin_users)
}

/// `peer_uid` is `None` when the peer's credentials could not be read.
#[cfg(unix)]
fn classify_unix(peer_uid: Option<u32>, daemon_uid: u32, admin_users: &AdminUsers) -> PeerIdentity {
    let Some(uid) = peer_uid else {
        return PeerIdentity::Unverified;
    };
    PeerIdentity::verified(uid == 0, uid == daemon_uid, || {
        admin_users.contains(|account| *account == LocalAccount::Uid(uid))
    })
}

/// Classify a Windows named-pipe peer from its client process token.
#[cfg(windows)]
pub fn peer_identity_from_windows(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    admin_users: &AdminUsers,
) -> PeerIdentity {
    match windows_peer_identity(pipe, admin_users) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(
                ?e,
                "failed to classify named-pipe peer; treating as unverified"
            );
            PeerIdentity::Unverified
        }
    }
}

#[cfg(windows)]
fn windows_peer_identity(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    admin_users: &AdminUsers,
) -> std::io::Result<PeerIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, PSID, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenUser,
    };
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = HANDLE(pipe.as_raw_handle());
    let mut pid = 0u32;
    unsafe {
        GetNamedPipeClientProcessId(handle, &mut pid)
            .map_err(|e| std::io::Error::other(format!("GetNamedPipeClientProcessId: {e}")))?;
    }
    if pid == 0 {
        return Err(std::io::Error::other("named-pipe client process id is 0"));
    }

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(|e| std::io::Error::other(format!("OpenProcess: {e}")))?;
        let mut token = HANDLE::default();
        let open_ok = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        open_ok.map_err(|e| std::io::Error::other(format!("OpenProcessToken: {e}")))?;

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let info_ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        if info_ok.is_err() {
            let _ = CloseHandle(token);
            return Err(std::io::Error::other(format!(
                "GetTokenInformation: {}",
                info_ok.err().unwrap()
            )));
        }
        let elevated = elevation.TokenIsElevated != 0;

        // TokenUser is variable-sized; allocate a buffer.
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .map_err(|e| std::io::Error::other(format!("TokenUser: {e}")))?;
        let peer_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let peer_sid = peer_user.User.Sid;

        let mut self_token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut self_token)
            .map_err(|e| std::io::Error::other(format!("OpenProcessToken(self): {e}")))?;
        let mut self_needed = 0u32;
        let _ = GetTokenInformation(self_token, TokenUser, None, 0, &mut self_needed);
        let mut self_buf = vec![0u8; self_needed as usize];
        let self_ok = GetTokenInformation(
            self_token,
            TokenUser,
            Some(self_buf.as_mut_ptr().cast()),
            self_needed,
            &mut self_needed,
        );
        let _ = CloseHandle(self_token);
        let _ = CloseHandle(token);
        self_ok.map_err(|e| std::io::Error::other(format!("TokenUser(self): {e}")))?;
        let self_user = &*(self_buf.as_ptr() as *const TOKEN_USER);
        // windows-rs EqualSid: Ok(()) means SIDs are equal.
        let same_user = EqualSid(peer_sid, self_user.User.Sid).is_ok();

        Ok(PeerIdentity::verified(elevated, same_user, || {
            admin_users.contains(|account| {
                let LocalAccount::Sid(sid) = account;
                // `buf` (owning `peer_sid`) and `sid` are alive for the call.
                EqualSid(peer_sid, PSID(sid.as_ptr().cast_mut().cast())).is_ok()
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_classification() {
        let never = || -> bool { panic!("admin_users consulted for a privileged peer") };
        assert_eq!(
            PeerIdentity::verified(true, false, never),
            PeerIdentity::Elevated
        );
        assert_eq!(
            PeerIdentity::verified(true, true, never),
            PeerIdentity::Elevated
        );
        assert_eq!(
            PeerIdentity::verified(false, true, never),
            PeerIdentity::Owner
        );
        assert_eq!(
            PeerIdentity::verified(false, false, || true),
            PeerIdentity::AdminUser
        );
        assert_eq!(
            PeerIdentity::verified(false, false, || false),
            PeerIdentity::OtherUser
        );
    }

    #[test]
    fn elevated_and_owner_are_system_admin() {
        for peer in [PeerIdentity::Elevated, PeerIdentity::Owner] {
            assert_eq!(peer.role(), LocalRole::SystemAdmin);
            assert!(peer.require_elevated().is_ok());
            assert!(peer.require_cap(NETWORK_INVITE).is_ok());
            assert!(peer.require_cap(POLICY_WRITE).is_ok());
        }
    }

    #[test]
    fn admin_user_is_network_admin_without_lifecycle() {
        let peer = PeerIdentity::AdminUser;
        assert_eq!(peer.role(), LocalRole::NetworkAdmin);
        for cap in [
            STATUS_READ,
            DATA_PLANE_WRITE,
            SEND,
            SSH,
            SERVE,
            TUNNEL,
            NETWORK_INVITE,
            NETWORK_ADMIT,
            FIREWALL_WRITE,
            POLICY_WRITE,
        ] {
            assert!(peer.require_cap(cap).is_ok(), "{cap}");
        }
        assert!(peer.require_elevated().is_err());
    }

    #[test]
    fn other_user_is_operator_without_admin_capabilities() {
        let peer = PeerIdentity::OtherUser;
        assert_eq!(peer.role(), LocalRole::Operator);
        assert!(peer.require_standard().is_ok());
        for cap in [DATA_PLANE_WRITE, SEND, SSH, SERVE, TUNNEL] {
            assert!(peer.require_cap(cap).is_ok(), "{cap}");
        }
        for cap in NETWORK_ADMIN_CAPS {
            let err = peer.require_cap(cap).unwrap_err();
            assert!(err.message.contains("admin_users"), "{}", err.message);
        }
        let err = peer.require_elevated().unwrap_err();
        assert!(!err.message.contains("admin_users"), "{}", err.message);
    }

    #[test]
    fn unverified_peer_is_read_only_observer() {
        let peer = PeerIdentity::Unverified;
        assert_eq!(peer.role(), LocalRole::Observer);
        for cap in [STATUS_READ, EVENTS_READ, DNS_READ, ROUTES_READ, DIAG_READ] {
            assert!(peer.require_cap(cap).is_ok(), "{cap}");
        }
        for cap in [
            DATA_PLANE_WRITE,
            SEND,
            SSH,
            SERVE,
            TUNNEL,
            NETWORK_INVITE,
            NETWORK_ADMIT,
            FIREWALL_WRITE,
            POLICY_WRITE,
            LIFECYCLE,
        ] {
            assert!(peer.require_cap(cap).is_err(), "{cap}");
        }
    }

    /// Write a config file the daemon user owns and only it can modify.
    #[cfg(unix)]
    fn write_private(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_classification_maps_admin_users() {
        let admins = AdminUsers::fixed(&["4242", "tunnet-no-such-user-0b5e"]);
        let daemon = 0;
        assert_eq!(
            classify_unix(Some(0), daemon, &admins),
            PeerIdentity::Elevated
        );
        assert_eq!(
            classify_unix(Some(4242), daemon, &admins),
            PeerIdentity::AdminUser
        );
        assert_eq!(
            classify_unix(Some(4243), daemon, &admins),
            PeerIdentity::OtherUser
        );
        assert_eq!(
            classify_unix(Some(4243), daemon, &AdminUsers::fixed(&[])),
            PeerIdentity::OtherUser
        );
        // A user-mode daemon's owner stays SystemAdmin even when listed.
        assert_eq!(
            classify_unix(Some(4242), 4242, &admins),
            PeerIdentity::Owner
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_unverified_peer_is_never_upgraded() {
        let admins = AdminUsers::fixed(&["root", "0", "4242"]);
        let peer = classify_unix(None, 0, &admins);
        assert_eq!(peer, PeerIdentity::Unverified);
        assert_eq!(peer.role(), LocalRole::Observer);
    }

    #[cfg(unix)]
    #[test]
    fn admin_users_follow_config_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnet.toml");
        let admins = AdminUsers::from_config_file(path.clone());
        assert!(admins.names().is_empty());

        write_private(&path, "[local_api]\nadmin_users = [\" alice \", \"\"]\n");
        assert_eq!(&*admins.names(), ["alice".to_string()]);

        write_private(&path, "[local_api]\nadmin_users = [\"alice\", \"bob\"]\n");
        assert_eq!(&*admins.names(), ["alice".to_string(), "bob".to_string()]);

        write_private(&path, "not toml [");
        assert!(admins.names().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn admin_users_ignored_when_config_is_group_or_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnet.toml");
        write_private(&path, "[local_api]\nadmin_users = [\"alice\"]\n");
        let admins = AdminUsers::from_config_file(path.clone());
        assert_eq!(&*admins.names(), ["alice".to_string()]);
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(admins.names().is_empty(), "mode {mode:o}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(&*admins.names(), ["alice".to_string()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_peer_is_classified_from_peer_cred() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let expected = if uid == 0 {
            PeerIdentity::Elevated
        } else {
            PeerIdentity::Owner
        };
        assert_eq!(
            peer_identity_from_unix(&a, &AdminUsers::fixed(&[])),
            expected
        );
    }
}
