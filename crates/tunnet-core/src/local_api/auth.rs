//! Peer identity and role checks for Local Management API connections.

use tunnet_common::local_api::permissions::{
    DATA_PLANE_WRITE, DIAG_READ, DNS_READ, EVENTS_READ, FIREWALL_WRITE, LIFECYCLE, NETWORK_ADMIT,
    NETWORK_INVITE, POLICY_WRITE, ROUTES_READ, SEND, SERVE, SSH, STATUS_READ, TUNNEL,
};
use tunnet_common::local_api::{ApiError, ApiErrorCode};

/// OS-level identity of the connecting peer, as verified from the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIdentity {
    /// root (Unix), or Administrators / SYSTEM with an elevated token (Windows).
    Elevated,
    /// The same OS user as the daemon process. Lets a user-mode `tunnetd`
    /// accept lifecycle commands from its owner without a second elevation.
    Owner,
    /// A verified, unprivileged local user other than the daemon's owner.
    OtherUser,
    /// The peer's credentials could not be read. Treated as least privileged.
    Unverified,
}

/// Authorization role derived from [`PeerIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRole {
    Observer,
    Operator,
    SystemAdmin,
}

impl LocalRole {
    pub fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = vec![STATUS_READ, EVENTS_READ, DNS_READ, ROUTES_READ, DIAG_READ];
        match self {
            LocalRole::Observer => {}
            LocalRole::Operator => {
                caps.extend([DATA_PLANE_WRITE, SEND, SSH, SERVE, TUNNEL]);
            }
            LocalRole::SystemAdmin => {
                caps.extend([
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
                ]);
            }
        }
        caps
    }
}

impl PeerIdentity {
    /// Classify a peer whose OS credentials were read successfully.
    fn verified(elevated: bool, same_user: bool) -> Self {
        if elevated {
            PeerIdentity::Elevated
        } else if same_user {
            PeerIdentity::Owner
        } else {
            PeerIdentity::OtherUser
        }
    }

    pub fn role(&self) -> LocalRole {
        match self {
            PeerIdentity::Elevated | PeerIdentity::Owner => LocalRole::SystemAdmin,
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

    /// Require `lifecycle` (enroll / reset / create).
    pub fn require_elevated(&self) -> Result<(), ApiError> {
        self.require_cap(LIFECYCLE)
    }
}

fn elevated_required_message(cap: &str) -> String {
    #[cfg(windows)]
    let hint = "re-run from an elevated prompt, or approve UAC";
    #[cfg(not(windows))]
    let hint = "re-run with sudo";
    format!("elevated privileges required for {cap} ({hint})")
}

/// Extract peer credentials from an accepted Unix stream (`SO_PEERCRED`).
#[cfg(unix)]
pub fn peer_identity_from_unix(stream: &tokio::net::UnixStream) -> PeerIdentity {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let daemon_uid = unsafe { libc::geteuid() };
    match stream.peer_cred() {
        Ok(cred) => {
            let uid = cred.uid();
            PeerIdentity::verified(uid == 0, uid == daemon_uid)
        }
        Err(e) => {
            tracing::warn!(?e, "failed to read SO_PEERCRED; treating as unverified");
            PeerIdentity::Unverified
        }
    }
}

/// Classify a Windows named-pipe peer from its client process token.
#[cfg(windows)]
pub fn peer_identity_from_windows(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> PeerIdentity {
    match windows_peer_identity(pipe) {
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
) -> std::io::Result<PeerIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation,
        TokenUser,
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

        Ok(PeerIdentity::verified(elevated, same_user))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_classification() {
        assert_eq!(PeerIdentity::verified(true, false), PeerIdentity::Elevated);
        assert_eq!(PeerIdentity::verified(true, true), PeerIdentity::Elevated);
        assert_eq!(PeerIdentity::verified(false, true), PeerIdentity::Owner);
        assert_eq!(
            PeerIdentity::verified(false, false),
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
    fn other_user_is_operator_without_admin_capabilities() {
        let peer = PeerIdentity::OtherUser;
        assert_eq!(peer.role(), LocalRole::Operator);
        assert!(peer.require_standard().is_ok());
        for cap in [DATA_PLANE_WRITE, SEND, SSH, SERVE, TUNNEL] {
            assert!(peer.require_cap(cap).is_ok(), "{cap}");
        }
        for cap in [NETWORK_INVITE, NETWORK_ADMIT, FIREWALL_WRITE, POLICY_WRITE] {
            assert!(peer.require_cap(cap).is_err(), "{cap}");
        }
        assert!(peer.require_elevated().is_err());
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
        assert_eq!(peer_identity_from_unix(&a), expected);
    }
}
