//! Authorize an SSH login after Tunnet has already authenticated the source.

use std::net::SocketAddr;

use tokio::sync::watch;
use tunnet_common::policy::{SshAction, SshEvalCtx, SshPolicyRule, evaluate_ssh};
use tunnet_core::agent_config::DirectSshSection;
use tunnet_core::{RoutingTable, SelfIdentity};
use uuid::Uuid;

use super::account::LocalAccount;
use super::capabilities::SshCapabilities;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationMode {
    Direct,
    Managed,
}

#[derive(Debug, Clone)]
pub struct RecordingPolicy {
    pub record: bool,
    pub enforce_recorder: bool,
    pub recorder: Option<tunnet_common::policy::Selector>,
}

impl RecordingPolicy {
    fn none() -> Self {
        Self {
            record: false,
            enforce_recorder: false,
            recorder: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum CheckState {
    None,
    Required { period_secs: u64 },
}

/// The OS account someone asks for.
#[derive(Debug, Clone)]
pub struct RequestedAccount {
    pub name: String,
    /// Whether it is among [`super::account::interactive_usernames`]. Looked up only
    /// once, because a lookup that fails later must not end a session.
    pub is_interactive: bool,
}

/// What the rules allow someone.
#[derive(Debug, Clone)]
pub struct Permission {
    pub mode: AuthorizationMode,
    pub capabilities: SshCapabilities,
    pub recording: RecordingPolicy,
    pub check: CheckState,
}

#[derive(Debug, Clone)]
pub struct AuthorizedSession {
    pub source: MeshSource,
    pub requested: RequestedAccount,
    pub account: LocalAccount,
    pub permission: Permission,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzFailure {
    UnknownMeshSource,
    NotCurrentMember,
    ServiceDisabled,
    UserNotAllowed {
        requested: String,
    },
    AccountMissing {
        requested: String,
    },
    ManagedDeny,
    /// Only of someone who was logged in, like the others below.
    NoLongerMember,
    AddressLost,
    CheckRequired,
}

impl AuthzFailure {
    pub fn log_message(&self) -> String {
        match self {
            Self::UnknownMeshSource => "ssh source is not a known mesh IP".into(),
            Self::NotCurrentMember => {
                "ssh source is not a current member of the destination network".into()
            }
            Self::ServiceDisabled => "embedded SSH is disabled on this network".into(),
            Self::UserNotAllowed { requested } => {
                format!("destination OS account `{requested}` is not allowed")
            }
            Self::AccountMissing { requested } => {
                format!("destination OS account `{requested}` does not exist")
            }
            Self::ManagedDeny => "managed SSH policy denied the session".into(),
            Self::NoLongerMember => "ssh source is no longer a member of the network".into(),
            Self::AddressLost => "ssh source no longer has the address it came from".into(),
            Self::CheckRequired => "managed SSH policy now requires a re-authentication".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum BindingPolicy {
    Direct {
        settings: watch::Receiver<DirectSshSection>,
    },
    Managed,
}

#[derive(Debug, Clone)]
pub struct MeshSource {
    pub endpoint: String,
    pub hostname: Option<String>,
    pub network_name: String,
    pub tags: Vec<String>,
}

pub fn identify_source(
    peer_addr: SocketAddr,
    dest_network: Uuid,
    routes: &RoutingTable,
) -> Result<MeshSource, AuthzFailure> {
    let ip = match peer_addr.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => return Err(AuthzFailure::UnknownMeshSource),
    };
    let source = routes
        .lookup_ip(&ip)
        .ok_or(AuthzFailure::UnknownMeshSource)?;
    let member = routes
        .lookup_endpoint_in(dest_network, &source.endpoint_hex)
        .ok_or(AuthzFailure::NotCurrentMember)?;
    let hostname = if member.hostname.is_empty() {
        None
    } else {
        Some(member.hostname.clone())
    };
    Ok(MeshSource {
        endpoint: member.endpoint_hex.clone(),
        hostname,
        network_name: member.network_name.clone(),
        tags: member.tags.clone(),
    })
}

pub fn permit_direct(
    settings: &DirectSshSection,
    requested_user: &str,
) -> Result<Permission, AuthzFailure> {
    if !settings.enabled || settings.users.is_empty() {
        return Err(AuthzFailure::ServiceDisabled);
    }
    if !settings.allows(requested_user) {
        return Err(AuthzFailure::UserNotAllowed {
            requested: requested_user.to_string(),
        });
    }
    Ok(Permission {
        mode: AuthorizationMode::Direct,
        capabilities: SshCapabilities::direct(),
        recording: RecordingPolicy::none(),
        check: CheckState::None,
    })
}

pub fn permit_managed(
    source: &MeshSource,
    dest: &SelfIdentity,
    dest_network_name: &str,
    requested: &RequestedAccount,
    ssh_rules: &[SshPolicyRule],
) -> Result<Permission, AuthzFailure> {
    let local_accounts = requested.is_interactive.then(|| requested.name.clone());
    let ctx = SshEvalCtx {
        src_endpoint_hex: &source.endpoint,
        src_tags: &source.tags,
        src_network: &source.network_name,
        dst_endpoint_hex: &dest.endpoint_hex,
        dst_tags: &dest.tags,
        dst_network: dest_network_name,
        requested_user: &requested.name,
        local_accounts: local_accounts.as_slice(),
    };
    let Some(rule) = evaluate_ssh(ssh_rules, &ctx) else {
        return Err(AuthzFailure::ManagedDeny);
    };
    let check = match rule.action {
        SshAction::Deny => return Err(AuthzFailure::ManagedDeny),
        SshAction::Check => CheckState::Required {
            period_secs: rule.check_period_secs.unwrap_or(3600),
        },
        SshAction::Accept => CheckState::None,
    };
    Ok(Permission {
        mode: AuthorizationMode::Managed,
        capabilities: SshCapabilities::managed(),
        recording: RecordingPolicy {
            record: rule.record,
            enforce_recorder: rule.enforce_recorder,
            recorder: rule.recorder.clone(),
        },
        check,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tunnet_common::{DeviceProfile, DnsConfig, PeerEntry};

    fn net(octet: u8) -> (Uuid, Ipv4Addr) {
        (
            Uuid::from_u128(octet as u128),
            Ipv4Addr::new(100, 64, 0, octet),
        )
    }

    fn table(network: Uuid, peers: &[(&str, Ipv4Addr)]) -> RoutingTable {
        let routes = RoutingTable::new();
        let entries: Vec<PeerEntry> = peers
            .iter()
            .map(|(id, ip)| PeerEntry {
                ip: *ip,
                endpoint_id: (*id).into(),
                hostname: "peer".into(),
                tags: vec![],
                ssh_host_key: None,
            })
            .collect();
        routes.replace(
            &entries,
            &[],
            &[],
            &[],
            &DeviceProfile::default(),
            &DnsConfig::default(),
            "net",
            network,
            &"f".repeat(64),
            1,
        );
        routes
    }

    fn eid() -> String {
        "a".repeat(64)
    }

    #[test]
    fn direct_disallowed_user_fails() {
        let settings = DirectSshSection {
            enabled: true,
            users: vec!["alice".into()],
        };
        let err = permit_direct(&settings, "root").unwrap_err();
        assert_eq!(
            err,
            AuthzFailure::UserNotAllowed {
                requested: "root".into()
            }
        );
    }

    #[test]
    fn other_network_member_fails() {
        let (home, _ip) = net(1);
        let (other, ip) = net(2);
        let peer = eid();
        let routes = table(other, &[(&peer, ip)]);
        let err =
            identify_source(SocketAddr::new(IpAddr::V4(ip), 1234), home, &routes).unwrap_err();
        assert_eq!(err, AuthzFailure::NotCurrentMember);
    }

    #[test]
    fn empty_allowlist_is_disabled() {
        let nobody = DirectSshSection {
            enabled: true,
            users: vec![],
        };
        let err = permit_direct(&nobody, "alice").unwrap_err();
        assert_eq!(err, AuthzFailure::ServiceDisabled);
    }

    #[test]
    fn unknown_ip_fails() {
        let (network, ip) = net(2);
        let peer = eid();
        let routes = table(network, &[(&peer, ip)]);
        let err = identify_source(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 22),
            network,
            &routes,
        )
        .unwrap_err();
        assert_eq!(err, AuthzFailure::UnknownMeshSource);
    }

    #[test]
    fn managed_deny_without_rule() {
        let src = MeshSource {
            endpoint: "aa".into(),
            hostname: None,
            network_name: "prod".into(),
            tags: vec![],
        };
        let dest = SelfIdentity {
            endpoint_hex: "bb".into(),
            ip: Ipv4Addr::new(10, 7, 0, 1),
            tags: vec![],
            network: "prod".into(),
        };
        let requested = RequestedAccount {
            name: "alice".into(),
            is_interactive: true,
        };
        let err = permit_managed(&src, &dest, "prod", &requested, &[]).unwrap_err();
        assert_eq!(err, AuthzFailure::ManagedDeny);
    }
}
