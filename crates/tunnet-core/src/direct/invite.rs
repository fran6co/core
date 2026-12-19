//! Coordinator-issued Direct join capabilities.
//!
//! An invite is a bearer secret plus the signed [`Genesis`]. The coordinator
//! enforces [`InviteAdmission`]; the copy in the token is informational.

use anyhow::Context;
use iroh::{EndpointAddr, EndpointId, TransportAddr};
use tunnet_common::EffectiveRelayPolicy;
use tunnet_common::invite::{Invite, decode_invite_payload};
pub use tunnet_common::invite::{InviteAdmission, encode_invite};

use super::connectivity::strip_overlay_addrs;
use super::grants::{Genesis, verify_genesis, verifying_key_from_hex};
use super::relay_docs::verify_relay_config;

pub type InviteCode = Invite<Genesis, EndpointAddr>;

/// Address used to open JOIN_ALPN under the joiner's relay `policy`.
///
/// Trust is the genesis coordinator [`EndpointId`]. Overlay/TUN IPs are never
/// dialed, nor relays outside `policy` (see [`restrict_dial_relays`]). When the snapshot includes a relay, IP candidates are omitted from
/// this handshake address: iroh treats IP as primary and relay as backup,
/// then `SendDatagram` uses only `selected_path`, so an unreachable IP starves
/// a working relay for the rest of the QUIC handshake. The invite still stores
/// the full snapshot. After join, the mesh endpoint discovers current paths.
pub fn join_dial_addr(
    invite: &InviteCode,
    policy: &EffectiveRelayPolicy,
) -> anyhow::Result<EndpointAddr> {
    let id: EndpointId = invite
        .genesis
        .coordinator_endpoint_id
        .parse()
        .context("invalid coordinator endpoint id in invite")?;
    let overlay = [invite.genesis.address_plan.peer_cidr];
    let addr = match &invite.coordinator_addr {
        Some(addr) if addr.id == id => strip_overlay_addrs(addr.clone(), &overlay),
        Some(addr) => anyhow::bail!(
            "invite coordinator_addr id {addr_id} does not match genesis {id}",
            addr_id = addr.id
        ),
        None => EndpointAddr::new(id),
    };
    // Restrict first: dropping IPs for a relay the policy then removes would
    // leave nothing to dial.
    Ok(join_handshake_addr(restrict_dial_relays(addr, policy)))
}

/// Drop relay URLs the joiner's relay policy does not allow, so a fail-closed
/// join never contacts a relay outside its network's policy.
pub fn restrict_dial_relays(mut addr: EndpointAddr, policy: &EffectiveRelayPolicy) -> EndpointAddr {
    match policy {
        EffectiveRelayPolicy::N0 => {}
        EffectiveRelayPolicy::Disabled => addr.addrs.retain(|a| !a.is_relay()),
        EffectiveRelayPolicy::Custom(relays) => addr.addrs.retain(|a| match a {
            TransportAddr::Relay(url) => relays
                .iter()
                .any(|r| r.url.parse::<iroh::RelayUrl>().is_ok_and(|r| &r == url)),
            _ => true,
        }),
    }
    addr
}

/// Drop IP candidates when a relay is present so the handshake can use it.
pub fn join_handshake_addr(mut addr: EndpointAddr) -> EndpointAddr {
    if addr.relay_urls().next().is_some() {
        addr.addrs.retain(|a| !a.is_ip());
    }
    addr
}

/// Stamp the coordinator's current iroh address onto a newly issued invite.
pub fn stamp_coordinator_addr(invite: &mut InviteCode, endpoint: &iroh::Endpoint) {
    let overlay = [invite.genesis.address_plan.peer_cidr];
    let mut addr = endpoint.addr();
    if addr.id.to_string() != invite.genesis.coordinator_endpoint_id {
        tracing::warn!(
            genesis = %invite.genesis.coordinator_endpoint_id,
            endpoint = %addr.id,
            "invite genesis coordinator id differs from local endpoint; stamping genesis id"
        );
        addr.id = invite
            .genesis
            .coordinator_endpoint_id
            .parse()
            .unwrap_or(addr.id);
    }
    invite.coordinator_addr = Some(strip_overlay_addrs(addr, &overlay));
}

/// Decode and validate an invite: genesis signature, coordinator identity,
/// secret length, expiry, and the relay config signature when present.
pub fn decode_invite(code: &str) -> anyhow::Result<InviteCode> {
    let invite: InviteCode = decode_invite_payload(code)?;
    let vk = verifying_key_from_hex(&invite.genesis.coordinator_verifying_key)
        .context("invalid coordinator key in invite")?;
    verify_genesis(&vk, &invite.genesis).context("invite genesis signature invalid")?;
    if invite.genesis.coordinator_verifying_key.is_empty()
        || invite.genesis.coordinator_endpoint_id.is_empty()
    {
        anyhow::bail!("invite genesis missing coordinator identity");
    }
    if hex::decode(invite.invite_secret.trim())
        .unwrap_or_default()
        .len()
        < 16
    {
        anyhow::bail!("invite secret too short");
    }
    if invite.expires_at < jiff::Timestamp::now() {
        anyhow::bail!("invite code expired at {}", invite.expires_at);
    }
    if let Some(relay_config) = &invite.relay_config {
        verify_relay_config(&vk, invite.genesis.network_id, relay_config)
            .context("invite relay config invalid")?;
    }
    Ok(invite)
}

pub fn invite_secret_hash(secret_hex: &str) -> String {
    hex::encode(blake3::hash(secret_hex.trim().as_bytes()).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::addrplan::select_peer_cidr;
    use crate::direct::grants::{
        GENESIS_SCHEMA_VERSION, generate_coordinator_keypair, sign_genesis,
    };
    use std::net::SocketAddr;

    fn signed_invite(coord_id: Option<EndpointId>) -> InviteCode {
        let (sk, vk) = generate_coordinator_keypair();
        let cidr = select_peer_cidr(&[], &[]).unwrap();
        let id = coord_id.unwrap_or_else(|| iroh::SecretKey::generate().public());
        let genesis = sign_genesis(
            &sk,
            Genesis {
                schema_version: GENESIS_SCHEMA_VERSION,
                network_id: uuid::Uuid::nil(),
                network_name: "home".into(),
                coordinator_endpoint_id: id.to_string(),
                coordinator_verifying_key: hex::encode(vk.to_bytes()),
                address_plan: cidr,
                created_at: jiff::Timestamp::now(),
                sig: String::new(),
            },
        )
        .unwrap();
        InviteCode {
            genesis,
            invite_secret: hex::encode([7u8; 32]),
            expires_at: jiff::Timestamp::now() + jiff::SignedDuration::from_hours(24),
            coordinator_addr: None,
            admission: InviteAdmission::Immediate,
            relay_config: None,
        }
    }

    #[test]
    fn roundtrip() {
        let id = iroh::SecretKey::generate().public();
        let relay: iroh::RelayUrl = "https://euc1-1.relay.n0.iroh.link.".parse().unwrap();
        let mut inv = signed_invite(Some(id));
        inv.coordinator_addr = Some(
            EndpointAddr::new(id)
                .with_relay_url(relay)
                .with_ip_addr("192.168.1.20:11204".parse().unwrap()),
        );
        let code = encode_invite(&inv).unwrap();
        let decoded = decode_invite(&code).unwrap();
        assert_eq!(decoded.genesis.network_name, "home");
        assert_eq!(decoded.invite_secret, inv.invite_secret);
        assert_eq!(decoded.coordinator_addr, inv.coordinator_addr);
    }

    #[test]
    fn summary_reads_admission_of_signed_invite() {
        let id = iroh::SecretKey::generate().public();
        let mut inv = signed_invite(Some(id));
        inv.coordinator_addr = Some(EndpointAddr::new(id));
        inv.admission = InviteAdmission::ApprovalRequired;
        let code = encode_invite(&inv).unwrap();
        let summary: tunnet_common::invite::InviteSummary = decode_invite_payload(&code).unwrap();
        assert_eq!(summary.admission, InviteAdmission::ApprovalRequired);
        assert_eq!(summary.invite_secret, inv.invite_secret);
    }

    #[test]
    fn missing_addr_field_decodes() {
        let inv = signed_invite(None);
        let mut value = serde_json::to_value(&inv).unwrap();
        value.as_object_mut().unwrap().remove("coordinator_addr");
        let decoded: InviteCode = serde_json::from_value(value).unwrap();
        assert!(decoded.coordinator_addr.is_none());
    }

    #[test]
    fn join_dial_with_relay_omits_ips() {
        let id = iroh::SecretKey::generate().public();
        let relay: iroh::RelayUrl = "https://euc1-1.relay.n0.iroh.link.".parse().unwrap();
        let mut inv = signed_invite(Some(id));
        inv.coordinator_addr = Some(
            EndpointAddr::new(id)
                .with_relay_url(relay.clone())
                .with_ip_addr("192.168.1.20:11204".parse().unwrap())
                .with_ip_addr("[2001:db8::1]:11204".parse().unwrap()),
        );
        let addr = join_dial_addr(&inv, &EffectiveRelayPolicy::N0).unwrap();
        assert_eq!(addr.id, id);
        assert!(addr.relay_urls().any(|u| u == &relay));
        assert_eq!(addr.ip_addrs().count(), 0);
        assert!(
            inv.coordinator_addr
                .as_ref()
                .unwrap()
                .ip_addrs()
                .next()
                .is_some()
        );
    }

    #[test]
    fn join_dial_without_relay_keeps_lan_ips() {
        let id = iroh::SecretKey::generate().public();
        let lan: SocketAddr = "192.168.1.20:11204".parse().unwrap();
        let mut inv = signed_invite(Some(id));
        inv.coordinator_addr = Some(EndpointAddr::new(id).with_ip_addr(lan));
        let addr = join_dial_addr(&inv, &EffectiveRelayPolicy::N0).unwrap();
        assert!(addr.ip_addrs().any(|a| *a == lan));
        assert_eq!(addr.relay_urls().count(), 0);
    }

    #[test]
    fn join_dial_without_snapshot_is_id_only() {
        let inv = signed_invite(None);
        let addr = join_dial_addr(&inv, &EffectiveRelayPolicy::N0).unwrap();
        assert!(addr.addrs.is_empty());
        assert_eq!(addr.id.to_string(), inv.genesis.coordinator_endpoint_id);
    }

    #[test]
    fn join_dial_rejects_id_mismatch() {
        let mut inv = signed_invite(None);
        let other = iroh::SecretKey::generate().public();
        inv.coordinator_addr = Some(EndpointAddr::new(other));
        let err = join_dial_addr(&inv, &EffectiveRelayPolicy::N0).unwrap_err();
        assert!(err.to_string().contains("does not match genesis"));
    }

    #[test]
    fn join_dial_strips_overlay_ips() {
        let id = iroh::SecretKey::generate().public();
        let mut inv = signed_invite(Some(id));
        let overlay_ip = inv.genesis.address_plan.peer_cidr.network();
        let overlay: SocketAddr = (overlay_ip, 11204).into();
        let lan: SocketAddr = "192.168.1.20:11204".parse().unwrap();
        let relay: iroh::RelayUrl = "https://euc1-1.relay.n0.iroh.link.".parse().unwrap();
        inv.coordinator_addr = Some(
            EndpointAddr::new(id)
                .with_relay_url(relay)
                .with_ip_addr(overlay)
                .with_ip_addr(lan),
        );
        let addr = join_dial_addr(&inv, &EffectiveRelayPolicy::N0).unwrap();
        assert_eq!(addr.ip_addrs().count(), 0);
        assert_eq!(addr.relay_urls().count(), 1);
        let _ = overlay;
        let _ = lan;
    }

    #[test]
    fn relay_config_roundtrips_and_is_verified() {
        use crate::direct::relay_docs::sign_relay_config;
        use tunnet_common::EffectiveRelayPolicy;

        let (sk, vk) = generate_coordinator_keypair();
        let mut inv = signed_invite(None);
        // Re-sign genesis with a key we hold so the relay config can be signed by it.
        inv.genesis.coordinator_verifying_key = hex::encode(vk.to_bytes());
        inv.genesis = sign_genesis(&sk, inv.genesis.clone()).unwrap();
        let nid = inv.genesis.network_id;
        inv.relay_config =
            Some(sign_relay_config(&sk, nid, 1, EffectiveRelayPolicy::Disabled).unwrap());
        let code = encode_invite(&inv).unwrap();
        assert!(code.starts_with(tunnet_common::invite::INVITE_V2_PREFIX));
        let decoded = decode_invite(&code).unwrap();
        assert_eq!(
            decoded.relay_config.map(|r| r.policy),
            Some(EffectiveRelayPolicy::Disabled)
        );

        let (other_sk, _) = generate_coordinator_keypair();
        inv.relay_config =
            Some(sign_relay_config(&other_sk, nid, 1, EffectiveRelayPolicy::N0).unwrap());
        let err = decode_invite(&encode_invite(&inv).unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("relay config"), "{err:#}");
    }

    #[test]
    fn invite_without_relay_config_decodes() {
        let inv = signed_invite(None);
        let value = serde_json::to_value(&inv).unwrap();
        assert!(value.get("relay_config").is_none());
        let decoded = decode_invite(&encode_invite(&inv).unwrap()).unwrap();
        assert!(decoded.relay_config.is_none());
    }

    #[test]
    fn restrict_dial_relays_follows_policy() {
        use tunnet_common::ConnectivityRelayConfig;
        let id = iroh::SecretKey::generate().public();
        let ours: iroh::RelayUrl = "https://relay.example.com".parse().unwrap();
        let n0: iroh::RelayUrl = "https://euc1-1.relay.n0.iroh.link.".parse().unwrap();
        let lan: SocketAddr = "192.168.1.20:11204".parse().unwrap();
        let addr = EndpointAddr::new(id)
            .with_relay_url(ours.clone())
            .with_relay_url(n0.clone())
            .with_ip_addr(lan);

        let open = restrict_dial_relays(addr.clone(), &EffectiveRelayPolicy::N0);
        assert_eq!(open.relay_urls().count(), 2);

        let closed = restrict_dial_relays(addr.clone(), &EffectiveRelayPolicy::Disabled);
        assert_eq!(closed.relay_urls().count(), 0);
        assert!(closed.ip_addrs().any(|a| *a == lan));

        let joined = join_dial_addr(
            &{
                let mut inv = signed_invite(Some(id));
                inv.coordinator_addr = Some(addr.clone());
                inv
            },
            &EffectiveRelayPolicy::Disabled,
        )
        .unwrap();
        assert_eq!(joined.relay_urls().count(), 0);
        assert!(
            joined.ip_addrs().any(|a| *a == lan),
            "LAN IP kept when relays are dropped"
        );

        let custom = restrict_dial_relays(
            addr,
            &EffectiveRelayPolicy::Custom(vec![ConnectivityRelayConfig {
                url: "https://relay.example.com".into(),
                region: None,
                auth_token: None,
                metering: false,
            }]),
        );
        assert_eq!(custom.relay_urls().collect::<Vec<_>>(), vec![&ours]);
    }
}
