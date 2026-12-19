//! Direct invite payload and its text encoding.
//!
//! The payload is generic over the genesis and coordinator address types so
//! that crates without the Direct runtime (iroh, genesis signing) can read the
//! shared fields. Decoding here checks only the encoding and the JSON shape;
//! signature, secret length and expiry are validated by the Direct runtime.
//!
//! Two encodings exist. Version 1 is bare base64 JSON. Version 2 prefixes it
//! with [`INVITE_V2_PREFIX`], which version 1 decoders reject as invalid
//! base64. Invites whose relay config restricts relays (anything but `n0`)
//! use version 2, so a node that predates relay configs refuses them instead
//! of joining through relays the network does not allow.

use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

use crate::relay_config::SignedRelayConfig;

/// How redeeming this invite admits an endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteAdmission {
    /// Single-use capability: valid redemption admits immediately.
    #[default]
    Immediate,
    /// Redemption creates a pending request bound to the presenting EndpointId.
    ApprovalRequired,
}

/// Invite wire payload. `G` is the signed network genesis, `A` the coordinator
/// address snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite<G, A> {
    /// Signed network genesis. Verify before contacting the coordinator.
    pub genesis: G,
    /// Unique per-invite secret (hex). Admission capability; not a network-wide secret.
    pub invite_secret: String,
    /// Issuance snapshot for client-side early expiry. Coordinator is authoritative.
    pub expires_at: jiff::Timestamp,
    /// Coordinator address at issue time. Bootstrap hints, not transport policy.
    /// Missing decodes as `None` (serde's `Option` handling; `default` would
    /// require `A: Default`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coordinator_addr: Option<A>,
    /// Informational copy of coordinator admission policy.
    #[serde(default)]
    pub admission: InviteAdmission,
    /// Network relay config at issue time. The joiner verifies it against the
    /// genesis coordinator key and uses it for the join itself, so a
    /// fail-closed network is never joined through relays it does not allow.
    /// Carries relay access tokens: a joiner may need one to reach the
    /// coordinator, so anyone holding the code can use those relays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_config: Option<SignedRelayConfig>,
}

/// An invite whose genesis and coordinator address are skipped, for callers
/// that only need the shared fields.
pub type InviteSummary = Invite<IgnoredAny, IgnoredAny>;

/// Marks a version 2 invite code. `.` is outside both base64 alphabets.
pub const INVITE_V2_PREFIX: &str = "v2.";

impl<G, A> Invite<G, A> {
    /// Version 2 is required when older nodes must not ignore the relay config.
    pub fn requires_v2(&self) -> bool {
        self.relay_config
            .as_ref()
            .is_some_and(|r| r.policy != crate::EffectiveRelayPolicy::N0)
    }
}

/// Encode an invite as URL-safe base64 JSON (no padding), version 2 prefixed
/// when [`Invite::requires_v2`].
pub fn encode_invite<G: Serialize, A: Serialize>(invite: &Invite<G, A>) -> anyhow::Result<String> {
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(invite)?);
    Ok(if invite.requires_v2() {
        format!("{INVITE_V2_PREFIX}{body}")
    } else {
        body
    })
}

/// Decode a version 1 or 2 invite code. Accepts URL-safe unpadded or
/// standard base64.
pub fn decode_invite_payload<G: DeserializeOwned, A: DeserializeOwned>(
    code: &str,
) -> anyhow::Result<Invite<G, A>> {
    let code = code.trim();
    match code.strip_prefix(INVITE_V2_PREFIX) {
        Some(body) => decode_body(body),
        None => decode_body(code),
    }
}

fn decode_body<G: DeserializeOwned, A: DeserializeOwned>(
    body: &str,
) -> anyhow::Result<Invite<G, A>> {
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .or_else(|_| STANDARD.decode(body))
        .context("invalid invite code encoding")?;
    serde_json::from_slice(&raw).context("invalid invite payload")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload(admission: Option<&str>) -> serde_json::Value {
        let mut v = json!({
            "genesis": {"network_name": "home"},
            "invite_secret": "07".repeat(32),
            "expires_at": "2030-01-01T00:00:00Z",
        });
        if let Some(a) = admission {
            v["admission"] = json!(a);
        }
        v
    }

    fn code(v: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    #[test]
    fn reads_admission() {
        let approval = payload(Some("approval_required"));
        let inv: InviteSummary = decode_invite_payload(&code(&approval)).unwrap();
        assert_eq!(inv.admission, InviteAdmission::ApprovalRequired);
        let inv: InviteSummary = decode_invite_payload(&code(&payload(Some("immediate")))).unwrap();
        assert_eq!(inv.admission, InviteAdmission::Immediate);
        let inv: InviteSummary = decode_invite_payload(&code(&payload(None))).unwrap();
        assert_eq!(inv.admission, InviteAdmission::Immediate);
    }

    #[test]
    fn accepts_standard_base64_and_whitespace() {
        let v = payload(Some("approval_required"));
        let padded = format!("  {}\n", STANDARD.encode(v.to_string()));
        let inv: InviteSummary = decode_invite_payload(&padded).unwrap();
        assert_eq!(inv.admission, InviteAdmission::ApprovalRequired);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode_invite_payload::<IgnoredAny, IgnoredAny>("not an invite").is_err());
        assert!(decode_invite_payload::<IgnoredAny, IgnoredAny>(&code(&json!({}))).is_err());
    }

    #[test]
    fn roundtrip() {
        let inv: Invite<String, String> = Invite {
            genesis: "g".into(),
            invite_secret: "ab".into(),
            expires_at: "2030-01-01T00:00:00Z".parse().unwrap(),
            coordinator_addr: None,
            admission: InviteAdmission::ApprovalRequired,
            relay_config: None,
        };
        assert!(
            serde_json::to_value(&inv)
                .unwrap()
                .get("coordinator_addr")
                .is_none()
        );
        let encoded = encode_invite(&inv).unwrap();
        let back: Invite<String, String> = decode_invite_payload(&encoded).unwrap();
        assert_eq!(back.genesis, "g");
        assert!(back.coordinator_addr.is_none());
        assert_eq!(back.admission, InviteAdmission::ApprovalRequired);
    }

    fn relay_config(policy: crate::EffectiveRelayPolicy) -> SignedRelayConfig {
        SignedRelayConfig {
            schema_version: crate::relay_config::RELAY_CONFIG_SCHEMA_VERSION,
            network_id: uuid::Uuid::nil(),
            sequence: 1,
            issued_at: "2030-01-01T00:00:00Z".parse().unwrap(),
            policy,
            sig: String::new(),
        }
    }

    fn invite(relay: Option<crate::EffectiveRelayPolicy>) -> Invite<String, String> {
        Invite {
            genesis: "g".into(),
            invite_secret: "ab".into(),
            expires_at: "2030-01-01T00:00:00Z".parse().unwrap(),
            coordinator_addr: None,
            admission: InviteAdmission::Immediate,
            relay_config: relay.map(relay_config),
        }
    }

    /// The decoder of nodes that predate invite version 2, verbatim.
    fn v1_decoder(code: &str) -> anyhow::Result<Invite<String, String>> {
        let code = code.trim();
        let raw = URL_SAFE_NO_PAD
            .decode(code)
            .or_else(|_| STANDARD.decode(code))
            .context("invalid invite code encoding")?;
        serde_json::from_slice(&raw).context("invalid invite payload")
    }

    #[test]
    fn restricting_relay_config_needs_v2() {
        use crate::EffectiveRelayPolicy;
        for policy in [
            EffectiveRelayPolicy::Disabled,
            EffectiveRelayPolicy::Custom(vec![]),
        ] {
            let code = encode_invite(&invite(Some(policy.clone()))).unwrap();
            assert!(code.starts_with(INVITE_V2_PREFIX), "{code}");
            assert!(
                v1_decoder(&code).is_err(),
                "old nodes must refuse {policy:?}"
            );
            let back: Invite<String, String> = decode_invite_payload(&code).unwrap();
            assert_eq!(back.relay_config.unwrap().policy, policy);
        }
    }

    #[test]
    fn unrestricted_invites_stay_v1() {
        for relay in [None, Some(crate::EffectiveRelayPolicy::N0)] {
            let code = encode_invite(&invite(relay.clone())).unwrap();
            assert!(!code.starts_with(INVITE_V2_PREFIX), "{code}");
            let old = v1_decoder(&code).unwrap();
            assert_eq!(old.genesis, "g");
            let new: Invite<String, String> = decode_invite_payload(&code).unwrap();
            assert_eq!(new.relay_config.map(|r| r.policy), relay);
        }
    }

    #[test]
    fn v2_summary_decodes() {
        let code = encode_invite(&invite(Some(crate::EffectiveRelayPolicy::Disabled))).unwrap();
        let summary: InviteSummary = decode_invite_payload(&format!("  {code}\n")).unwrap();
        assert_eq!(summary.admission, InviteAdmission::Immediate);
    }
}
