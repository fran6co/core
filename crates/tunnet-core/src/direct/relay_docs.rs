//! Coordinator-signed network relay config (`config/relays` in the membership
//! document, and embedded in invite codes).

use anyhow::Context;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Serialize;
use uuid::Uuid;

use tunnet_common::EffectiveRelayPolicy;
pub use tunnet_common::relay_config::{RELAY_CONFIG_SCHEMA_VERSION, SignedRelayConfig};

use super::grants::{sign_bytes, verify_sig};
use super::relay_policy::validate_relay_policy;
use crate::state::StatePaths;

pub const RELAY_CONFIG_KEY: &str = "config/relays";

/// Domain tag: a signature over this payload cannot be replayed as another
/// coordinator-signed record type.
const SIGN_DOMAIN: &str = "tunnet/direct/relay-config/v1";

#[derive(Serialize)]
struct SignPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    network_id: Uuid,
    sequence: u64,
    issued_at: jiff::Timestamp,
    policy: &'a EffectiveRelayPolicy,
}

fn sign_payload(record: &SignedRelayConfig) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&SignPayload {
        domain: SIGN_DOMAIN,
        schema_version: record.schema_version,
        network_id: record.network_id,
        sequence: record.sequence,
        issued_at: record.issued_at,
        policy: &record.policy,
    })?)
}

pub fn sign_relay_config(
    sk: &SigningKey,
    network_id: Uuid,
    sequence: u64,
    policy: EffectiveRelayPolicy,
) -> anyhow::Result<SignedRelayConfig> {
    validate_relay_policy(&policy)?;
    let mut record = SignedRelayConfig {
        schema_version: RELAY_CONFIG_SCHEMA_VERSION,
        network_id,
        sequence,
        issued_at: jiff::Timestamp::now(),
        policy,
        sig: String::new(),
    };
    record.sig = sign_bytes(sk, &sign_payload(&record)?);
    Ok(record)
}

/// Signature, network binding, schema version and relay URLs.
pub fn verify_relay_config(
    vk: &VerifyingKey,
    network_id: Uuid,
    record: &SignedRelayConfig,
) -> anyhow::Result<()> {
    if record.schema_version != RELAY_CONFIG_SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported relay config schema version {}",
            record.schema_version
        );
    }
    if record.network_id != network_id {
        anyhow::bail!("relay config is for another network");
    }
    verify_sig(vk, &sign_payload(record)?, &record.sig).context("relay config signature")?;
    validate_relay_policy(&record.policy)?;
    Ok(())
}

/// Keep the highest-sequence verified record.
pub fn newest_relay_config(
    current: Option<SignedRelayConfig>,
    candidate: SignedRelayConfig,
) -> SignedRelayConfig {
    match current {
        Some(current) if current.sequence >= candidate.sequence => current,
        _ => candidate,
    }
}

/// Persist a verified record. The file carries relay tokens: owner-only.
pub fn persist_relay_config(paths: &StatePaths, record: &SignedRelayConfig) -> anyhow::Result<()> {
    let path = paths.relay_config_file(record.network_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    tunnet_common::persistence::atomic_write_private(&path, serde_json::to_vec_pretty(record)?)
        .with_context(|| format!("write {}", path.display()))
}

/// Last persisted record, re-verified. `None` when missing or invalid.
pub fn load_persisted_relay_config(
    paths: &StatePaths,
    network_id: Uuid,
    vk: &VerifyingKey,
) -> Option<SignedRelayConfig> {
    let bytes = std::fs::read(paths.relay_config_file(network_id)).ok()?;
    let record: SignedRelayConfig = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(error) => {
            tracing::warn!(%network_id, %error, "ignoring unreadable persisted relay config");
            return None;
        }
    };
    match verify_relay_config(vk, network_id, &record) {
        Ok(()) => Some(record),
        Err(error) => {
            tracing::warn!(%network_id, %error, "ignoring invalid persisted relay config");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::grants::generate_coordinator_keypair;
    use tunnet_common::ConnectivityRelayConfig;

    fn custom() -> EffectiveRelayPolicy {
        EffectiveRelayPolicy::Custom(vec![ConnectivityRelayConfig {
            url: "https://relay.example.com".into(),
            region: None,
            auth_token: Some("tok".into()),
            metering: false,
        }])
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (sk, vk) = generate_coordinator_keypair();
        let nid = Uuid::from_u128(7);
        let record = sign_relay_config(&sk, nid, 1, custom()).unwrap();
        verify_relay_config(&vk, nid, &record).unwrap();
        let json = serde_json::to_vec(&record).unwrap();
        let back: SignedRelayConfig = serde_json::from_slice(&json).unwrap();
        verify_relay_config(&vk, nid, &back).unwrap();
    }

    #[test]
    fn rejects_tamper_wrong_key_network_and_version() {
        let (sk, vk) = generate_coordinator_keypair();
        let (_, other_vk) = generate_coordinator_keypair();
        let nid = Uuid::from_u128(7);
        let record = sign_relay_config(&sk, nid, 1, custom()).unwrap();
        assert!(verify_relay_config(&other_vk, nid, &record).is_err());
        assert!(verify_relay_config(&vk, Uuid::from_u128(8), &record).is_err());
        let mut tampered = record.clone();
        tampered.policy = EffectiveRelayPolicy::N0;
        assert!(verify_relay_config(&vk, nid, &tampered).is_err());
        let mut tampered = record.clone();
        tampered.sequence = 9;
        assert!(verify_relay_config(&vk, nid, &tampered).is_err());
        let mut future = record;
        future.schema_version = RELAY_CONFIG_SCHEMA_VERSION + 1;
        assert!(verify_relay_config(&vk, nid, &future).is_err());
    }

    #[test]
    fn refuses_to_sign_invalid_policy() {
        let (sk, _) = generate_coordinator_keypair();
        assert!(
            sign_relay_config(
                &sk,
                Uuid::nil(),
                1,
                EffectiveRelayPolicy::Custom(Vec::new())
            )
            .is_err()
        );
    }

    #[test]
    fn newest_keeps_highest_sequence() {
        let (sk, _) = generate_coordinator_keypair();
        let a = sign_relay_config(&sk, Uuid::nil(), 1, EffectiveRelayPolicy::N0).unwrap();
        let b = sign_relay_config(&sk, Uuid::nil(), 2, EffectiveRelayPolicy::Disabled).unwrap();
        assert_eq!(newest_relay_config(Some(b.clone()), a.clone()), b);
        assert_eq!(newest_relay_config(Some(a), b.clone()), b);
    }

    #[test]
    fn persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        let (sk, vk) = generate_coordinator_keypair();
        let nid = Uuid::from_u128(3);
        assert!(load_persisted_relay_config(&paths, nid, &vk).is_none());
        let record = sign_relay_config(&sk, nid, 4, custom()).unwrap();
        persist_relay_config(&paths, &record).unwrap();
        assert_eq!(load_persisted_relay_config(&paths, nid, &vk), Some(record));
        let (_, other_vk) = generate_coordinator_keypair();
        assert!(load_persisted_relay_config(&paths, nid, &other_vk).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(paths.relay_config_file(nid))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
