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

/// What a node knows about one network's relay config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnownRelayConfig {
    /// The coordinator never published one: the network imposes no policy.
    Unpublished,
    /// A saved record exists but does not verify. Fails closed (`disabled`)
    /// until a valid record syncs, rather than reading as "no policy".
    Unreadable,
    Signed(SignedRelayConfig),
}

impl KnownRelayConfig {
    pub fn signed(&self) -> Option<&SignedRelayConfig> {
        match self {
            Self::Signed(record) => Some(record),
            Self::Unpublished | Self::Unreadable => None,
        }
    }

    /// Whether a verified `record` is newer than what is known.
    pub fn is_superseded_by(&self, record: &SignedRelayConfig) -> bool {
        self.signed()
            .is_none_or(|known| record.sequence > known.sequence)
    }

    /// Policy this network imposes on its members.
    pub fn network_policy(&self) -> Option<EffectiveRelayPolicy> {
        match self {
            Self::Unpublished => None,
            Self::Unreadable => Some(EffectiveRelayPolicy::Disabled),
            Self::Signed(record) => Some(record.policy.clone()),
        }
    }
}

/// Shared between a network's membership doc (writer) and the relay runtime
/// (reader), without either owning the other.
pub type RelayConfigCell = std::sync::Arc<parking_lot::RwLock<KnownRelayConfig>>;

/// Persist a verified record. The file carries relay tokens: owner-only.
pub fn persist_relay_config(paths: &StatePaths, record: &SignedRelayConfig) -> anyhow::Result<()> {
    let path = paths.relay_config_file(record.network_id);
    if let Some(parent) = path.parent() {
        tunnet_common::persistence::create_private_dir_all(parent)
            .with_context(|| format!("mkdir {}", parent.display()))?;
    }
    tunnet_common::persistence::atomic_write(&path, serde_json::to_vec_pretty(record)?)
        .with_context(|| format!("write {}", path.display()))
}

/// Last persisted record, re-verified.
pub fn load_persisted_relay_config(
    paths: &StatePaths,
    network_id: Uuid,
    vk: &VerifyingKey,
) -> KnownRelayConfig {
    let bytes = match std::fs::read(paths.relay_config_file(network_id)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return KnownRelayConfig::Unpublished;
        }
        Err(error) => {
            tracing::error!(%network_id, %error, "persisted relay config unreadable; failing closed");
            return KnownRelayConfig::Unreadable;
        }
    };
    let verified = serde_json::from_slice::<SignedRelayConfig>(&bytes)
        .map_err(anyhow::Error::from)
        .and_then(|record| verify_relay_config(vk, network_id, &record).map(|()| record));
    match verified {
        Ok(record) => KnownRelayConfig::Signed(record),
        Err(error) => {
            tracing::error!(%network_id, %error, "persisted relay config invalid; failing closed");
            KnownRelayConfig::Unreadable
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
    fn only_a_higher_sequence_supersedes_a_known_record() {
        let (sk, _) = generate_coordinator_keypair();
        let signed = |sequence| {
            sign_relay_config(&sk, Uuid::nil(), sequence, EffectiveRelayPolicy::N0).unwrap()
        };
        let known = KnownRelayConfig::Signed(signed(2));
        assert!(!known.is_superseded_by(&signed(1)));
        assert!(!known.is_superseded_by(&signed(2)));
        assert!(known.is_superseded_by(&signed(3)));
        assert!(KnownRelayConfig::Unpublished.is_superseded_by(&signed(1)));
        assert!(KnownRelayConfig::Unreadable.is_superseded_by(&signed(1)));
    }

    #[test]
    fn known_config_policies() {
        assert_eq!(KnownRelayConfig::Unpublished.network_policy(), None);
        assert_eq!(
            KnownRelayConfig::Unreadable.network_policy(),
            Some(EffectiveRelayPolicy::Disabled)
        );
    }

    #[test]
    fn persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        let (sk, vk) = generate_coordinator_keypair();
        let nid = Uuid::from_u128(3);
        assert_eq!(
            load_persisted_relay_config(&paths, nid, &vk),
            KnownRelayConfig::Unpublished
        );
        let record = sign_relay_config(&sk, nid, 4, custom()).unwrap();
        persist_relay_config(&paths, &record).unwrap();
        assert_eq!(
            load_persisted_relay_config(&paths, nid, &vk),
            KnownRelayConfig::Signed(record)
        );
        let (_, other_vk) = generate_coordinator_keypair();
        assert_eq!(
            load_persisted_relay_config(&paths, nid, &other_vk),
            KnownRelayConfig::Unreadable
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(paths.relay_config_file(nid))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(paths.relay_config_file(nid), b"{corrupt").unwrap();
        assert_eq!(
            load_persisted_relay_config(&paths, nid, &vk),
            KnownRelayConfig::Unreadable
        );
    }
}
