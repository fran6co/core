//! Tiered encryption at rest for agent secrets (identity, network PSK, tickets, auth).
//!
//! Everything lives in one file, `state.enc`, written with a single atomic
//! replace so the wrapped DEK and the ciphertext it decrypts can never diverge:
//!
//! ```text
//! MAGIC "TNSE" | version u8 | header_len u32 BE | header JSON | nonce (12) | ciphertext+tag
//! ```
//!
//! The header ([`SealHeader`]) names the seal tier and carries the wrapped DEK
//! or salt. Every byte before the nonce is AES-GCM associated data, so the
//! header cannot be altered without failing decryption.
//!
//! A DEK in the Keychain is outside of the file, so every save stores its own
//! and the header names it. The one before stays until the new file is durable.
//!
//! Tiers (best available wins unless plaintext forced):
//! 1. `tpm` - Windows DPAPI (TPM-backed when present) or Linux TPM 2.0 via `/dev/tpmrm0`
//! 2. `keystore` - Android Keystore AES-256-GCM wrapping key (non-exportable)
//! 3. `keychain` - macOS System/login Keychain
//! 4. `derived` - HKDF from stable machine identity + random per-state salt
//!    (offline-copy protection). Not used on Android.
//! 5. `plaintext` - explicit `--no-encrypt-state` / `TUNNET_NO_ENCRYPT_STATE`

mod derived;
#[cfg(target_os = "linux")]
mod linux_tpm;
mod persist;
mod platform;
mod sealer;
mod v0_10_5;
#[cfg(test)]
mod v0_10_5_tests;

pub use persist::{SavedAgent, change_agent, load_agent, persist_agent, persist_new_agent};
#[cfg(feature = "direct")]
pub(crate) use persist::{persist_joined_again, write_agent};
pub use sealer::{
    PlatformSealer, SealError, SealErrorKind, clear_platform_sealer, set_platform_sealer,
};
pub(crate) use v0_10_5::keep_for_going_back;
pub use v0_10_5::{
    copy_secrets_of_v0_10_5, has_state_of_v0_10_5, is_key_withheld, is_taken_over,
    restore_state_of_v0_10_5, save_while_key_is_given, take_secrets_of_v0_10_5,
};

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use std::collections::BTreeMap;

use uuid::Uuid;

use crate::identity::AgentIdentity;
use crate::state::{CliAuthTokens, SAVED_STATE, SavedStateLock, StatePaths};

const PAYLOAD_VERSION: u32 = 2;

const ENVELOPE_MAGIC: &[u8; 4] = b"TNSE";
const ENVELOPE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Magic, version byte and header length.
const PREFIX_LEN: usize = ENVELOPE_MAGIC.len() + 1 + 4;
/// Generous bound so a corrupt length cannot drive a large allocation.
const MAX_HEADER_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SealTier {
    Tpm,
    Keystore,
    Keychain,
    Derived,
    Plaintext,
}

impl SealTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tpm => "tpm",
            Self::Keystore => "keystore",
            Self::Keychain => "keychain",
            Self::Derived => "derived",
            Self::Plaintext => "plaintext",
        }
    }
}

/// Per-network sealed fields.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NetworkSecrets {
    /// Join/bootstrap secret (hex). Not used for ongoing transport auth.
    pub join_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_ticket: Option<String>,
    /// Coordinator ed25519 signing key seed (hex). Present only on coordinator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_signing_key: Option<String>,
    /// Serialized [`crate::direct::NetworkGrant`] JSON for this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_grant: Option<String>,
    /// Network content encryption key (32-byte hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_key: Option<String>,
}

/// In-memory secrets held after unlock. Zeroized on drop.
#[derive(Clone)]
pub struct AgentSecrets {
    pub identity_seed: [u8; 32],
    pub networks: BTreeMap<Uuid, NetworkSecrets>,
    pub auth: Option<CliAuthTokens>,
    /// Custom Direct relay auth tokens keyed by relay URL. Never written to
    /// `tunnet.toml` or `state.json`.
    pub relay_auth: BTreeMap<String, String>,
}

impl AgentSecrets {
    pub fn identity(&self) -> AgentIdentity {
        AgentIdentity::from_bytes(self.identity_seed)
    }

    pub fn from_identity(identity: &AgentIdentity) -> Self {
        Self {
            identity_seed: identity.secret_bytes,
            networks: BTreeMap::new(),
            auth: None,
            relay_auth: BTreeMap::new(),
        }
    }
}

impl Zeroize for AgentSecrets {
    fn zeroize(&mut self) {
        self.identity_seed.zeroize();
        for network in self.networks.values_mut() {
            network.zeroize();
        }
        self.networks.clear();
        self.auth.zeroize();
        zeroize_string_map(&mut self.relay_auth);
    }
}

impl Drop for AgentSecrets {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AgentSecrets {}

/// Map keys are immutable in place, so drain the map to wipe both sides.
fn zeroize_string_map(map: &mut BTreeMap<String, String>) {
    for (mut key, mut value) in std::mem::take(map) {
        key.zeroize();
        value.zeroize();
    }
}

/// Serialized form of [`AgentSecrets`]. Borrows so sealing makes no extra
/// unzeroized copies of the secrets.
#[derive(Serialize)]
struct SensitivePayloadRef<'a> {
    version: u32,
    identity_seed_hex: &'a str,
    networks: &'a BTreeMap<Uuid, NetworkSecrets>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<&'a CliAuthTokens>,
    relay_auth: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct SensitivePayload {
    version: u32,
    identity_seed_hex: String,
    #[serde(default)]
    networks: BTreeMap<Uuid, NetworkSecrets>,
    #[serde(default)]
    auth: Option<CliAuthTokens>,
    #[serde(default)]
    relay_auth: BTreeMap<String, String>,
}

impl Drop for SensitivePayload {
    fn drop(&mut self) {
        self.identity_seed_hex.zeroize();
        zeroize_string_map(&mut self.relay_auth);
    }
}

/// Seal tier and the material needed to recover the DEK.
#[derive(Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "lowercase")]
enum SealHeader {
    Tpm {
        wrapped_dek_hex: String,
    },
    Keystore {
        wrapped_dek_hex: String,
    },
    /// The DEK lives in the Keychain.
    Keychain {
        /// The account name of the key, which belongs to this file alone.
        /// Absent in envelopes that used the shared `"state-dek"`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    Derived {
        salt_hex: String,
        wrapped_dek_hex: String,
    },
    Plaintext {
        dek_hex: String,
    },
}

impl SealHeader {
    fn tier(&self) -> SealTier {
        match self {
            Self::Tpm { .. } => SealTier::Tpm,
            Self::Keystore { .. } => SealTier::Keystore,
            Self::Keychain { .. } => SealTier::Keychain,
            Self::Derived { .. } => SealTier::Derived,
            Self::Plaintext { .. } => SealTier::Plaintext,
        }
    }
}

/// Parsed `state.enc`. `aad` is every byte before the nonce.
struct Envelope<'a> {
    header: SealHeader,
    aad: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn envelope_prefix(header: &SealHeader) -> anyhow::Result<Vec<u8>> {
    let header_json = serde_json::to_vec(header).context("serialize seal header")?;
    let header_len = u32::try_from(header_json.len()).context("seal header too large")?;
    let mut prefix = Vec::with_capacity(PREFIX_LEN + header_json.len());
    prefix.extend_from_slice(ENVELOPE_MAGIC);
    prefix.push(ENVELOPE_VERSION);
    prefix.extend_from_slice(&header_len.to_be_bytes());
    prefix.extend_from_slice(&header_json);
    Ok(prefix)
}

fn parse_envelope(bytes: &[u8]) -> anyhow::Result<Envelope<'_>> {
    if bytes.len() < PREFIX_LEN || &bytes[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
        bail!("state.enc is not a recognized sealed state file; reset or re-enroll");
    }
    let version = bytes[ENVELOPE_MAGIC.len()];
    if version != ENVELOPE_VERSION {
        bail!(
            "unsupported state.enc version {version} (supported: {ENVELOPE_VERSION}); reset or re-enroll to create new sealed state"
        );
    }
    let len_bytes: [u8; 4] = bytes[ENVELOPE_MAGIC.len() + 1..PREFIX_LEN]
        .try_into()
        .expect("prefix slice is 4 bytes");
    let header_len = u32::from_be_bytes(len_bytes) as usize;
    if header_len > MAX_HEADER_LEN {
        bail!("state.enc header too large");
    }
    let header_end = PREFIX_LEN + header_len;
    if bytes.len() < header_end + NONCE_LEN + TAG_LEN {
        bail!("state.enc truncated");
    }
    let header: SealHeader =
        serde_json::from_slice(&bytes[PREFIX_LEN..header_end]).context("parse state.enc header")?;
    Ok(Envelope {
        header,
        aad: &bytes[..header_end],
        nonce: &bytes[header_end..header_end + NONCE_LEN],
        ciphertext: &bytes[header_end + NONCE_LEN..],
    })
}

/// Policy for selecting a seal tier when writing.
#[derive(Debug, Clone, Copy)]
pub struct SealPolicy {
    pub allow_encrypt: bool,
}

impl SealPolicy {
    pub fn from_env_and_flag(no_encrypt: bool) -> Self {
        let env_off = std::env::var("TUNNET_NO_ENCRYPT_STATE")
            .ok()
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        Self {
            allow_encrypt: !(no_encrypt || env_off),
        }
    }

    pub fn pick_tier(self) -> SealTier {
        if !self.allow_encrypt {
            return SealTier::Plaintext;
        }
        platform::best_tier()
    }
}

pub fn secrets_exist(paths: &StatePaths) -> bool {
    paths.secrets_file().exists()
}

fn read_existing_header(paths: &StatePaths) -> Option<SealHeader> {
    let blob = std::fs::read(paths.secrets_file()).ok()?;
    parse_envelope(&blob).ok().map(|env| env.header)
}

/// Deletes the Keychain key that `header` names, unless `state.enc` needs it:
/// a write can also fail after it has replaced the file. Leaves alone the key
/// of another state directory, which this one may be a copy of, and the one
/// that all of them shared.
///
/// `own_account` is the [`platform::keychain_account`] of this directory, from
/// before anything changed: it is another one once the directory is gone.
fn delete_unused_key(paths: &StatePaths, own_account: &str, header: &SealHeader) {
    let SealHeader::Keychain {
        account: Some(unused),
    } = header
    else {
        return;
    };
    if !unused.starts_with(own_account) {
        return;
    }
    let needed = match read_existing_header(paths) {
        Some(SealHeader::Keychain { account }) => account.is_none_or(|account| account == *unused),
        Some(_) => false,
        None => !matches!(paths.secrets_file().try_exists(), Ok(false)),
    };
    if !needed {
        let _ = platform::delete_dek_keychain(unused);
    }
}

/// Save secrets, preserving the existing seal tier unless plaintext is
/// explicitly requested.
fn save_secrets(
    _lock: &SavedStateLock,
    paths: &StatePaths,
    secrets: &AgentSecrets,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    paths.ensure()?;
    v0_10_5::keep_for_going_back(paths)?;
    let tier = if !policy.allow_encrypt {
        SealTier::Plaintext
    } else if let Some(existing) = read_existing_header(paths).map(|h| h.tier()) {
        existing
    } else if let Some(existing) = v0_10_5::tier_to_keep(paths) {
        existing
    } else {
        policy.pick_tier()
    };
    seal_secrets(paths, secrets, tier)
}

/// Confirms secrets can be sealed under `policy`, for callers about to do
/// something irreversible first, such as registering an identity with a
/// control plane. Keystore and Derived are probed: the host supplies the
/// Keystore sealer and it can be missing, and Derived needs a machine id the
/// platform may not provide. Both probes have no side effects, unlike storing
/// a key in the Keychain.
pub fn check_seal(policy: SealPolicy) -> anyhow::Result<SealTier> {
    let tier = policy.pick_tier();
    check_tier(tier)?;
    Ok(tier)
}

fn check_tier(tier: SealTier) -> anyhow::Result<()> {
    match tier {
        SealTier::Keystore => {
            sealer::wrap_with_platform(&[0; 32]).map_err(anyhow::Error::new)?;
        }
        SealTier::Derived => {
            derived::derive_wrap_key(&random_salt())?;
        }
        SealTier::Plaintext | SealTier::Keychain | SealTier::Tpm => {}
    }
    Ok(())
}

fn seal_secrets(
    paths: &StatePaths,
    secrets: &AgentSecrets,
    tier: SealTier,
) -> anyhow::Result<SealTier> {
    let own_account = platform::keychain_account(paths.root());
    let previous = read_existing_header(paths);
    let identity_seed_hex = Zeroizing::new(hex::encode(secrets.identity_seed));
    let payload = SensitivePayloadRef {
        version: PAYLOAD_VERSION,
        identity_seed_hex: &identity_seed_hex,
        networks: &secrets.networks,
        auth: secrets.auth.as_ref(),
        relay_auth: &secrets.relay_auth,
    };
    let plain =
        Zeroizing::new(serde_json::to_vec(&payload).context("serialize sensitive payload")?);

    let dek: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
    let header = seal_header(&own_account, tier, dek.as_slice())?;
    let mut blob = envelope_prefix(&header)?;
    let cipher =
        Aes256Gcm::new_from_slice(dek.as_slice()).map_err(|_| anyhow::anyhow!("invalid DEK"))?;
    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain,
                aad: &blob,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-GCM encrypt failed"))?;
    blob.reserve(NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);

    step()?;
    if let Err(error) = tunnet_common::persistence::atomic_write(paths.secrets_file(), &blob) {
        delete_unused_key(paths, &own_account, &header);
        return Err(error).with_context(|| format!("write {}", paths.secrets_file().display()));
    }
    // Until then a power cut may bring the previous file back.
    if tunnet_common::persistence::sync_directory(paths.root()).is_ok() {
        if let Some(previous) = &previous {
            delete_unused_key(paths, &own_account, previous);
        }
        if let Err(error) = v0_10_5::clean_up(paths) {
            // What was saved opens, and the next save tries again.
            tracing::warn!("{error:#}");
        }
    }

    tracing::info!(tier = %tier.as_str(), "agent secrets sealed");
    Ok(tier)
}

/// Comes before every change to the files that lasts, so that tests can stop
/// there.
pub(crate) fn step() -> anyhow::Result<()> {
    #[cfg(test)]
    v0_10_5_tests::STEPS_LEFT.with(|left| match left.get() {
        Some(0) => Err(anyhow::anyhow!("stopped by the test")),
        steps => {
            left.set(steps.map(|steps| steps - 1));
            Ok(())
        }
    })?;
    Ok(())
}

/// Load and decrypt secrets from `state.enc`.
pub fn load_secrets(paths: &StatePaths) -> anyhow::Result<(AgentSecrets, SealTier)> {
    let blob = std::fs::read(paths.secrets_file())
        .with_context(|| format!("read {}", paths.secrets_file().display()))?;
    if v0_10_5::wrote(&blob) {
        return v0_10_5::open(paths, &blob, |envelope| open(paths, envelope));
    }
    open(paths, parse_envelope(&blob)?)
}

fn open(paths: &StatePaths, envelope: Envelope<'_>) -> anyhow::Result<(AgentSecrets, SealTier)> {
    let tier = envelope.header.tier();
    refuse_mobile_derived(tier)?;
    let dek = resolve_dek(paths, &envelope.header)?;
    let cipher =
        Aes256Gcm::new_from_slice(dek.as_slice()).map_err(|_| anyhow::anyhow!("invalid DEK"))?;
    let nonce = nonce_from_bytes(envelope.nonce)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: envelope.ciphertext,
                    aad: envelope.aad,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("failed to decrypt state.enc (wrong machine or corrupt?)")
            })?,
    );
    let mut payload: SensitivePayload =
        serde_json::from_slice(&plain).context("parse decrypted sensitive payload")?;
    if payload.version != PAYLOAD_VERSION {
        bail!("unsupported sensitive payload version {}", payload.version);
    }
    let seed =
        Zeroizing::new(hex::decode(&payload.identity_seed_hex).context("identity seed hex")?);
    let identity_seed: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("identity seed must be 32 bytes"))?;

    let secrets = AgentSecrets {
        identity_seed,
        networks: std::mem::take(&mut payload.networks),
        auth: payload.auth.take(),
        relay_auth: std::mem::take(&mut payload.relay_auth),
    };
    Ok((secrets, tier))
}

fn seal_header(own_account: &str, tier: SealTier, dek: &[u8]) -> anyhow::Result<SealHeader> {
    Ok(match tier {
        SealTier::Plaintext => SealHeader::Plaintext {
            dek_hex: hex::encode(dek),
        },
        SealTier::Derived => {
            let salt = random_salt();
            let wrap_key = Zeroizing::new(derived::derive_wrap_key(&salt)?);
            SealHeader::Derived {
                salt_hex: hex::encode(salt),
                wrapped_dek_hex: hex::encode(wrap_dek(&wrap_key, dek)?),
            }
        }
        SealTier::Keystore => SealHeader::Keystore {
            wrapped_dek_hex: hex::encode(
                sealer::wrap_with_platform(dek).map_err(anyhow::Error::new)?,
            ),
        },
        SealTier::Keychain => {
            let account = platform::new_keychain_account(own_account);
            platform::store_dek_keychain(&account, dek)?;
            SealHeader::Keychain {
                account: Some(account),
            }
        }
        SealTier::Tpm => SealHeader::Tpm {
            wrapped_dek_hex: hex::encode(platform::wrap_dek_tpm(dek)?),
        },
    })
}

fn refuse_mobile_derived(tier: SealTier) -> anyhow::Result<()> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        mobile_refuses_derived_tier(tier).map_err(anyhow::Error::new)?;
    }
    Ok(())
}

fn mobile_refuses_derived_tier(tier: SealTier) -> Result<(), SealError> {
    if tier == SealTier::Derived {
        return Err(SealError::new(
            SealErrorKind::Unsupported,
            "derived sealing is not used on mobile; clear app storage and rejoin",
        ));
    }
    Ok(())
}

/// The machine did not say its id, or did not give a key that it holds. Nothing is
/// wrong with the files.
#[derive(Debug, thiserror::Error)]
#[error("the key of state.enc cannot be read")]
struct KeyNotRead;

fn resolve_dek(paths: &StatePaths, header: &SealHeader) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    match header {
        SealHeader::Plaintext { dek_hex } => decode_dek32(dek_hex),
        SealHeader::Derived {
            salt_hex,
            wrapped_dek_hex,
        } => {
            let salt = hex::decode(salt_hex).context("salt hex")?;
            let wrapped = hex::decode(wrapped_dek_hex).context("wrapped dek hex")?;
            let wrap_key = derived::derive_wrap_key(&salt).context(KeyNotRead)?;
            let wrap_key = Zeroizing::new(wrap_key);
            unwrap_dek(&wrap_key, &wrapped)
        }
        SealHeader::Keystore { wrapped_dek_hex } => {
            let wrapped = hex::decode(wrapped_dek_hex).context("wrapped dek hex")?;
            let plain =
                Zeroizing::new(sealer::unwrap_with_platform(&wrapped).map_err(anyhow::Error::new)?);
            dek_from_slice(&plain)
        }
        SealHeader::Keychain { account } => match account.as_deref() {
            Some(acct) => {
                let dek = platform::load_dek_keychain(acct).context(KeyNotRead)?;
                Ok(Zeroizing::new(dek))
            }
            None => {
                let scoped = platform::keychain_account(paths.root());
                let dek = platform::load_dek_keychain(&scoped)
                    .or_else(|_| platform::load_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT))
                    .context(KeyNotRead)?;
                Ok(Zeroizing::new(dek))
            }
        },
        SealHeader::Tpm { wrapped_dek_hex } => {
            let wrapped = hex::decode(wrapped_dek_hex).context("wrapped dek hex")?;
            let dek = platform::unwrap_dek_tpm(&wrapped).context(KeyNotRead)?;
            Ok(Zeroizing::new(dek))
        }
    }
}

fn dek_from_slice(bytes: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let dek: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("DEK must be 32 bytes"))?;
    Ok(Zeroizing::new(dek))
}

fn decode_dek32(hex_str: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(hex::decode(hex_str).context("dek hex")?);
    dek_from_slice(&bytes)
}

fn wrap_dek(wrap_key: &[u8; 32], dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(wrap_key).map_err(|_| anyhow::anyhow!("invalid wrap key"))?;
    let nonce = Nonce::generate();
    let ct = cipher
        .encrypt(&nonce, dek)
        .map_err(|_| anyhow::anyhow!("wrap DEK failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_dek(wrap_key: &[u8; 32], wrapped: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    if wrapped.len() < NONCE_LEN + TAG_LEN {
        bail!("wrapped DEK too short");
    }
    let cipher =
        Aes256Gcm::new_from_slice(wrap_key).map_err(|_| anyhow::anyhow!("invalid wrap key"))?;
    let nonce = nonce_from_bytes(&wrapped[..NONCE_LEN])?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(&nonce, &wrapped[NONCE_LEN..])
            .map_err(|_| anyhow::anyhow!("unwrap DEK failed"))?,
    );
    dek_from_slice(&plain)
}

fn random_salt() -> [u8; 16] {
    rand::random()
}

fn nonce_from_bytes(bytes: &[u8]) -> anyhow::Result<Nonce<aes_gcm::aead::consts::U12>> {
    let arr: [u8; NONCE_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("nonce must be 12 bytes"))?;
    Ok(Nonce::from(arr))
}

/// Delete the sealed secrets file, and its key if that is in the Keychain and
/// belongs to this directory. Call it before wiping the directory.
pub fn clear_secrets(paths: &StatePaths) -> anyhow::Result<()> {
    let _saved_state = SAVED_STATE.lock();
    let own_account = platform::keychain_account(paths.root());
    let previous = read_existing_header(paths);
    let path = paths.secrets_file();
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    if let Some(previous) = &previous {
        delete_unused_key(paths, &own_account, previous);
    }
    v0_10_5::clean_up(paths)
}

pub fn load_or_create_secrets(
    paths: &StatePaths,
    policy: SealPolicy,
) -> anyhow::Result<(AgentSecrets, SealTier)> {
    load_or_create_locked(&SAVED_STATE.lock(), paths, policy)
}

fn load_or_create_locked(
    lock: &SavedStateLock,
    paths: &StatePaths,
    policy: SealPolicy,
) -> anyhow::Result<(AgentSecrets, SealTier)> {
    if secrets_exist(paths) {
        return load_secrets(paths);
    }
    let identity = AgentIdentity::generate();
    let secrets = AgentSecrets::from_identity(&identity);
    let tier = save_secrets(lock, paths, &secrets, policy)?;
    Ok((secrets, tier))
}

/// Changes the secrets as they are at this moment, and creates them if there
/// are none.
fn change_secrets(
    paths: &StatePaths,
    change: impl FnOnce(&mut AgentSecrets),
) -> anyhow::Result<()> {
    let lock = SAVED_STATE.lock();
    let policy = SealPolicy::from_env_and_flag(false);
    let (mut secrets, _) = load_or_create_locked(&lock, paths, policy)?;
    change(&mut secrets);
    save_secrets(&lock, paths, &secrets, policy)?;
    Ok(())
}

/// Store management OAuth tokens in `state.enc`.
pub fn store_auth(paths: &StatePaths, auth: CliAuthTokens) -> anyhow::Result<()> {
    change_secrets(paths, |secrets| secrets.auth = Some(auth))
}

pub fn load_auth(paths: &StatePaths) -> anyhow::Result<Option<CliAuthTokens>> {
    if !secrets_exist(paths) {
        return Ok(None);
    }
    let (secrets, _) = load_secrets(paths)?;
    Ok(secrets.auth.clone())
}

pub fn clear_auth(paths: &StatePaths) -> anyhow::Result<()> {
    if !secrets_exist(paths) {
        return Ok(());
    }
    change_secrets(paths, |secrets| secrets.auth = None)
}

pub fn load_relay_auth(paths: &StatePaths) -> anyhow::Result<BTreeMap<String, String>> {
    if !secrets_exist(paths) {
        return Ok(BTreeMap::new());
    }
    let (secrets, _) = load_secrets(paths)?;
    Ok(secrets.relay_auth.clone())
}

/// Persist a Direct custom-relay auth token in `state.enc`, keyed by URL.
pub fn store_relay_auth(paths: &StatePaths, url: &str, token: &str) -> anyhow::Result<()> {
    change_secrets(paths, |secrets| {
        if token.is_empty() {
            secrets.relay_auth.remove(url);
        } else {
            secrets
                .relay_auth
                .insert(url.to_string(), token.to_string());
        }
    })
}

pub fn clear_relay_auth(paths: &StatePaths) -> anyhow::Result<()> {
    if !secrets_exist(paths) {
        return Ok(());
    }
    change_secrets(paths, |secrets| secrets.relay_auth.clear())
}

#[cfg(test)]
mod tests {
    use super::platform::stand_in_keychain;
    use super::*;
    use tempfile::TempDir;

    fn test_paths() -> (TempDir, StatePaths) {
        let dir = TempDir::new().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        (dir, paths)
    }

    fn full_secrets() -> AgentSecrets {
        let mut secrets = AgentSecrets::from_identity(&AgentIdentity::generate());
        secrets.networks.insert(
            Uuid::from_u128(42),
            NetworkSecrets {
                join_secret: "deadbeef".into(),
                doc_ticket: Some("ticket".into()),
                coordinator_signing_key: Some("signing-key".into()),
                network_grant: Some("{}".into()),
                content_key: Some("content-key".into()),
            },
        );
        secrets.auth = Some(CliAuthTokens {
            management_url: "https://manage.example.com".into(),
            access_token: "access-token".into(),
            refresh_token: Some("refresh-token".into()),
            token_type: "Bearer".into(),
            scope: None,
            expires_at: None,
            obtained_at: jiff::Timestamp::now(),
        });
        secrets
            .relay_auth
            .insert("https://relay.example.com".into(), "relay-secret".into());
        secrets
    }

    fn assert_same_secrets(loaded: &AgentSecrets, expected: &AgentSecrets) {
        assert_eq!(loaded.identity_seed, expected.identity_seed);
        let ns = loaded.networks.get(&Uuid::from_u128(42)).unwrap();
        assert_eq!(ns.join_secret, "deadbeef");
        assert_eq!(ns.doc_ticket.as_deref(), Some("ticket"));
        assert_eq!(ns.coordinator_signing_key.as_deref(), Some("signing-key"));
        assert_eq!(ns.network_grant.as_deref(), Some("{}"));
        assert_eq!(ns.content_key.as_deref(), Some("content-key"));
        let auth = loaded.auth.as_ref().unwrap();
        assert_eq!(auth.access_token, "access-token");
        assert_eq!(auth.refresh_token.as_deref(), Some("refresh-token"));
        assert_eq!(
            loaded
                .relay_auth
                .get("https://relay.example.com")
                .map(String::as_str),
            Some("relay-secret")
        );
    }

    /// The state dir must hold exactly `state.enc`: no sidecar, no temp file.
    fn assert_single_sealed_file(paths: &StatePaths) {
        let names: Vec<String> = std::fs::read_dir(paths.root())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["state.enc".to_string()]);
    }

    fn roundtrip(tier: SealTier) {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let secrets = full_secrets();
        assert_eq!(seal_secrets(&paths, &secrets, tier).unwrap(), tier);
        assert_single_sealed_file(&paths);

        let raw = std::fs::read(paths.secrets_file()).unwrap();
        assert_eq!(&raw[..4], ENVELOPE_MAGIC);
        let text = String::from_utf8_lossy(&raw);
        for needle in ["deadbeef", "access-token", "relay-secret", "signing-key"] {
            assert!(
                !text.contains(needle),
                "plaintext payload leaked into state.enc"
            );
        }

        let (loaded, loaded_tier) = load_secrets(&paths).unwrap();
        assert_eq!(loaded_tier, tier);
        assert_same_secrets(&loaded, &secrets);
    }

    #[test]
    fn roundtrip_plaintext_tier() {
        roundtrip(SealTier::Plaintext);
    }

    #[test]
    fn roundtrip_derived_tier() {
        roundtrip(SealTier::Derived);
    }

    #[test]
    fn roundtrip_keystore_tier() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [7u8; 32] });
        with_sealer(sealer, || roundtrip(SealTier::Keystore));
    }

    #[test]
    fn save_secrets_honors_plaintext_policy() {
        let (_tmp, paths) = test_paths();
        let secrets = full_secrets();
        let policy = SealPolicy {
            allow_encrypt: false,
        };
        assert_eq!(
            save_secrets(&SAVED_STATE.lock(), &paths, &secrets, policy).unwrap(),
            SealTier::Plaintext
        );
        assert_single_sealed_file(&paths);
        let (loaded, _) = load_secrets(&paths).unwrap();
        assert_same_secrets(&loaded, &secrets);
    }

    #[test]
    fn every_flipped_byte_is_rejected() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        let original = std::fs::read(paths.secrets_file()).unwrap();
        for i in 0..original.len() {
            let mut tampered = original.clone();
            tampered[i] ^= 0x01;
            std::fs::write(paths.secrets_file(), &tampered).unwrap();
            assert!(
                load_secrets(&paths).is_err(),
                "flipping byte {i} must not open"
            );
        }
    }

    #[test]
    fn every_truncation_is_rejected() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        let original = std::fs::read(paths.secrets_file()).unwrap();
        for len in 0..original.len() {
            std::fs::write(paths.secrets_file(), &original[..len]).unwrap();
            assert!(
                load_secrets(&paths).is_err(),
                "truncation to {len} bytes must not open"
            );
        }
    }

    #[test]
    fn header_swap_between_files_is_rejected() {
        // Splice the header of one sealed file onto another file's ciphertext,
        // mimicking a torn update across the two halves.
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        let first = std::fs::read(paths.secrets_file()).unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        let second = std::fs::read(paths.secrets_file()).unwrap();

        let first_env = parse_envelope(&first).unwrap();
        let second_env = parse_envelope(&second).unwrap();
        let mut spliced = first_env.aad.to_vec();
        spliced.extend_from_slice(second_env.nonce);
        spliced.extend_from_slice(second_env.ciphertext);
        std::fs::write(paths.secrets_file(), &spliced).unwrap();
        assert!(load_secrets(&paths).is_err());
    }

    #[test]
    fn unknown_envelope_version_is_rejected() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        let mut raw = std::fs::read(paths.secrets_file()).unwrap();
        raw[ENVELOPE_MAGIC.len()] = ENVELOPE_VERSION + 1;
        std::fs::write(paths.secrets_file(), &raw).unwrap();
        let err = load_secrets(&paths).err().unwrap().to_string();
        assert!(err.contains("unsupported state.enc version"), "{err}");
        assert!(err.contains("reset or re-enroll"), "{err}");
    }

    #[test]
    fn oversized_header_length_is_rejected() {
        let mut raw = ENVELOPE_MAGIC.to_vec();
        raw.push(ENVELOPE_VERSION);
        raw.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = parse_envelope(&raw).err().unwrap().to_string();
        assert!(err.contains("header too large"), "{err}");
    }

    #[test]
    fn foreign_file_is_rejected() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        std::fs::write(paths.secrets_file(), [0u8; 64]).unwrap();
        let err = load_secrets(&paths).err().unwrap().to_string();
        assert!(err.contains("not a recognized sealed state file"), "{err}");
    }

    #[test]
    fn clear_secrets_removes_sealed_file() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        seal_secrets(&paths, &full_secrets(), SealTier::Plaintext).unwrap();
        clear_secrets(&paths).unwrap();
        assert!(!secrets_exist(&paths));
    }

    #[test]
    fn agent_secrets_zeroize_wipes_every_field() {
        let mut secrets = full_secrets();
        secrets.zeroize();
        assert_eq!(secrets.identity_seed, [0u8; 32]);
        assert!(secrets.networks.is_empty());
        assert!(secrets.auth.is_none());
        assert!(secrets.relay_auth.is_empty());
    }

    #[test]
    fn network_secrets_zeroize_wipes_every_field() {
        let mut ns = full_secrets()
            .networks
            .remove(&Uuid::from_u128(42))
            .unwrap();
        ns.zeroize();
        assert!(ns.join_secret.is_empty());
        assert!(ns.doc_ticket.is_none());
        assert!(ns.coordinator_signing_key.is_none());
        assert!(ns.network_grant.is_none());
        assert!(ns.content_key.is_none());
    }

    #[test]
    fn cli_auth_tokens_zeroize_wipes_tokens() {
        let mut auth = full_secrets().auth.take().unwrap();
        auth.zeroize();
        assert!(auth.access_token.is_empty());
        assert!(auth.refresh_token.is_none());
        assert!(auth.management_url.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn sealed_file_replaces_symlink_without_following_it() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let victim = paths.root().join("victim");
        std::fs::write(&victim, b"do not overwrite").unwrap();
        symlink(&victim, paths.secrets_file()).unwrap();

        seal_secrets(&paths, &sample_secrets(), SealTier::Plaintext).unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"do not overwrite");
        let metadata = std::fs::symlink_metadata(paths.secrets_file()).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.mode() & 0o777, 0o600);
    }

    #[test]
    fn derived_wrap_roundtrip() {
        let salt = random_salt();
        let key = derived::derive_wrap_key(&salt).unwrap();
        let dek: [u8; 32] = rand::random();
        let wrapped = wrap_dek(&key, &dek).unwrap();
        let out = unwrap_dek(&key, &wrapped).unwrap();
        assert_eq!(*out, dek);
    }

    #[test]
    fn derived_wrap_remains_decryptable_after_simulated_reboot() {
        let machine_id_before_reboot = derived::StableMachineId::new("stable-machine-id");
        let salt = random_salt();
        let key_before =
            derived::derive_wrap_key_for_machine(&machine_id_before_reboot, &salt).unwrap();
        let dek: [u8; 32] = rand::random();
        let wrapped = wrap_dek(&key_before, &dek).unwrap();

        let machine_id_after_reboot = machine_id_before_reboot.clone();
        let key_after =
            derived::derive_wrap_key_for_machine(&machine_id_after_reboot, &salt).unwrap();
        let unwrapped = unwrap_dek(&key_after, &wrapped).unwrap();

        assert_eq!(*unwrapped, dek);
    }

    pub(super) static SEALER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct MemorySealer {
        key: [u8; 32],
    }

    impl PlatformSealer for MemorySealer {
        fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            wrap_dek(&self.key, plaintext)
                .map_err(|e| SealError::new(SealErrorKind::OperationFailed, e.to_string()))
        }

        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
            if wrapped.len() < NONCE_LEN + TAG_LEN {
                return Err(SealError::new(
                    SealErrorKind::CiphertextInvalid,
                    "wrapped DEK too short",
                ));
            }
            unwrap_dek(&self.key, wrapped)
                .map(|dek| dek.to_vec())
                .map_err(|_| SealError::new(SealErrorKind::DecryptFailed, "unwrap DEK failed"))
        }
    }

    struct FailSealer(SealError);

    impl PlatformSealer for FailSealer {
        fn wrap(&self, _plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            Err(self.0.clone())
        }

        fn unwrap(&self, _wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
            Err(self.0.clone())
        }
    }

    fn sample_secrets() -> AgentSecrets {
        AgentSecrets::from_identity(&AgentIdentity::generate())
    }

    fn with_sealer<T>(sealer: std::sync::Arc<dyn PlatformSealer>, body: impl FnOnce() -> T) -> T {
        let _guard = SEALER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_platform_sealer(sealer);
        let result = body();
        clear_platform_sealer();
        result
    }

    fn seal_kind(err: anyhow::Error) -> SealErrorKind {
        err.downcast_ref::<SealError>()
            .unwrap_or_else(|| panic!("expected SealError, got {err:#}"))
            .kind
    }

    #[test]
    fn keystore_check_needs_a_working_sealer() {
        let _guard = SEALER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_platform_sealer();
        let err = check_tier(SealTier::Keystore).unwrap_err();
        assert_eq!(seal_kind(err), SealErrorKind::NotInstalled);
        drop(_guard);

        let sealer = std::sync::Arc::new(MemorySealer { key: [9u8; 32] });
        with_sealer(sealer, || check_tier(SealTier::Keystore).unwrap());
        check_tier(SealTier::Plaintext).unwrap();
        // This host has a machine id, so the Derived probe succeeds.
        check_tier(SealTier::Derived).unwrap();
    }

    #[test]
    fn keystore_seal_open_roundtrip_and_restart() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [9u8; 32] });
        with_sealer(sealer, || {
            let (_tmp, paths) = test_paths();
            let secrets = sample_secrets();
            let tier = seal_secrets(&paths, &secrets, SealTier::Keystore).unwrap();
            assert_eq!(tier, SealTier::Keystore);
            let (loaded, loaded_tier) = load_secrets(&paths).unwrap();
            assert_eq!(loaded_tier, SealTier::Keystore);
            assert_eq!(loaded.identity_seed, secrets.identity_seed);
            let (again, _) = load_secrets(&paths).unwrap();
            assert_eq!(again.identity_seed, secrets.identity_seed);
        });
    }

    #[test]
    fn keystore_wrong_key_fails_open() {
        let a = std::sync::Arc::new(MemorySealer { key: [1u8; 32] });
        let (_tmp, paths) = test_paths();
        let secrets = sample_secrets();
        with_sealer(a, || {
            seal_secrets(&paths, &secrets, SealTier::Keystore).unwrap();
        });
        let b = std::sync::Arc::new(MemorySealer { key: [2u8; 32] });
        with_sealer(b, || match load_secrets(&paths) {
            Ok(_) => panic!("wrong key must not open secrets"),
            Err(err) => assert_eq!(seal_kind(err), SealErrorKind::DecryptFailed),
        });
    }

    #[test]
    fn keystore_corrupt_wrapped_dek_fails() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [3u8; 32] });
        with_sealer(sealer, || {
            let (_tmp, paths) = test_paths();
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
            let raw = std::fs::read(paths.secrets_file()).unwrap();
            let envelope = parse_envelope(&raw).unwrap();
            let SealHeader::Keystore { wrapped_dek_hex } = &envelope.header else {
                panic!("expected keystore header");
            };
            let mut wrapped = hex::decode(wrapped_dek_hex).unwrap();
            *wrapped.last_mut().unwrap() ^= 0xff;
            let header = SealHeader::Keystore {
                wrapped_dek_hex: hex::encode(wrapped),
            };
            let mut tampered = envelope_prefix(&header).unwrap();
            tampered.extend_from_slice(envelope.nonce);
            tampered.extend_from_slice(envelope.ciphertext);
            std::fs::write(paths.secrets_file(), tampered).unwrap();
            match load_secrets(&paths) {
                Ok(_) => panic!("corrupt wrapped DEK must not open"),
                Err(err) => assert_eq!(seal_kind(err), SealErrorKind::DecryptFailed),
            }
        });
    }

    #[test]
    fn keystore_missing_sealer_fails_structurally() {
        let _guard = SEALER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_platform_sealer();
        let (_tmp, paths) = test_paths();
        let err = seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap_err();
        assert_eq!(seal_kind(err), SealErrorKind::NotInstalled);
        assert!(!paths.secrets_file().exists());
    }

    #[test]
    fn keystore_platform_failure_on_open() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [4u8; 32] });
        let (_tmp, paths) = test_paths();
        with_sealer(sealer, || {
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
        });
        let fail = std::sync::Arc::new(FailSealer(SealError::new(
            SealErrorKind::KeyInvalidated,
            "wrapping key invalidated",
        )));
        with_sealer(fail, || {
            match load_secrets(&paths) {
                Ok(_) => panic!("invalidated key must not open"),
                Err(err) => assert_eq!(seal_kind(err), SealErrorKind::KeyInvalidated),
            }
            assert!(paths.secrets_file().is_file());
        });
    }

    #[test]
    fn keystore_inaccessible_on_startup_leaves_file() {
        let sealer = std::sync::Arc::new(MemorySealer { key: [5u8; 32] });
        let (_tmp, paths) = test_paths();
        with_sealer(sealer, || {
            seal_secrets(&paths, &sample_secrets(), SealTier::Keystore).unwrap();
        });
        let fail = std::sync::Arc::new(FailSealer(SealError::new(
            SealErrorKind::KeyUnavailable,
            "wrapping key missing",
        )));
        with_sealer(fail, || match load_secrets(&paths) {
            Ok(_) => panic!("missing wrapping key must not open"),
            Err(err) => assert_eq!(seal_kind(err), SealErrorKind::KeyUnavailable),
        });
        assert_single_sealed_file(&paths);
    }

    #[test]
    fn mobile_does_not_open_derived_state() {
        let err = mobile_refuses_derived_tier(SealTier::Derived).unwrap_err();
        assert_eq!(err.kind, SealErrorKind::Unsupported);
        assert!(mobile_refuses_derived_tier(SealTier::Keystore).is_ok());
    }

    #[test]
    fn re_persisting_preserves_plaintext_tier() {
        let (_tmp, paths) = test_paths();
        let secrets = full_secrets();
        let plaintext = SealPolicy {
            allow_encrypt: false,
        };
        assert_eq!(
            save_secrets(&SAVED_STATE.lock(), &paths, &secrets, plaintext).unwrap(),
            SealTier::Plaintext
        );

        // Re-persisting under the default policy keeps Plaintext.
        let default = SealPolicy {
            allow_encrypt: true,
        };
        assert_eq!(
            save_secrets(&SAVED_STATE.lock(), &paths, &secrets, default).unwrap(),
            SealTier::Plaintext
        );
        let (_, tier) = load_secrets(&paths).unwrap();
        assert_eq!(tier, SealTier::Plaintext);

        // store_auth / clear_auth / store_relay_auth / clear_relay_auth also keep Plaintext.
        store_auth(&paths, secrets.auth.clone().unwrap()).unwrap();
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Plaintext);

        clear_auth(&paths).unwrap();
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Plaintext);

        store_relay_auth(&paths, "https://r.example.com", "tok").unwrap();
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Plaintext);

        clear_relay_auth(&paths).unwrap();
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Plaintext);
    }

    #[test]
    fn re_persisting_preserves_sealed_tier() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let secrets = full_secrets();

        // Derived stays Derived even if the platform best_tier() differs.
        assert_eq!(
            seal_secrets(&paths, &secrets, SealTier::Derived).unwrap(),
            SealTier::Derived
        );
        let default = SealPolicy {
            allow_encrypt: true,
        };
        assert_eq!(
            save_secrets(&SAVED_STATE.lock(), &paths, &secrets, default).unwrap(),
            SealTier::Derived
        );
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Derived);

        // Keystore stays Keystore across re-persists.
        let sealer = std::sync::Arc::new(MemorySealer { key: [9u8; 32] });
        with_sealer(sealer, || {
            let (_tmp2, paths2) = test_paths();
            paths2.ensure().unwrap();
            assert_eq!(
                seal_secrets(&paths2, &secrets, SealTier::Keystore).unwrap(),
                SealTier::Keystore
            );
            assert_eq!(
                save_secrets(&SAVED_STATE.lock(), &paths2, &secrets, default).unwrap(),
                SealTier::Keystore
            );
            assert_eq!(load_secrets(&paths2).unwrap().1, SealTier::Keystore);
        });
    }

    #[test]
    fn explicit_no_encrypt_overrides_existing_sealed_tier() {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let secrets = full_secrets();
        assert_eq!(
            seal_secrets(&paths, &secrets, SealTier::Derived).unwrap(),
            SealTier::Derived
        );

        let plaintext = SealPolicy {
            allow_encrypt: false,
        };
        assert_eq!(
            save_secrets(&SAVED_STATE.lock(), &paths, &secrets, plaintext).unwrap(),
            SealTier::Plaintext
        );
        assert_eq!(load_secrets(&paths).unwrap().1, SealTier::Plaintext);
    }

    #[test]
    fn legacy_keychain_header_deserializes_without_account() {
        let header: SealHeader = serde_json::from_str(r#"{"tier":"keychain"}"#).unwrap();
        match header {
            SealHeader::Keychain { account } => assert_eq!(account, None),
            _ => panic!("expected keychain header"),
        }

        let scoped: SealHeader =
            serde_json::from_str(r#"{"tier":"keychain","account":"state-dek-0123"}"#).unwrap();
        match scoped {
            SealHeader::Keychain { account } => {
                assert_eq!(account.as_deref(), Some("state-dek-0123"))
            }
            _ => panic!("expected keychain header"),
        }
    }

    /// State that is sealed with a key in the Keychain, in a directory that
    /// can be moved away.
    fn sealed_with_keychain() -> (TempDir, StatePaths, AgentSecrets) {
        let dir = TempDir::new().unwrap();
        let paths = StatePaths::from_dir(dir.path().join("state"));
        paths.ensure().unwrap();
        let secrets = full_secrets();
        seal_secrets(&paths, &secrets, SealTier::Keychain).unwrap();
        (dir, paths, secrets)
    }

    fn keys_in_keychain(paths: &StatePaths) -> usize {
        let prefix = platform::keychain_account(paths.root());
        stand_in_keychain::accounts(&prefix).len()
    }

    #[test]
    fn what_was_saved_still_opens_when_a_later_save_fails() {
        let (dir, paths, secrets) = sealed_with_keychain();
        let (state, aside) = (paths.root().to_path_buf(), dir.path().join("aside"));
        let (from, to) = (state.clone(), aside.clone());
        stand_in_keychain::once_stored(move || std::fs::rename(from, to).unwrap());

        seal_secrets(&paths, &sample_secrets(), SealTier::Keychain).unwrap_err();

        std::fs::rename(aside, state).unwrap();
        let (loaded, _) = load_secrets(&paths).unwrap();
        assert_same_secrets(&loaded, &secrets);
        assert_eq!(keys_in_keychain(&paths), 1);
    }

    /// As on macOS, where the temporary directory is behind a link.
    #[cfg(unix)]
    #[test]
    fn a_save_that_fails_behind_a_link_leaves_no_key() {
        let (dir, state, secrets) = sealed_with_keychain();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(state.root(), &link).unwrap();
        let paths = StatePaths::from_dir(link);
        let (state, aside) = (state.root().to_path_buf(), dir.path().join("aside"));
        let (from, to) = (state.clone(), aside.clone());
        stand_in_keychain::once_stored(move || std::fs::rename(from, to).unwrap());

        seal_secrets(&paths, &sample_secrets(), SealTier::Keychain).unwrap_err();

        std::fs::rename(aside, state).unwrap();
        assert_same_secrets(&load_secrets(&paths).unwrap().0, &secrets);
        assert_eq!(keys_in_keychain(&paths), 1);
    }

    #[test]
    fn what_was_saved_still_opens_when_a_later_save_is_cut_short() {
        let (_dir, paths, secrets) = sealed_with_keychain();
        stand_in_keychain::once_stored(|| panic!("the process ends here"));

        let cut_short = std::panic::AssertUnwindSafe(|| {
            seal_secrets(&paths, &sample_secrets(), SealTier::Keychain)
        });
        assert!(std::panic::catch_unwind(cut_short).is_err());

        let (loaded, _) = load_secrets(&paths).unwrap();
        assert_same_secrets(&loaded, &secrets);
    }

    /// Two processes do not share a lock.
    #[test]
    fn two_overlapping_saves_leave_one_that_opens() {
        let (_dir, paths, secrets) = sealed_with_keychain();
        let other = paths.clone();
        stand_in_keychain::once_stored(move || {
            seal_secrets(&other, &sample_secrets(), SealTier::Keychain).unwrap();
        });

        seal_secrets(&paths, &secrets, SealTier::Keychain).unwrap();

        let (loaded, _) = load_secrets(&paths).unwrap();
        assert_same_secrets(&loaded, &secrets);
    }

    /// Seals with the one key that a state directory used to have, or with the
    /// one that all of them shared if `account` is `None`.
    fn seal_with_shared_key(paths: &StatePaths, secrets: &AgentSecrets, account: Option<String>) {
        let dek: [u8; 32] = rand::random();
        let stored_as = account.as_deref();
        let stored_as = stored_as.unwrap_or(platform::LEGACY_KEYCHAIN_ACCOUNT);
        platform::store_dek_keychain(stored_as, &dek).unwrap();
        let mut blob = envelope_prefix(&SealHeader::Keychain { account }).unwrap();
        let payload = serde_json::to_vec(&SensitivePayloadRef {
            version: PAYLOAD_VERSION,
            identity_seed_hex: &hex::encode(secrets.identity_seed),
            networks: &secrets.networks,
            auth: secrets.auth.as_ref(),
            relay_auth: &secrets.relay_auth,
        })
        .unwrap();
        let payload = Payload {
            msg: &payload,
            aad: &blob,
        };
        let nonce = Nonce::generate();
        let cipher = Aes256Gcm::new_from_slice(&dek).unwrap();
        let ciphertext = cipher.encrypt(&nonce, payload).unwrap();
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        std::fs::write(paths.secrets_file(), blob).unwrap();
    }

    #[test]
    fn state_sealed_with_a_shared_key_opens_and_is_saved_again() {
        for names_account in [true, false] {
            let (_tmp, paths) = test_paths();
            paths.ensure().unwrap();
            let secrets = full_secrets();
            let account = names_account.then(|| platform::keychain_account(paths.root()));
            seal_with_shared_key(&paths, &secrets, account);

            for _ in 0..2 {
                let (loaded, tier) = load_secrets(&paths).unwrap();
                assert_eq!(tier, SealTier::Keychain);
                assert_same_secrets(&loaded, &secrets);
                seal_secrets(&paths, &loaded, tier).unwrap();
            }
            assert_eq!(keys_in_keychain(&paths), 1);
        }
        // Another state directory may still need it.
        platform::load_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT).unwrap();
    }

    #[test]
    fn a_key_that_nothing_needs_any_more_leaves_the_keychain() {
        let (_dir, paths, secrets) = sealed_with_keychain();
        seal_secrets(&paths, &secrets, SealTier::Plaintext).unwrap();
        assert_eq!(keys_in_keychain(&paths), 0);

        seal_secrets(&paths, &secrets, SealTier::Keychain).unwrap();
        clear_secrets(&paths).unwrap();
        assert_eq!(keys_in_keychain(&paths), 0);
    }

    type Writer = Box<dyn FnOnce(&StatePaths) + Send>;

    /// Has another writer save while the first one does, unless that one keeps
    /// others out.
    struct Interrupted {
        sealer: MemorySealer,
        paths: StatePaths,
        other: parking_lot::Mutex<Option<Writer>>,
    }

    impl Interrupted {
        fn run_other(&self) {
            let other = self.other.lock().take();
            if let Some(other) = other {
                other(&self.paths);
            }
        }
    }

    impl PlatformSealer for Interrupted {
        fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            if !SAVED_STATE.is_locked() {
                self.run_other();
            }
            self.sealer.wrap(plaintext)
        }

        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
            self.sealer.unwrap(wrapped)
        }
    }

    /// What is saved once both are done, in whichever order they had to go.
    fn save_during(
        writer: impl FnOnce(&StatePaths),
        other: impl FnOnce(&StatePaths) + Send + 'static,
    ) -> AgentSecrets {
        let (_tmp, paths) = test_paths();
        paths.ensure().unwrap();
        let interrupted = std::sync::Arc::new(Interrupted {
            sealer: MemorySealer { key: [6u8; 32] },
            paths: paths.clone(),
            other: parking_lot::Mutex::new(None),
        });
        with_sealer(interrupted.clone(), || {
            seal_secrets(&paths, &full_secrets(), SealTier::Keystore).unwrap();
            *interrupted.other.lock() = Some(Box::new(other));
            writer(&paths);
            interrupted.run_other();
            load_secrets(&paths).unwrap().0
        })
    }

    fn login(access_token: &str) -> CliAuthTokens {
        let mut tokens = full_secrets().auth.take().unwrap();
        tokens.access_token = access_token.into();
        tokens
    }

    #[test]
    fn a_login_and_a_relay_token_do_not_undo_each_other() {
        const OTHER: &str = "https://other.example.com";
        let store_token = |paths: &StatePaths| store_relay_auth(paths, OTHER, "other").unwrap();

        let logged_in = save_during(
            |paths| store_auth(paths, login("new")).unwrap(),
            store_token,
        );
        let access_token = &logged_in.auth.as_ref().unwrap().access_token;
        assert_eq!(access_token, "new");
        assert_eq!(logged_in.relay_auth.len(), 2);

        let logged_out = save_during(|paths| clear_auth(paths).unwrap(), store_token);
        assert!(logged_out.auth.is_none());
        assert_eq!(logged_out.relay_auth.len(), 2);

        let third = "https://third.example.com";
        let both = save_during(
            |paths| store_relay_auth(paths, third, "third").unwrap(),
            store_token,
        );
        assert_eq!(both.relay_auth.len(), 3);

        let cleared = save_during(
            |paths| clear_relay_auth(paths).unwrap(),
            |paths| store_auth(paths, login("new")).unwrap(),
        );
        assert!(cleared.relay_auth.is_empty());
        assert_eq!(cleared.auth.as_ref().unwrap().access_token, "new");

        let new_network = |paths: &StatePaths| {
            let identity = AgentIdentity::generate();
            let networks = Vec::new();
            let state = crate::state::PersistedState::Direct { networks };
            let policy = SealPolicy::from_env_and_flag(false);
            persist_agent(paths, &identity, state, policy).unwrap();
        };
        assert_eq!(save_during(new_network, store_token).relay_auth.len(), 2);
    }

    /// Another state directory with the same `state.enc`, as a backup has it.
    fn copy_of(paths: &StatePaths) -> (TempDir, StatePaths) {
        let (dir, copy) = test_paths();
        std::fs::copy(paths.secrets_file(), copy.secrets_file()).unwrap();
        (dir, copy)
    }

    #[test]
    fn a_save_in_a_copied_state_directory_leaves_the_original_readable() {
        let (_dir, original, secrets) = sealed_with_keychain();
        let (_tmp, copy) = copy_of(&original);

        for _ in 0..2 {
            let (loaded, tier) = load_secrets(&copy).unwrap();
            assert_same_secrets(&loaded, &secrets);
            seal_secrets(&copy, &loaded, tier).unwrap();
        }

        let (loaded, _) = load_secrets(&original).unwrap();
        assert_same_secrets(&loaded, &secrets);
        assert_eq!(keys_in_keychain(&original), 1);
        assert_eq!(keys_in_keychain(&copy), 1);
    }

    #[test]
    fn a_reset_deletes_only_the_key_of_its_own_directory() {
        let (_dir, original, _) = sealed_with_keychain();
        let (_tmp, copy) = copy_of(&original);
        clear_secrets(&copy).unwrap();
        load_secrets(&original).unwrap();

        clear_secrets(&original).unwrap();
        assert_eq!(keys_in_keychain(&original), 0);

        let (_tmp, paths) = test_paths();
        seal_with_shared_key(&paths, &full_secrets(), None);
        clear_secrets(&paths).unwrap();
        platform::load_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT).unwrap();
    }
}
