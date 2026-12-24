//! Reads the state of v0.10.5, which kept the seal of `state.enc` in a second
//! file. The first save writes the present format, so this is only read.
//!
//! v0.10.0 to v0.10.4 wrote the same. To drop it, delete this module and what
//! calls it.

use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context, bail};
use serde::Deserialize;
use tunnet_common::persistence::{atomic_write, create_private_dir_all, sync_directory};

use super::{
    ENVELOPE_MAGIC, Envelope, KeyNotRead, NONCE_LEN, SealError, SealHeader, SealPolicy, SealTier,
    TAG_LEN, load_secrets, platform, save_secrets, step,
};
use crate::state::{DirectState, PersistedState, SAVED_STATE, StatePaths};

const SECRETS: &str = "state.enc";
const META: &str = "state.enc.meta";
const NETWORKS: &str = "state.json";
const META_VERSION: u32 = 2;

const WHAT_TO_DO: &str = "state.enc is not a recognized sealed state file. If v0.10.5 wrote it, \
    state.enc.meta is missing or damaged, or the two are from different saves or another machine. \
    Nothing was changed. Put both back from the same backup of this machine, or start over with \
    `tunnet reset`";

const KEY_NOT_GIVEN: &str = "the state of v0.10.5 cannot be opened. Its key is in the Keychain, \
    which gives it only to the program that stored it. The daemon has that program fetch it when \
    it starts. Nothing was changed. If the daemon does not start either, install v0.10.5 again, \
    which can still open it, and then this version with install.sh, which keeps that program";

/// The content of `state.enc.meta`.
#[derive(Deserialize)]
struct Meta {
    version: u32,
    tier: SealTier,
    salt_hex: Option<String>,
    wrapped_dek_hex: Option<String>,
    dek_hex: Option<String>,
}

impl Meta {
    fn read(paths: &StatePaths) -> anyhow::Result<Self> {
        let path = paths.root().join(META);
        let meta = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_slice(&meta).with_context(|| format!("parse {}", path.display()))
    }

    fn into_header(self) -> anyhow::Result<SealHeader> {
        let wrapped = self.wrapped_dek_hex.context("no wrapped_dek_hex");
        Ok(match self.tier {
            SealTier::Tpm => SealHeader::Tpm {
                wrapped_dek_hex: wrapped?,
            },
            SealTier::Keystore => SealHeader::Keystore {
                wrapped_dek_hex: wrapped?,
            },
            SealTier::Keychain => SealHeader::Keychain {
                account: Some(platform::LEGACY_KEYCHAIN_ACCOUNT.into()),
            },
            SealTier::Derived => SealHeader::Derived {
                salt_hex: self.salt_hex.context("no salt_hex")?,
                wrapped_dek_hex: wrapped?,
            },
            SealTier::Plaintext => SealHeader::Plaintext {
                dek_hex: self.dek_hex.context("no dek_hex")?,
            },
        })
    }
}

/// Whether `state.enc` is not in the present format.
pub(super) fn wrote(state_enc: &[u8]) -> bool {
    !state_enc.starts_with(ENVELOPE_MAGIC)
}

fn is_in_use(paths: &StatePaths) -> bool {
    paths.root().join(META).exists()
        && std::fs::read(paths.secrets_file()).is_ok_and(|state_enc| wrote(&state_enc))
}

/// Hands the parts of `state_enc` to `open`.
pub(super) fn open<T>(
    paths: &StatePaths,
    state_enc: &[u8],
    open: impl FnOnce(Envelope<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let meta = Meta::read(paths).map_err(|error| {
        let cause = error.downcast_ref::<std::io::Error>();
        match cause.is_none_or(|error| error.kind() == ErrorKind::NotFound) {
            true => error.context(WHAT_TO_DO),
            false => error,
        }
    })?;
    if meta.version != META_VERSION {
        bail!("state.enc is not a recognized sealed state file; reset or re-enroll");
    }
    let is_in_keychain = meta.tier == SealTier::Keychain;
    let opened = meta.into_header().and_then(|header| {
        anyhow::ensure!(
            state_enc.len() >= NONCE_LEN + TAG_LEN,
            "state.enc truncated"
        );
        let (nonce, ciphertext) = state_enc.split_at(NONCE_LEN);
        open(Envelope {
            header,
            aad: &[],
            nonce,
            ciphertext,
        })
    });
    opened.map_err(|error| {
        // The files may be fine, so nobody should start over because of these.
        let is_about_the_key = error.is::<KeyNotRead>() || error.is::<SealError>();
        match is_about_the_key {
            true if is_in_keychain => error.context(KEY_NOT_GIVEN),
            true => error,
            false => error.context(WHAT_TO_DO),
        }
    })
}

/// How to seal what v0.10.5 sealed. A key in the Keychain is not kept there for
/// its own sake: root has no Keychain that a later version could read.
pub(super) fn tier_to_keep(paths: &StatePaths) -> Option<SealTier> {
    let meta = is_in_use(paths).then(|| Meta::read(paths).ok())??;
    (meta.tier != SealTier::Keychain).then_some(meta.tier)
}

/// Whether the Keychain gives the key only to the `tunnetd` that stored it.
pub fn is_key_withheld(paths: &StatePaths) -> bool {
    let is_not_given = || load_secrets(paths).is_err_and(|error| error.is::<KeyNotRead>());
    is_in_use(paths) && is_in_keychain(paths) && is_not_given()
}

/// Saves the state of v0.10.5 once if the Keychain gives its key to this program.
/// Returns whether it did.
pub fn save_while_key_is_given(paths: &StatePaths, policy: SealPolicy) -> anyhow::Result<bool> {
    let lock = SAVED_STATE.lock();
    if !is_in_use(paths) || !is_in_keychain(paths) {
        return Ok(false);
    }
    match load_secrets(paths) {
        Err(error) if error.is::<KeyNotRead>() => Ok(false),
        loaded => {
            save_secrets(&lock, paths, &loaded?.0, policy)?;
            Ok(true)
        }
    }
}

fn is_in_keychain(paths: &StatePaths) -> bool {
    Meta::read(paths).is_ok_and(|meta| meta.tier == SealTier::Keychain)
}

/// Whether the secrets are certainly not in the format of v0.10.5, and not only
/// out of reach of this process.
pub fn is_taken_over(paths: &StatePaths) -> bool {
    let has_new_secrets = match std::fs::read(paths.secrets_file()) {
        Ok(state_enc) => !wrote(&state_enc),
        Err(error) => error.kind() == ErrorKind::NotFound,
    };
    has_new_secrets && matches!(paths.root().join(META).try_exists(), Ok(false))
}

/// Copies the secrets, still sealed, and nothing else.
pub fn copy_secrets_of_v0_10_5(paths: &StatePaths, to: &StatePaths) -> anyhow::Result<()> {
    for name in [SECRETS, META] {
        atomic_write(
            to.root().join(name),
            std::fs::read(paths.root().join(name))?,
        )?;
    }
    Ok(())
}

/// Saves the secrets that v0.10.5 has saved again in `copy`, in the present format.
pub fn take_secrets_of_v0_10_5(
    paths: &StatePaths,
    copy: &StatePaths,
    policy: SealPolicy,
) -> anyhow::Result<()> {
    let lock = SAVED_STATE.lock();
    let (secrets, _) = load_secrets(copy)?;
    let state = PersistedState::try_load(paths)?;
    let networks = state
        .as_ref()
        .map_or(&[][..], |state| state.direct_networks());
    let id = secrets.identity().endpoint_id_hex();
    let knows_node = |network: &DirectState| network.self_record.endpoint_id == id;
    anyhow::ensure!(
        networks.is_empty() || networks.iter().any(knows_node),
        "the secrets are those of another node"
    );
    for network in networks {
        if !secrets.networks.contains_key(&network.network_id) {
            // v0.10.5 saves these last, and may have ended before.
            let name = &network.network_name;
            tracing::warn!("v0.10.5 saved no secrets of '{name}', so join it again");
        }
    }
    save_secrets(&lock, paths, &secrets, policy)?;
    Ok(())
}

/// Deletes what the present format does not need. Its key in the Keychain stays:
/// all state directories shared it.
pub(super) fn clean_up(paths: &StatePaths) -> anyhow::Result<()> {
    let meta = paths.root().join(META);
    if meta.exists() {
        step()?;
        std::fs::remove_file(&meta).with_context(|| format!("remove {}", meta.display()))?;
    }
    Ok(())
}

/// Comes before every save. As long as an update may go back to v0.10.5, what
/// that version needs is kept with its programs, and deleted with them.
pub(crate) fn keep_for_going_back(paths: &StatePaths) -> anyhow::Result<()> {
    let kept = paths.update_previous_dir();
    // It is copied last, so the others are there if it is.
    let is_kept = kept.join(SECRETS).exists();
    if !paths.update_pending_file().exists() || is_kept || !is_in_use(paths) {
        return Ok(());
    }
    create_private_dir_all(&kept)?;
    let root = paths.root();
    step()?;
    atomic_write(kept.join(META), std::fs::read(root.join(META))?)?;
    if paths.state_file().exists() {
        step()?;
        atomic_write(kept.join(NETWORKS), std::fs::read(paths.state_file())?)?;
    }
    step()?;
    atomic_write(kept.join(SECRETS), std::fs::read(paths.secrets_file())?)?;
    sync_directory(kept)?;
    Ok(())
}

/// Whether going back needs the state of v0.10.5, kept or still in use.
pub fn has_state_of_v0_10_5(paths: &StatePaths) -> bool {
    is_in_use(paths) || paths.update_previous_dir().join(SECRETS).exists()
}

/// Puts back what v0.10.5 needs, before its programs. What this version has saved
/// is lost. This moves what was kept, so it cannot come back a second time, and
/// a call that was cut short can be repeated.
pub fn restore_state_of_v0_10_5(paths: &StatePaths) -> anyhow::Result<()> {
    let kept = paths.update_previous_dir();
    if kept.join(SECRETS).exists() {
        if !kept.join(NETWORKS).exists() && paths.state_file().exists() {
            step()?;
            std::fs::remove_file(paths.state_file())?;
        }
        move_file(&kept, paths.root(), META)?;
        move_file(&kept, paths.root(), SECRETS)?;
    }
    move_file(&kept, paths.root(), NETWORKS)
}

fn move_file(from: &Path, to: &Path, name: &str) -> anyhow::Result<()> {
    let source = from.join(name);
    if source.exists() {
        step()?;
        std::fs::rename(&source, to.join(name))
            .with_context(|| format!("move {}", source.display()))?;
        sync_directory(to)?;
        sync_directory(from)?;
    }
    Ok(())
}
