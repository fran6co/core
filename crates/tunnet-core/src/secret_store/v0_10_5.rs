//! Reads the state of v0.10.5, which kept the seal of `state.enc` in a second
//! file. The first save writes the present format, so this is only read.
//!
//! v0.10.0 to v0.10.4 wrote the same. To drop it, delete this module and what
//! calls it.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;
use tunnet_common::persistence::{atomic_write, atomic_write_private, sync_directory};

use super::{
    ENVELOPE_MAGIC, Envelope, NONCE_LEN, SealError, SealHeader, SealTier, TAG_LEN, platform, step,
};
use crate::state::StatePaths;

const SECRETS: &str = "state.enc";
const META: &str = "state.enc.meta";
const NETWORKS: &str = "state.json";
const META_VERSION: u32 = 2;

const WHAT_TO_DO: &str = "state.enc is not a recognized sealed state file. If v0.10.5 wrote it, \
    state.enc.meta is missing or damaged, or the two are from different saves or another machine. \
    Nothing was changed. Put both back from the same backup of this machine, or start over with \
    `tunnet reset`";

const KEY_NOT_GIVEN: &str = "the state of v0.10.5 cannot be opened. Its key is in the Keychain, \
    which may give it only to the program that stored it. Nothing was changed, and v0.10.5 can \
    still open it";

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
    std::fs::read(paths.secrets_file()).is_ok_and(|state_enc| wrote(&state_enc))
}

/// Hands the parts of `state_enc` to `open`.
pub(super) fn open<T>(
    paths: &StatePaths,
    state_enc: &[u8],
    open: impl FnOnce(Envelope<'_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let meta = Meta::read(paths).context(WHAT_TO_DO)?;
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
        if error.is::<SealError>() {
            // The Keystore says itself what is wrong, and may work later.
            return error;
        }
        error.context(if is_in_keychain {
            KEY_NOT_GIVEN
        } else {
            WHAT_TO_DO
        })
    })
}

/// How to seal what v0.10.5 sealed. A key in the Keychain is not kept there for
/// its own sake: root has no Keychain that a later version could read.
pub(super) fn tier_to_keep(paths: &StatePaths) -> Option<SealTier> {
    let meta = is_in_use(paths).then(|| Meta::read(paths).ok())??;
    (meta.tier != SealTier::Keychain).then_some(meta.tier)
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
    std::fs::create_dir_all(&kept)?;
    for name in [META, NETWORKS, SECRETS] {
        copy(paths.root(), &kept, name, atomic_write_private)?;
    }
    Ok(())
}

/// Puts back what v0.10.5 needs, before its programs. What this version has saved
/// is lost. Can be repeated if it was cut short.
pub fn restore_state_of_v0_10_5(paths: &StatePaths) -> anyhow::Result<()> {
    let kept = paths.update_previous_dir();
    if !kept.join(SECRETS).exists() {
        return Ok(());
    }
    if !kept.join(NETWORKS).exists() && paths.state_file().exists() {
        std::fs::remove_file(paths.state_file())?;
    }
    copy(&kept, paths.root(), META, atomic_write_private)?;
    copy(&kept, paths.root(), NETWORKS, atomic_write)?;
    copy(&kept, paths.root(), SECRETS, atomic_write_private)?;
    Ok(())
}

/// Copies a file that may be missing.
fn copy(
    from: &Path,
    to: &Path,
    name: &str,
    write: fn(PathBuf, Vec<u8>) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let [from, target]: [PathBuf; 2] = [from, to].map(|dir| dir.join(name));
    if !from.exists() {
        return Ok(());
    }
    step()?;
    let content = std::fs::read(&from)?;
    write(target, content).with_context(|| format!("copy {}", from.display()))?;
    sync_directory(to)?;
    Ok(())
}
