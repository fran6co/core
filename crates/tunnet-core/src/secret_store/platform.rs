//! Platform-specific DEK wrapping: Windows DPAPI, Linux TPM 2.0 (`/dev/tpmrm0`), macOS Keychain.

use super::SealTier;

/// Prefer the strongest available local seal.
pub fn best_tier() -> SealTier {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        SealTier::Keystore
    }
    #[cfg(windows)]
    {
        SealTier::Tpm // DPAPI; uses TPM when available for system keys
    }
    #[cfg(target_os = "macos")]
    {
        // Root has no keychain the CLI and daemon share: `sudo` keeps the
        // caller's login keychain, and a System keychain item is readable
        // only by the binary that wrote it, so any upgrade loses it. Root's
        // state files are already root-only, so derive as on Linux.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            SealTier::Derived
        } else {
            SealTier::Keychain
        }
    }
    #[cfg(target_os = "linux")]
    {
        if super::linux_tpm::is_available() {
            SealTier::Tpm
        } else {
            SealTier::Derived
        }
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        SealTier::Derived
    }
}

#[cfg(windows)]
pub fn wrap_dek_tpm(dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    windows_dpapi::protect(dek)
}

#[cfg(all(target_os = "linux", not(test)))]
pub fn wrap_dek_tpm(dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    super::linux_tpm::wrap_dek(dek)
}

#[cfg(not(any(windows, target_os = "linux", test)))]
pub fn wrap_dek_tpm(_dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("TPM/DPAPI seal not available on this platform")
}

#[cfg(windows)]
pub fn unwrap_dek_tpm(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    let plain = zeroize::Zeroizing::new(windows_dpapi::unprotect(wrapped)?);
    if plain.len() != 32 {
        anyhow::bail!("DPAPI unwrapped DEK wrong length");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&plain);
    Ok(out)
}

#[cfg(all(target_os = "linux", not(test)))]
pub fn unwrap_dek_tpm(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    super::linux_tpm::unwrap_dek(wrapped)
}

#[cfg(not(any(windows, target_os = "linux", test)))]
pub fn unwrap_dek_tpm(_wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    anyhow::bail!("TPM/DPAPI seal not available on this platform")
}

/// Stands in for the TPM. Tests on Windows use DPAPI, which every machine has.
#[cfg(all(test, not(windows)))]
pub fn wrap_dek_tpm(dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(dek.iter().map(|byte| byte ^ 0xa5).collect())
}

#[cfg(all(test, not(windows)))]
pub fn unwrap_dek_tpm(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    Ok(wrap_dek_tpm(wrapped)?.as_slice().try_into()?)
}

pub const LEGACY_KEYCHAIN_ACCOUNT: &str = "state-dek";

/// Keychain account name scoped to a state directory. It held the one DEK of
/// that directory, and starts the name of every [`new_keychain_account`].
pub fn keychain_account(state_dir: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(b"tunnet-keychain-account-v1:");
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    format!("state-dek-{}", hex::encode(&digest[..16]))
}

/// An account that no DEK is stored under yet, for the state directory with this
/// [`keychain_account`].
pub fn new_keychain_account(own_account: &str) -> String {
    let unique: [u8; 8] = rand::random();
    format!("{own_account}-{}", hex::encode(unique))
}

#[cfg(test)]
pub use stand_in_keychain::{delete_dek_keychain, load_dek_keychain, store_dek_keychain};

#[cfg(all(target_os = "macos", not(test)))]
pub fn store_dek_keychain(account: &str, dek: &[u8]) -> anyhow::Result<()> {
    macos_keychain::store(account, dek)
}

#[cfg(not(any(target_os = "macos", test)))]
pub fn store_dek_keychain(_account: &str, _dek: &[u8]) -> anyhow::Result<()> {
    anyhow::bail!("Keychain not available on this platform")
}

#[cfg(all(target_os = "macos", not(test)))]
pub fn load_dek_keychain(account: &str) -> anyhow::Result<[u8; 32]> {
    macos_keychain::load(account)
}

#[cfg(not(any(target_os = "macos", test)))]
pub fn load_dek_keychain(_account: &str) -> anyhow::Result<[u8; 32]> {
    anyhow::bail!("Keychain not available on this platform")
}

#[cfg(all(target_os = "macos", not(test)))]
pub fn delete_dek_keychain(account: &str) -> anyhow::Result<()> {
    macos_keychain::delete(account)
}

#[cfg(not(any(target_os = "macos", test)))]
pub fn delete_dek_keychain(_account: &str) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(windows)]
mod windows_dpapi {
    use anyhow::Context;
    use std::ptr;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CryptProtectData, CryptUnprotectData,
    };
    use windows::core::PCWSTR;

    pub fn protect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let inn = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // LOCAL_MACHINE so the service (SYSTEM) and elevated agent can unwrap.
        unsafe {
            CryptProtectData(
                &inn,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_LOCAL_MACHINE,
                &mut out,
            )
        }
        .context("CryptProtectData failed")?;
        let slice = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) };
        let v = slice.to_vec();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
        }
        Ok(v)
    }

    pub fn unprotect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let inn = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        unsafe {
            CryptUnprotectData(
                &inn,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_LOCAL_MACHINE,
                &mut out,
            )
        }
        .context("CryptUnprotectData failed")?;
        // SAFETY: on success the OS owns `out.cbData` bytes at `out.pbData` until LocalFree.
        let slice = unsafe { std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize) };
        let v = slice.to_vec();
        zeroize::Zeroize::zeroize(slice);
        unsafe {
            let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
        }
        Ok(v)
    }
}

#[cfg(all(target_os = "macos", not(test)))]
mod macos_keychain {
    use anyhow::Context;
    use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    const SERVICE: &str = "com.tunnet.agent";

    /// Makes the Keychain refuse instead of asking a person, as long as this is
    /// held. Nobody sees what it asks root, so with `sudo` that waits for ever.
    fn ask_nobody_as_root() -> anyhow::Result<Option<KeychainUserInteractionLock>> {
        // SAFETY: geteuid has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        let lock = is_root.then(SecKeychain::disable_user_interaction);
        lock.transpose().context("Keychain without interaction")
    }

    pub fn store(account: &str, dek: &[u8]) -> anyhow::Result<()> {
        let _nobody = ask_nobody_as_root()?;
        let _ = delete_generic_password(SERVICE, account);
        set_generic_password(SERVICE, account, dek).context("Keychain set_generic_password")?;
        Ok(())
    }

    pub fn load(account: &str) -> anyhow::Result<[u8; 32]> {
        let _nobody = ask_nobody_as_root()?;
        let data = zeroize::Zeroizing::new(
            get_generic_password(SERVICE, account).context("Keychain get_generic_password")?,
        );
        if data.len() != 32 {
            anyhow::bail!("Keychain DEK wrong length");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&data);
        Ok(out)
    }

    pub fn delete(account: &str) -> anyhow::Result<()> {
        let _nobody = ask_nobody_as_root()?;
        let _ = delete_generic_password(SERVICE, account);
        Ok(())
    }
}

/// Stands in for the Keychain on every platform. No test reaches the real one.
#[cfg(test)]
pub(super) mod stand_in_keychain {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use anyhow::Context;
    use parking_lot::Mutex;

    static KEYS: Mutex<BTreeMap<String, [u8; 32]>> = Mutex::new(BTreeMap::new());

    thread_local! {
        static ON_STORED: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Runs `event` as soon as this thread has stored its next key.
    pub fn once_stored(event: impl FnOnce() + 'static) {
        ON_STORED.set(Some(Box::new(event)));
    }

    /// The accounts whose name starts with `prefix`.
    pub fn accounts(prefix: &str) -> Vec<String> {
        let keys = KEYS.lock();
        let accounts = keys.keys().filter(|account| account.starts_with(prefix));
        accounts.cloned().collect()
    }

    pub fn store_dek_keychain(account: &str, dek: &[u8]) -> anyhow::Result<()> {
        KEYS.lock().insert(account.into(), dek.try_into()?);
        if let Some(event) = ON_STORED.take() {
            event();
        }
        Ok(())
    }

    pub fn load_dek_keychain(account: &str) -> anyhow::Result<[u8; 32]> {
        KEYS.lock().get(account).copied().context("no such key")
    }

    pub fn delete_dek_keychain(account: &str) -> anyhow::Result<()> {
        KEYS.lock().remove(account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_account_differs_across_state_dirs_and_is_stable() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        let acct_a1 = keychain_account(dir_a.path());
        let acct_a2 = keychain_account(dir_a.path());
        let acct_b = keychain_account(dir_b.path());

        assert_eq!(acct_a1, acct_a2);
        assert_ne!(acct_a1, acct_b);
        assert_ne!(acct_a1, LEGACY_KEYCHAIN_ACCOUNT);
        assert!(acct_a1.starts_with("state-dek-"));
    }
}
