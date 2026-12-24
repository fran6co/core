//! Platform-specific DEK wrapping: Windows DPAPI, Linux TPM 2.0 (`/dev/tpmrm0`), macOS Keychain.

use super::SealTier;
use anyhow::bail;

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

#[cfg(target_os = "linux")]
pub fn wrap_dek_tpm(dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    super::linux_tpm::wrap_dek(dek)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn wrap_dek_tpm(_dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    bail!("TPM/DPAPI seal not available on this platform")
}

#[cfg(windows)]
pub fn unwrap_dek_tpm(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    let plain = zeroize::Zeroizing::new(windows_dpapi::unprotect(wrapped)?);
    if plain.len() != 32 {
        bail!("DPAPI unwrapped DEK wrong length");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&plain);
    Ok(out)
}

#[cfg(target_os = "linux")]
pub fn unwrap_dek_tpm(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    super::linux_tpm::unwrap_dek(wrapped)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn unwrap_dek_tpm(_wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    bail!("TPM/DPAPI seal not available on this platform")
}

pub const LEGACY_KEYCHAIN_ACCOUNT: &str = "state-dek";

/// Deterministic Keychain account name scoped to a state directory so
/// multiple state directories for the same user do not overwrite each
/// other's DEK.
pub fn keychain_account(state_dir: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(b"tunnet-keychain-account-v1:");
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    format!("state-dek-{}", hex::encode(&digest[..16]))
}

#[cfg(target_os = "macos")]
pub fn store_dek_keychain(account: &str, dek: &[u8]) -> anyhow::Result<()> {
    macos_keychain::store(account, dek)
}

#[cfg(not(target_os = "macos"))]
pub fn store_dek_keychain(_account: &str, _dek: &[u8]) -> anyhow::Result<()> {
    bail!("Keychain not available on this platform")
}

#[cfg(target_os = "macos")]
pub fn load_dek_keychain(account: &str) -> anyhow::Result<[u8; 32]> {
    macos_keychain::load(account)
}

#[cfg(not(target_os = "macos"))]
pub fn load_dek_keychain(_account: &str) -> anyhow::Result<[u8; 32]> {
    bail!("Keychain not available on this platform")
}

#[cfg(target_os = "macos")]
pub fn delete_dek_keychain(account: &str) -> anyhow::Result<()> {
    macos_keychain::delete(account)
}

#[cfg(not(target_os = "macos"))]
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

#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::*;
    use anyhow::Context;
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    const SERVICE: &str = "com.tunnet.agent";

    pub fn store(account: &str, dek: &[u8]) -> anyhow::Result<()> {
        let _ = delete_generic_password(SERVICE, account);
        set_generic_password(SERVICE, account, dek).context("Keychain set_generic_password")?;
        Ok(())
    }

    pub fn load(account: &str) -> anyhow::Result<[u8; 32]> {
        let data = zeroize::Zeroizing::new(
            get_generic_password(SERVICE, account).context("Keychain get_generic_password")?,
        );
        if data.len() != 32 {
            bail!("Keychain DEK wrong length");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&data);
        Ok(out)
    }

    pub fn delete(account: &str) -> anyhow::Result<()> {
        let _ = delete_generic_password(SERVICE, account);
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
