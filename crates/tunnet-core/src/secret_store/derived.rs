//! Machine-bound wrapping keys for persistent state.

#[cfg(any(target_os = "macos", windows))]
use anyhow::Context;
#[cfg(not(target_os = "macos"))]
use anyhow::bail;
use hkdf::Hkdf;
use sha2::Sha256;

const INFO: &[u8] = b"tunnet-state-enc-v1";

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
#[derive(Clone)]
pub(super) struct StableMachineId(String);

impl StableMachineId {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        allow(dead_code)
    )]
    pub(super) fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

pub fn derive_wrap_key(salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    #[cfg(test)]
    if let Some(id) = STAND_IN_MACHINE_ID.get() {
        anyhow::ensure!(!id.is_empty(), "no machine-id found");
        return derive_wrap_key_for_machine(&StableMachineId::new(id), salt);
    }
    derive_wrap_key_for_machine(&read_machine_id()?, salt)
}

#[cfg(test)]
thread_local! {
    /// Makes this thread run on another machine. The empty one has no id.
    pub(super) static STAND_IN_MACHINE_ID: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
pub(super) fn derive_wrap_key_for_machine(
    machine_id: &StableMachineId,
    salt: &[u8],
) -> anyhow::Result<[u8; 32]> {
    hkdf(machine_id.0.as_bytes(), salt)
}

fn hkdf(ikm: &[u8], salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    // `None` requests RFC 5869's HashLen zero-byte default salt.
    let salt = (!salt.is_empty()).then_some(salt);
    let hkdf = Hkdf::<Sha256>::new(salt, ikm);
    let mut key = [0u8; 32];
    hkdf.expand(INFO, &mut key)
        .map_err(|_| anyhow::anyhow!("derived key length is invalid"))?;
    Ok(key)
}

fn read_machine_id() -> anyhow::Result<StableMachineId> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                let t = s.trim();
                if !t.is_empty() {
                    return Ok(StableMachineId::new(t));
                }
            }
        }
        bail!("no machine-id found");
    }
    #[cfg(target_os = "macos")]
    {
        // Absolute path: this runs as root, so PATH must not pick the binary.
        let out = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .context("ioreg")?;
        anyhow::ensure!(out.status.success(), "ioreg failed: {}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        let uuid = parse_ioreg_platform_uuid(&text).context("IOPlatformUUID not found")?;
        Ok(StableMachineId::new(uuid))
    }
    #[cfg(windows)]
    {
        let out =
            std::process::Command::new(tunnet_common::windows_security::system_program("reg.exe"))
                .args([
                    "query",
                    r"HKLM\SOFTWARE\Microsoft\Cryptography",
                    "/v",
                    "MachineGuid",
                ])
                .output()
                .context("reg query MachineGuid")?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains("MachineGuid") {
                let parts: Vec<_> = line.split_whitespace().collect();
                if let Some(guid) = parts.last() {
                    return Ok(StableMachineId::new(*guid));
                }
            }
        }
        bail!("MachineGuid not found");
    }
    // A constant would make the wrapping key public, so refuse instead.
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        bail!(
            "derived sealing needs a stable machine id, which this platform does not provide; \
             set TUNNET_NO_ENCRYPT_STATE=1 to store state unencrypted"
        );
    }
}

/// Extracts the value of the `"IOPlatformUUID" = "<uuid>"` line from
/// `ioreg -rd1 -c IOPlatformExpertDevice` output.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_ioreg_platform_uuid(text: &str) -> Option<&str> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() != "\"IOPlatformUUID\"" {
            return None;
        }
        let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
        (!value.is_empty()).then_some(value)
    })
}

#[cfg(test)]
mod tests {
    use super::parse_ioreg_platform_uuid;

    const IOREG_SAMPLE: &str = r##"+-o J474sAP  <class IOPlatformExpertDevice, id 0x100000259, registered, matched, active, busy 0 (333797 ms), retain 39>
    {
      "IOPolledInterface" = "AppleARMWatchdogTimerHibernateHandler is not serializable"
      "#address-cells" = <02000000>
      "manufacturer" = <"Apple Inc.">
      "compatible" = <"J474sAP","Mac14,12","AppleARM">
      "IOPlatformSerialNumber" = "C02XXXXXXXXX"
      "model" = <"Mac14,12">
      "IOConsoleSecurityInterest" = "IOCommand is not serializable"
      "IOPlatformUUID" = "564D1A2B-3C4D-5E6F-7A8B-9C0D1E2F3A4B"
    }
"##;

    #[test]
    fn parses_platform_uuid_from_ioreg() {
        assert_eq!(
            parse_ioreg_platform_uuid(IOREG_SAMPLE),
            Some("564D1A2B-3C4D-5E6F-7A8B-9C0D1E2F3A4B")
        );
    }

    #[test]
    fn rejects_missing_or_empty_platform_uuid() {
        assert_eq!(parse_ioreg_platform_uuid(""), None);
        assert_eq!(
            parse_ioreg_platform_uuid(r#"      "IOPlatformSerialNumber" = "C02XXXXXXXXX""#),
            None
        );
        assert_eq!(
            parse_ioreg_platform_uuid(r#"      "IOPlatformUUID" = """#),
            None
        );
    }
}
