//! Pure-Rust TPM 2.0 sealing and unsealing via Linux `/dev/tpmrm0`.
//!
//! Talks directly to the kernel TPM 2.0 resource manager with no C library
//! dependencies, keeping static `musl` and cross-compiled builds self-contained.
//!
//! Each wrap/unwrap derives the standard TCG ECC NIST P-256 Storage Root Key
//! (SRK) in the Owner hierarchy (`TPM_RH_OWNER`) and seals or unseals a
//! `TPM_ALG_KEYEDHASH` data object (`fixedTPM | fixedParent`) holding the
//! 32-byte DEK. No persistent NV or handle state is created on the TPM, and
//! `/dev/tpmrm0` flushes transient handles automatically when closed.

use std::fs::OpenOptions;
use std::io::{Read, Write};

use anyhow::{Context, bail, ensure};
use zeroize::Zeroizing;

const TPM_DEVICE: &str = "/dev/tpmrm0";
const BLOB_MAGIC: &[u8; 4] = b"T2SD";
const BLOB_VERSION: u8 = 1;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_RC_SUCCESS: u32 = 0x0000_0000;
const TPM_RC_YIELDED: u32 = 0x0000_0908;
const TPM_RC_RETRY: u32 = 0x0000_0922;

const MAX_TPM_RETRIES: usize = 5;

const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;

// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt
const SRK_ATTRS: u32 = 0x0003_0472;
// fixedTPM | fixedParent | userWithAuth | noDA
const SEALED_ATTRS: u32 = 0x0000_0452;

const MAX_TPM_RESPONSE: usize = 4096;

/// Returns true when `/dev/tpmrm0` is accessible, TPM sealing is not disabled
/// via `TUNNET_DISABLE_TPM`, and the Owner hierarchy can derive an ECC P-256
/// SRK with empty auth (side-effect-free probe; transient SRK is flushed).
pub fn is_available() -> bool {
    if std::env::var("TUNNET_DISABLE_TPM")
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
    {
        return false;
    }
    let Ok(mut dev) = open_tpm() else {
        return false;
    };
    probe_with_transport(&mut dev)
}

fn probe_with_transport<T: Read + Write>(tpm: &mut T) -> bool {
    match create_primary_srk(tpm) {
        Ok(srk) => {
            let _ = flush_context(tpm, srk);
            true
        }
        Err(_) => false,
    }
}

#[cfg(not(test))]
pub fn wrap_dek(dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut dev = open_tpm()?;
    wrap_dek_with_transport(&mut dev, dek)
}

#[cfg(not(test))]
pub fn unwrap_dek(wrapped: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut dev = open_tpm()?;
    unwrap_dek_with_transport(&mut dev, wrapped)
}

fn open_tpm() -> anyhow::Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(TPM_DEVICE)
        .with_context(|| format!("open {TPM_DEVICE}"))
}

fn wrap_dek_with_transport<T: Read + Write>(tpm: &mut T, dek: &[u8]) -> anyhow::Result<Vec<u8>> {
    ensure!(dek.len() == 32, "DEK must be 32 bytes");
    let srk = create_primary_srk(tpm)?;
    let sealed = create_sealed(tpm, srk, dek);
    let _ = flush_context(tpm, srk);
    let (out_public, out_private) = sealed?;
    encode_blob(&out_public, &out_private)
}

fn unwrap_dek_with_transport<T: Read + Write>(
    tpm: &mut T,
    wrapped: &[u8],
) -> anyhow::Result<[u8; 32]> {
    let (out_public, out_private) = decode_blob(wrapped)?;
    let srk = create_primary_srk(tpm)?;
    let loaded = load_object(tpm, srk, out_public, out_private);
    let unsealed = match loaded {
        Ok(handle) => {
            let res = unseal_object(tpm, handle);
            let _ = flush_context(tpm, handle);
            res
        }
        Err(e) => Err(e),
    };
    let _ = flush_context(tpm, srk);
    let plain = unsealed?;
    ensure!(plain.len() == 32, "TPM unsealed DEK wrong length");
    let mut out = [0u8; 32];
    out.copy_from_slice(&plain);
    Ok(out)
}

fn encode_blob(out_public: &[u8], out_private: &[u8]) -> anyhow::Result<Vec<u8>> {
    let pub_len = u16::try_from(out_public.len()).context("TPM public blob too large")?;
    let priv_len = u16::try_from(out_private.len()).context("TPM private blob too large")?;
    let mut out = Vec::with_capacity(4 + 1 + 2 + out_public.len() + 2 + out_private.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.push(BLOB_VERSION);
    out.extend_from_slice(&pub_len.to_be_bytes());
    out.extend_from_slice(out_public);
    out.extend_from_slice(&priv_len.to_be_bytes());
    out.extend_from_slice(out_private);
    Ok(out)
}

fn decode_blob(blob: &[u8]) -> anyhow::Result<(&[u8], &[u8])> {
    ensure!(blob.len() >= 9, "TPM sealed blob truncated");
    ensure!(&blob[..4] == BLOB_MAGIC, "TPM sealed blob bad magic");
    ensure!(
        blob[4] == BLOB_VERSION,
        "unsupported TPM sealed blob version {}",
        blob[4]
    );
    let pub_len = u16::from_be_bytes([blob[5], blob[6]]) as usize;
    let priv_len_off = 7 + pub_len;
    ensure!(
        blob.len() >= priv_len_off + 2,
        "TPM sealed blob truncated in public area"
    );
    let out_public = &blob[7..priv_len_off];
    let priv_len = u16::from_be_bytes([blob[priv_len_off], blob[priv_len_off + 1]]) as usize;
    let priv_start = priv_len_off + 2;
    ensure!(
        blob.len() == priv_start + priv_len,
        "TPM sealed blob length mismatch"
    );
    let out_private = &blob[priv_start..priv_start + priv_len];
    ensure!(
        !out_public.is_empty() && !out_private.is_empty(),
        "empty TPM sealed blob"
    );
    Ok((out_public, out_private))
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_tpm2b(buf: &mut Vec<u8>, data: &[u8]) -> anyhow::Result<()> {
    let len = u16::try_from(data.len()).context("TPM2B exceeds u16")?;
    push_u16(buf, len);
    buf.extend_from_slice(data);
    Ok(())
}

fn push_empty_pw_auth(buf: &mut Vec<u8>) {
    // authorizationSize = 9: sessionHandle(4) + nonce(2) + attrs(1) + hmac(2)
    push_u32(buf, 9);
    push_u32(buf, TPM_RS_PW);
    push_u16(buf, 0);
    buf.push(0);
    push_u16(buf, 0);
}

fn finish_command(buf: &mut [u8]) -> anyhow::Result<()> {
    let size = u32::try_from(buf.len()).context("TPM command too large")?;
    buf[2..6].copy_from_slice(&size.to_be_bytes());
    Ok(())
}

fn read_with_eintr_retry<T: Read>(tpm: &mut T, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match tpm.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn transmit<T: Read + Write>(
    tpm: &mut T,
    cmd: &[u8],
    op: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    for attempt in 0..=MAX_TPM_RETRIES {
        tpm.write_all(cmd)
            .with_context(|| format!("TPM write ({op})"))?;
        let mut resp = Zeroizing::new(vec![0u8; MAX_TPM_RESPONSE]);
        let n =
            read_with_eintr_retry(tpm, &mut resp).with_context(|| format!("TPM read ({op})"))?;
        ensure!(n >= 10, "TPM short response ({op}): {n} bytes");
        let resp_size = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
        ensure!(
            resp_size >= 10 && resp_size <= n,
            "TPM invalid response size ({op}): declared {resp_size}, read {n}"
        );
        let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
        if rc == TPM_RC_SUCCESS {
            resp.truncate(resp_size);
            return Ok(resp);
        }
        if (rc == TPM_RC_RETRY || rc == TPM_RC_YIELDED) && attempt < MAX_TPM_RETRIES {
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        bail!("TPM {op} failed with response code 0x{rc:08x}");
    }
    bail!("TPM {op} exhausted retries")
}

fn read_tpm2b<'a>(buf: &'a [u8], cursor: &mut usize, field: &str) -> anyhow::Result<&'a [u8]> {
    ensure!(
        *cursor + 2 <= buf.len(),
        "TPM response truncated reading {field} length"
    );
    let len = u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
    *cursor += 2;
    ensure!(
        *cursor + len <= buf.len(),
        "TPM response truncated reading {field} body"
    );
    let out = &buf[*cursor..*cursor + len];
    *cursor += len;
    Ok(out)
}

fn create_primary_srk<T: Read + Write>(tpm: &mut T) -> anyhow::Result<u32> {
    let mut cmd = Vec::with_capacity(128);
    push_u16(&mut cmd, TPM_ST_SESSIONS);
    push_u32(&mut cmd, 0); // size patched by finish_command
    push_u32(&mut cmd, TPM_CC_CREATE_PRIMARY);
    push_u32(&mut cmd, TPM_RH_OWNER);
    push_empty_pw_auth(&mut cmd);

    // inSensitive: empty userAuth + empty data
    push_u16(&mut cmd, 4);
    push_u16(&mut cmd, 0);
    push_u16(&mut cmd, 0);

    // inPublic: TCG ECC NIST P-256 SRK template
    let mut public = Vec::with_capacity(40);
    push_u16(&mut public, TPM_ALG_ECC);
    push_u16(&mut public, TPM_ALG_SHA256);
    push_u32(&mut public, SRK_ATTRS);
    push_u16(&mut public, 0); // authPolicy
    // TPMS_ECC_PARMS: symmetric(AES-128-CFB), scheme(NULL), curve(NIST_P256), kdf(NULL)
    push_u16(&mut public, TPM_ALG_AES);
    push_u16(&mut public, 128);
    push_u16(&mut public, TPM_ALG_CFB);
    push_u16(&mut public, TPM_ALG_NULL);
    push_u16(&mut public, TPM_ECC_NIST_P256);
    push_u16(&mut public, TPM_ALG_NULL);
    // unique: empty ECC point (x, y)
    push_u16(&mut public, 0);
    push_u16(&mut public, 0);
    push_tpm2b(&mut cmd, &public)?;

    // outsideInfo (empty) + creationPCR (count = 0)
    push_u16(&mut cmd, 0);
    push_u32(&mut cmd, 0);

    finish_command(&mut cmd)?;
    let resp = transmit(tpm, &cmd, "CreatePrimary")?;
    ensure!(
        resp.len() >= 14,
        "TPM CreatePrimary response missing handle"
    );
    Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
}

fn create_sealed<T: Read + Write>(
    tpm: &mut T,
    srk_handle: u32,
    dek: &[u8],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut cmd = Zeroizing::new(Vec::with_capacity(128 + dek.len()));
    push_u16(&mut cmd, TPM_ST_SESSIONS);
    push_u32(&mut cmd, 0);
    push_u32(&mut cmd, TPM_CC_CREATE);
    push_u32(&mut cmd, srk_handle);
    push_empty_pw_auth(&mut cmd);

    // inSensitive: empty userAuth + DEK data
    let mut sensitive = Zeroizing::new(Vec::with_capacity(4 + dek.len()));
    push_u16(&mut sensitive, 0); // userAuth
    push_tpm2b(&mut sensitive, dek)?;
    push_tpm2b(&mut cmd, &sensitive)?;

    // inPublic: TPM_ALG_KEYEDHASH sealed data object
    let mut public = Vec::with_capacity(16);
    push_u16(&mut public, TPM_ALG_KEYEDHASH);
    push_u16(&mut public, TPM_ALG_SHA256);
    push_u32(&mut public, SEALED_ATTRS);
    push_u16(&mut public, 0); // authPolicy
    push_u16(&mut public, TPM_ALG_NULL); // scheme = NULL (sealed data)
    push_u16(&mut public, 0); // unique
    push_tpm2b(&mut cmd, &public)?;

    // outsideInfo (empty) + creationPCR (count = 0)
    push_u16(&mut cmd, 0);
    push_u32(&mut cmd, 0);

    finish_command(&mut cmd)?;
    let resp = transmit(tpm, &cmd, "Create")?;
    ensure!(
        resp.len() >= 14,
        "TPM Create response missing parameterSize"
    );
    let mut cursor = 14; // header(10) + parameterSize(4)
    let out_private = read_tpm2b(&resp, &mut cursor, "outPrivate")?.to_vec();
    let out_public = read_tpm2b(&resp, &mut cursor, "outPublic")?.to_vec();
    Ok((out_public, out_private))
}

fn load_object<T: Read + Write>(
    tpm: &mut T,
    srk_handle: u32,
    out_public: &[u8],
    out_private: &[u8],
) -> anyhow::Result<u32> {
    let mut cmd = Vec::with_capacity(32 + out_public.len() + out_private.len());
    push_u16(&mut cmd, TPM_ST_SESSIONS);
    push_u32(&mut cmd, 0);
    push_u32(&mut cmd, TPM_CC_LOAD);
    push_u32(&mut cmd, srk_handle);
    push_empty_pw_auth(&mut cmd);
    push_tpm2b(&mut cmd, out_private)?;
    push_tpm2b(&mut cmd, out_public)?;

    finish_command(&mut cmd)?;
    let resp = transmit(tpm, &cmd, "Load")?;
    ensure!(resp.len() >= 14, "TPM Load response missing handle");
    Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
}

fn unseal_object<T: Read + Write>(tpm: &mut T, handle: u32) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut cmd = Vec::with_capacity(32);
    push_u16(&mut cmd, TPM_ST_SESSIONS);
    push_u32(&mut cmd, 0);
    push_u32(&mut cmd, TPM_CC_UNSEAL);
    push_u32(&mut cmd, handle);
    push_empty_pw_auth(&mut cmd);

    finish_command(&mut cmd)?;
    let resp = transmit(tpm, &cmd, "Unseal")?;
    ensure!(
        resp.len() >= 14,
        "TPM Unseal response missing parameterSize"
    );
    let mut cursor = 14; // header(10) + parameterSize(4)
    let data = read_tpm2b(&resp, &mut cursor, "outData")?;
    Ok(Zeroizing::new(data.to_vec()))
}

fn flush_context<T: Read + Write>(tpm: &mut T, handle: u32) -> anyhow::Result<()> {
    let mut cmd = Vec::with_capacity(14);
    push_u16(&mut cmd, TPM_ST_NO_SESSIONS);
    push_u32(&mut cmd, 14);
    push_u32(&mut cmd, TPM_CC_FLUSH_CONTEXT);
    push_u32(&mut cmd, handle);
    let _ = transmit(tpm, &cmd, "FlushContext")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Minimal in-memory TPM 2.0 simulator for unit-testing wire encoding,
    /// response parsing, handle flushing, and error paths without hardware.
    struct MockTpm {
        next_handle: u32,
        live_handles: HashMap<u32, Vec<u8>>,
        last_response: Vec<u8>,
        fail_cc: Option<(u32, u32)>,
        retry_once_cc: Option<u32>,
    }

    impl MockTpm {
        fn new() -> Self {
            Self {
                next_handle: 0x8000_0001,
                live_handles: HashMap::new(),
                last_response: Vec::new(),
                fail_cc: None,
                retry_once_cc: None,
            }
        }

        fn resp_header(tag: u16, rc: u32, body: &[u8]) -> Vec<u8> {
            let size = (10 + body.len()) as u32;
            let mut out = Vec::with_capacity(size as usize);
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&rc.to_be_bytes());
            out.extend_from_slice(body);
            out
        }
    }

    impl Write for MockTpm {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            assert!(buf.len() >= 10);
            let declared = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
            assert_eq!(declared, buf.len());
            let cc = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);

            if self.retry_once_cc == Some(cc) {
                self.retry_once_cc = None;
                self.last_response = Self::resp_header(TPM_ST_NO_SESSIONS, TPM_RC_RETRY, &[]);
                return Ok(buf.len());
            }

            if let Some((fail_cc, rc)) = self.fail_cc
                && cc == fail_cc
            {
                self.last_response = Self::resp_header(TPM_ST_NO_SESSIONS, rc, &[]);
                return Ok(buf.len());
            }

            match cc {
                TPM_CC_CREATE_PRIMARY => {
                    let h = self.next_handle;
                    self.next_handle += 1;
                    self.live_handles.insert(h, Vec::new());
                    let mut body = Vec::new();
                    body.extend_from_slice(&h.to_be_bytes());
                    body.extend_from_slice(&0u32.to_be_bytes()); // parameterSize
                    self.last_response = Self::resp_header(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body);
                }
                TPM_CC_CREATE => {
                    let parent = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]);
                    assert!(self.live_handles.contains_key(&parent));
                    // Skip header(10) + parent(4) + auth(13) = 27
                    let mut c = 27;
                    let sens = read_tpm2b(buf, &mut c, "inSensitive").unwrap();
                    let mut sc = 0;
                    let _user_auth = read_tpm2b(sens, &mut sc, "userAuth").unwrap();
                    let secret = read_tpm2b(sens, &mut sc, "data").unwrap();
                    // "Encrypt" by XORing with 0xA5 in the mock private blob
                    let priv_blob: Vec<u8> = secret.iter().map(|b| b ^ 0xA5).collect();
                    let pub_blob = b"mock-public".to_vec();

                    let mut params = Vec::new();
                    push_tpm2b(&mut params, &priv_blob).unwrap();
                    push_tpm2b(&mut params, &pub_blob).unwrap();
                    let mut body = Vec::new();
                    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    body.extend_from_slice(&params);
                    self.last_response = Self::resp_header(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body);
                }
                TPM_CC_LOAD => {
                    let parent = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]);
                    assert!(self.live_handles.contains_key(&parent));
                    let mut c = 27;
                    let priv_blob = read_tpm2b(buf, &mut c, "inPrivate").unwrap();
                    let _pub_blob = read_tpm2b(buf, &mut c, "inPublic").unwrap();
                    let secret: Vec<u8> = priv_blob.iter().map(|b| b ^ 0xA5).collect();
                    let h = self.next_handle;
                    self.next_handle += 1;
                    self.live_handles.insert(h, secret);
                    let mut body = Vec::new();
                    body.extend_from_slice(&h.to_be_bytes());
                    self.last_response = Self::resp_header(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body);
                }
                TPM_CC_UNSEAL => {
                    let h = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]);
                    let secret = self.live_handles.get(&h).expect("handle loaded").clone();
                    let mut params = Vec::new();
                    push_tpm2b(&mut params, &secret).unwrap();
                    let mut body = Vec::new();
                    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    body.extend_from_slice(&params);
                    self.last_response = Self::resp_header(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body);
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let h = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]);
                    self.live_handles.remove(&h);
                    self.last_response = Self::resp_header(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &[]);
                }
                other => panic!("unexpected TPM CC 0x{other:08x}"),
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for MockTpm {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.last_response.len().min(buf.len());
            buf[..n].copy_from_slice(&self.last_response[..n]);
            Ok(n)
        }
    }

    #[test]
    fn wrap_unwrap_round_trip_and_flushes_all_handles() {
        let mut tpm = MockTpm::new();
        let dek = [0x42u8; 32];
        let wrapped = wrap_dek_with_transport(&mut tpm, &dek).unwrap();
        assert!(tpm.live_handles.is_empty(), "SRK handle must be flushed");

        let unwrapped = unwrap_dek_with_transport(&mut tpm, &wrapped).unwrap();
        assert_eq!(unwrapped, dek);
        assert!(
            tpm.live_handles.is_empty(),
            "SRK and loaded handles must be flushed"
        );
    }

    #[test]
    fn tpm_error_code_propagates_and_flushes_srk() {
        let mut tpm = MockTpm::new();
        let dek = [0x11u8; 32];
        let wrapped = wrap_dek_with_transport(&mut tpm, &dek).unwrap();

        tpm.fail_cc = Some((TPM_CC_UNSEAL, 0x0000_0100));
        let err = unwrap_dek_with_transport(&mut tpm, &wrapped).unwrap_err();
        assert!(err.to_string().contains("0x00000100"));
        assert!(tpm.live_handles.is_empty());
    }

    #[test]
    fn blob_decode_rejects_corrupt_inputs() {
        assert!(decode_blob(b"short").is_err());
        assert!(decode_blob(b"BAD!\x01\x00\x01a\x00\x01b").is_err());
        assert!(decode_blob(b"T2SD\x02\x00\x01a\x00\x01b").is_err());
        assert!(decode_blob(b"T2SD\x01\x00\x05a\x00\x01b").is_err());
    }

    #[test]
    fn probe_detects_usable_and_unusable_owner_hierarchy() {
        let mut tpm = MockTpm::new();
        assert!(probe_with_transport(&mut tpm));
        assert!(tpm.live_handles.is_empty());

        tpm.fail_cc = Some((TPM_CC_CREATE_PRIMARY, 0x0000_098E)); // TPM_RC_AUTH_FAIL
        assert!(!probe_with_transport(&mut tpm));
    }

    #[test]
    fn transmit_retries_on_tpm_rc_retry() {
        let mut tpm = MockTpm::new();
        tpm.retry_once_cc = Some(TPM_CC_CREATE_PRIMARY);
        let dek = [0x99u8; 32];
        let wrapped = wrap_dek_with_transport(&mut tpm, &dek).unwrap();
        let unwrapped = unwrap_dek_with_transport(&mut tpm, &wrapped).unwrap();
        assert_eq!(unwrapped, dek);
    }
}
