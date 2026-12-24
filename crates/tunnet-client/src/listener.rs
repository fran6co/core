//! Who listens at the other end of a connection. Nothing looks at it yet.

#![allow(dead_code)]

use std::io;

/// Whom this client acts for.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    #[cfg(unix)]
    pub(crate) uid: u32,
    /// A binary SID.
    #[cfg(windows)]
    pub(crate) account: Vec<u8>,
    #[cfg(windows)]
    pub(crate) logon_session: u32,
}

#[cfg(unix)]
impl Caller {
    pub(crate) fn current() -> io::Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        Ok(Self { uid })
    }
}

#[cfg(unix)]
pub(crate) fn may_listen(_listener: u32, _caller: u32) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(windows)]
impl Caller {
    pub(crate) fn current() -> io::Result<Self> {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenSessionId, TokenUser,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = HANDLE::default();
        // Aligned for `TOKEN_USER`, and larger than one with the longest SID.
        let mut user = [0_u64; 32];
        let mut logon_session = 0_u32;
        let mut written = 0;
        // SAFETY: the token is open until the end, each buffer has the length
        // given with it, and the SID lies in `user`.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
            let read = GetTokenInformation(
                token,
                TokenUser,
                Some(user.as_mut_ptr().cast()),
                size_of_val(&user) as u32,
                &mut written,
            )
            .and_then(|()| {
                GetTokenInformation(
                    token,
                    TokenSessionId,
                    Some((&raw mut logon_session).cast()),
                    size_of::<u32>() as u32,
                    &mut written,
                )
            });
            CloseHandle(token)?;
            read?;
            let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let account = std::slice::from_raw_parts(sid.0.cast(), GetLengthSid(sid) as usize);
            Ok(Self {
                account: account.to_vec(),
                logon_session,
            })
        }
    }
}

/// `S-1-5-18`
#[cfg(any(windows, test))]
pub(crate) const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// `S-1-5-32-544`
#[cfg(any(windows, test))]
pub(crate) const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
#[cfg(any(windows, test))]
pub(crate) fn may_serve(_server: (&[u8], u32), _caller: (&[u8], u32)) -> anyhow::Result<()> {
    Ok(())
}
