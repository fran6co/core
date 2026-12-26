//! Who listens at the other end of a connection.

use std::io;

use crate::transport::ClientStream;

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

    /// Fails unless root or the caller's own account listens on `stream`.
    pub(crate) fn check(&self, stream: &ClientStream) -> anyhow::Result<()> {
        let ClientStream::Unix(stream) = stream;
        may_listen(stream.peer_cred()?.uid(), self.uid)
    }
}

/// What Linux shows for every account that has no number in this container.
#[cfg(unix)]
const UNKNOWN_UID: u32 = 65534;

#[cfg(unix)]
pub(crate) fn may_listen(listener: u32, caller: u32) -> anyhow::Result<()> {
    if listener == 0 {
        return Ok(());
    }
    // Two of them need not be the same account, even if the caller is one.
    anyhow::ensure!(
        cfg!(not(any(target_os = "linux", target_os = "android"))) || listener != UNKNOWN_UID,
        "the account that listens there cannot be told from others, as from inside a container"
    );
    if caller == 0 {
        anyhow::bail!("uid {listener} listens there, and not root");
    }
    anyhow::ensure!(
        listener == caller,
        "uid {listener} listens there, neither root nor you (uid {caller})"
    );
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

    /// Fails unless SYSTEM, the administrators or the caller's own account own
    /// the pipe, and one of them can have opened this end of it.
    pub(crate) fn check(&self, stream: &ClientStream) -> anyhow::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows::Win32::Security::{
            GetLengthSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        };
        use windows::Win32::System::Pipes::GetNamedPipeServerSessionId;

        let ClientStream::Windows(pipe) = stream;
        let pipe = HANDLE(pipe.as_raw_handle());
        let mut owner = PSID::default();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut logon_session = 0;
        // SAFETY: the pipe is open, and `owner` points into `descriptor`, which
        // is freed after its last use.
        let owner = unsafe {
            GetNamedPipeServerSessionId(pipe, &mut logon_session)?;
            GetSecurityInfo(
                pipe,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                Some(&mut descriptor),
            )
            .ok()?;
            let sid = std::slice::from_raw_parts(owner.0.cast(), GetLengthSid(owner) as usize);
            let sid = sid.to_vec();
            LocalFree(Some(HLOCAL(descriptor.0)));
            sid
        };
        may_serve((&owner, logon_session), (&self.account, self.logon_session))
    }
}

/// `S-1-5-18`
#[cfg(any(windows, test))]
pub(crate) const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// `S-1-5-32-544`
#[cfg(any(windows, test))]
pub(crate) const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
/// Where Windows runs its services, and where nobody logs on.
#[cfg(any(windows, test))]
const SERVICES: u32 = 0;

/// Each side is a SID, that of the owner for a pipe, and a logon session.
///
/// The owner alone proves too little: the daemon's pipe lets every account that
/// is logged on add an end of its own, and the pipe keeps its owner.
#[cfg(any(windows, test))]
pub(crate) fn may_serve(server: (&[u8], u32), caller: (&[u8], u32)) -> anyhow::Result<()> {
    let (owner, session) = server;
    anyhow::ensure!(
        owner == SYSTEM || owner == ADMINISTRATORS || owner == caller.0,
        "the pipe belongs to neither SYSTEM, the administrators nor you"
    );
    anyhow::ensure!(
        session == SERVICES || session == caller.1,
        "the program that listens there runs in the logon session of someone else"
    );
    Ok(())
}
