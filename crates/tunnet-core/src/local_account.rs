//! Resolve local OS account names for `[local_api] admin_users`.

/// A resolved local OS account, comparable against a connecting peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAccount {
    #[cfg(unix)]
    Uid(u32),
    /// Binary SID.
    #[cfg(windows)]
    Sid(Vec<u8>),
}

/// Resolve `name` to a local account.
///
/// Unix: a username from the passwd database, or a numeric UID when no user
/// has that name. Windows: an account name (`user` or `DOMAIN\user`), resolved
/// to its SID.
pub fn resolve(name: &str) -> Option<LocalAccount> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    resolve_os(name)
}

/// True when `name` names an account on this machine.
pub fn exists(name: &str) -> bool {
    resolve(name).is_some()
}

#[cfg(unix)]
fn resolve_os(name: &str) -> Option<LocalAccount> {
    uid_for_name(name)
        .or_else(|| name.parse::<u32>().ok())
        .map(LocalAccount::Uid)
}

#[cfg(unix)]
fn uid_for_name(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = vec![0u8; 1024];
    loop {
        // SAFETY: passwd is plain C data; all-zero is a valid initial value.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the duration of the call and
        // `buf.len()` is the true size of `buf`.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return Some(pwd.pw_uid);
    }
}

#[cfg(windows)]
fn resolve_os(name: &str) -> Option<LocalAccount> {
    use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
    use windows::core::{PCWSTR, PWSTR};

    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let account = PCWSTR(wide.as_ptr());
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use = SID_NAME_USE::default();
    // SAFETY: size query; null buffers with zero lengths are allowed.
    let _ = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            account,
            None,
            &mut sid_len,
            None,
            &mut domain_len,
            &mut sid_use,
        )
    };
    if sid_len == 0 {
        return None;
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: buffers are sized from the query above.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            account,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut sid_use,
        )
    }
    .ok()?;
    sid.truncate(sid_len as usize);
    Some(LocalAccount::Sid(sid))
}

#[cfg(not(any(unix, windows)))]
fn resolve_os(_name: &str) -> Option<LocalAccount> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn resolves_root_and_numeric_uid() {
        assert_eq!(resolve("root"), Some(LocalAccount::Uid(0)));
        assert_eq!(resolve(" root "), Some(LocalAccount::Uid(0)));
        assert_eq!(resolve("4242"), Some(LocalAccount::Uid(4242)));
    }

    #[test]
    fn unknown_or_empty_names_do_not_resolve() {
        assert_eq!(resolve(""), None);
        assert_eq!(resolve("   "), None);
        assert!(!exists("tunnet-no-such-user-0b5e"));
    }
}
