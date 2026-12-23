//! The directories a privileged daemon makes for itself on Windows.
//!
//! `%ProgramData%` lets every account add directories below it, so each gets an
//! access list of its own, and one that is already there is not trusted for its
//! name.

use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SetKernelObjectSecurity, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{Owned, PCWSTR, w};

use super::{InboxError, Readers};

/// Owned by Administrators. SYSTEM and Administrators have full access and
/// Users may read, here and below; nothing is inherited from above.
const INBOX_SECURITY: PCWSTR = w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)");

/// Like [`INBOX_SECURITY`], but closed to Users.
const UPLOADS_SECURITY: PCWSTR = w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");

/// Full access for the owner, SYSTEM and Administrators, here and below;
/// nothing is inherited from above.
const PRIVATE_SECURITY: PCWSTR = w!("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");

pub(super) fn process_is_elevated() -> windows::core::Result<bool> {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0;
    // SAFETY: `token` receives a handle that `Owned` closes, and the buffer is a
    // TOKEN_ELEVATION of the given size.
    unsafe {
        let mut token = Owned::new(HANDLE::default());
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token)?;
        GetTokenInformation(
            *token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Creates `path`, in the state directory, if it is missing and returns it.
pub(super) fn prepare_default(path: &Path, readers: Readers) -> Result<PathBuf, InboxError> {
    if !path.is_absolute() {
        return Err(InboxError::Relative(path.to_path_buf()));
    }
    // Whoever owns the state directory can replace what is in it.
    if let Some(state_dir) = path.parent() {
        open_owned_by_administrators(state_dir)?;
    }
    let security = match readers {
        Readers::Everyone => INBOX_SECURITY,
        Readers::Administrators => UPLOADS_SECURITY,
    };
    let security = DirectorySecurity::parse(security).map_err(InboxError::io(path))?;
    security.create(path).map_err(InboxError::io(path))?;
    let dir = open_owned_by_administrators(path)?;
    security.apply_to(&dir).map_err(InboxError::io(path))?;
    Ok(path.to_path_buf())
}

/// Creates `dir` for its owner and administrators only. Succeeds if something
/// already has that name.
pub(super) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    DirectorySecurity::parse(PRIVATE_SECURITY)?.create(dir)
}

/// Opens a directory that is not a link and that an administrator owns.
fn open_owned_by_administrators(path: &Path) -> Result<File, InboxError> {
    let dir = OpenOptions::new()
        .access_mode((FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .map_err(InboxError::io(path))?;
    let meta = dir.metadata().map_err(InboxError::io(path))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(InboxError::Link(path.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(InboxError::NotADirectory(path.to_path_buf()));
    }
    if !owned_by_administrators(&dir).map_err(InboxError::io(path))? {
        return Err(InboxError::NotOwnedByAdministrators(path.to_path_buf()));
    }
    Ok(dir)
}

fn owned_by_administrators(dir: &File) -> std::io::Result<bool> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into the descriptor, which `_descriptor` frees
    // after the last use of `owner`.
    unsafe {
        GetSecurityInfo(
            HANDLE(dir.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
        .ok()?;
        let _descriptor = Owned::new(HLOCAL(descriptor.0));
        Ok(IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool())
    }
}

/// Who owns a directory and who may use it.
struct DirectorySecurity(Owned<HLOCAL>);

impl DirectorySecurity {
    /// `sddl` must be NUL-terminated, as the constants above are.
    fn parse(sddl: PCWSTR) -> std::io::Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the string is NUL-terminated; the descriptor is a new
        // allocation that `Owned` frees with LocalFree.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
            Ok(Self(Owned::new(HLOCAL(descriptor.0))))
        }
    }

    /// Creates `dir`. Succeeds if something already has that name.
    fn create(&self, dir: &Path) -> std::io::Result<()> {
        let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        };
        // SAFETY: `path` is NUL-terminated, and it and the descriptor outlive the call.
        match unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) } {
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
            result => Ok(result?),
        }
    }

    /// Replaces the access list of `dir`, which may be one it inherited.
    fn apply_to(&self, dir: &File) -> std::io::Result<()> {
        // SAFETY: the handle is open and the descriptor outlives the call.
        unsafe {
            SetKernelObjectSecurity(
                HANDLE(dir.as_raw_handle()),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                PSECURITY_DESCRIPTOR(self.0.0),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    };
    use windows::Win32::Security::{TOKEN_USER, TokenUser};
    use windows::core::PWSTR;

    use super::*;

    /// A state directory that belongs to Administrators. `None` where the tests
    /// are not elevated, which is a failure in CI.
    fn state_dir() -> Option<(tempfile::TempDir, PathBuf)> {
        if !process_is_elevated().unwrap() {
            assert!(
                std::env::var_os("CI").is_none(),
                "nothing was tested: in CI these tests must run elevated"
            );
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        DirectorySecurity::parse(INBOX_SECURITY)
            .unwrap()
            .create(&state_dir)
            .unwrap();
        Some((tmp, state_dir))
    }

    /// The access list of `path` as SDDL, with its owner.
    fn security_of(path: &Path) -> String {
        let dir = open_owned_by_administrators(path).unwrap();
        let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut sddl = PWSTR::null();
        // SAFETY: both results are new allocations that `Owned` frees with LocalFree.
        unsafe {
            GetSecurityInfo(
                HANDLE(dir.as_raw_handle()),
                SE_FILE_OBJECT,
                parts,
                None,
                None,
                None,
                None,
                Some(&mut descriptor),
            )
            .ok()
            .unwrap();
            let _descriptor = Owned::new(HLOCAL(descriptor.0));
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                parts,
                &mut sddl,
                None,
            )
            .unwrap();
            let _sddl = Owned::new(HLOCAL(sddl.0.cast()));
            sddl.to_string().unwrap()
        }
    }

    /// The SID of the account that runs the tests.
    fn own_sid() -> String {
        let mut user = [0u64; 32];
        let mut returned = 0;
        let mut sid = PWSTR::null();
        // SAFETY: `user` is aligned for a TOKEN_USER, and larger than one with the
        // longest SID; `sid` is a new allocation that `Owned` frees.
        unsafe {
            let mut token = Owned::new(HANDLE::default());
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token).unwrap();
            GetTokenInformation(
                *token,
                TokenUser,
                Some(user.as_mut_ptr().cast()),
                size_of_val(&user) as u32,
                &mut returned,
            )
            .unwrap();
            let user = &*user.as_ptr().cast::<TOKEN_USER>();
            ConvertSidToStringSidW(user.User.Sid, &mut sid).unwrap();
            let _sid = Owned::new(HLOCAL(sid.0.cast()));
            sid.to_string().unwrap()
        }
    }

    #[test]
    fn the_default_inbox_is_created_and_accepted_again() {
        let Some((_tmp, state_dir)) = state_dir() else {
            return;
        };
        let inbox = state_dir.join("inbox");

        prepare_default(&inbox, Readers::Everyone).unwrap();
        std::fs::write(inbox.join("photo.jpg"), "pixels").unwrap();
        prepare_default(&inbox, Readers::Everyone).unwrap();

        let saved = std::fs::read_to_string(inbox.join("photo.jpg")).unwrap();
        assert_eq!(saved, "pixels");
        assert!(security_of(&inbox).contains(";;;BU)"));
    }

    #[test]
    fn users_cannot_open_the_uploads_directory() {
        let Some((_tmp, state_dir)) = state_dir() else {
            return;
        };
        let uploads = state_dir.join("uploads");
        // One that inherited the access list of the state directory.
        std::fs::create_dir(&uploads).unwrap();

        prepare_default(&uploads, Readers::Administrators).unwrap();

        let security = security_of(&uploads);
        assert!(security.contains("D:P"), "{security}");
        assert!(!security.contains(";;;BU)"), "{security}");
    }

    #[test]
    fn an_uploads_directory_that_someone_else_planted_is_refused() {
        let Some((tmp, state_dir)) = state_dir() else {
            return;
        };
        let own_sid = own_sid();
        // SYSTEM would be trusted, so it cannot plant anything.
        assert_ne!(own_sid, "S-1-5-18", "run the tests as an administrator");
        let sddl = format!("O:{own_sid}D:(A;OICI;FA;;;{own_sid})(A;OICI;FA;;;BA)\0");
        let sddl: Vec<u16> = sddl.encode_utf16().collect();
        let planted = state_dir.join("planted");
        DirectorySecurity::parse(PCWSTR(sddl.as_ptr()))
            .unwrap()
            .create(&planted)
            .unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let link = state_dir.join("link");
        std::os::windows::fs::symlink_dir(&elsewhere, &link).unwrap();

        let refused = prepare_default(&planted, Readers::Administrators).unwrap_err();
        assert!(
            matches!(refused, InboxError::NotOwnedByAdministrators(_)),
            "{refused}"
        );
        let refused = prepare_default(&link, Readers::Administrators).unwrap_err();
        assert!(matches!(refused, InboxError::Link(_)), "{refused}");
    }
}
