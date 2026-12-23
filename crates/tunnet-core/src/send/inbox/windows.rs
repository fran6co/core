//! The default inbox of a privileged daemon on Windows.
//!
//! `%ProgramData%` lets every account add directories below it, so the inbox
//! gets an access list of its own, and one that is already there is not trusted
//! for its name.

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

use super::InboxError;

/// Owned by Administrators. SYSTEM and Administrators have full access and
/// Users may read, here and below; nothing is inherited from above.
const INBOX_SECURITY: PCWSTR = w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)");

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

/// Creates the inbox if it is missing and returns it.
pub(super) fn prepare_default(inbox: &Path) -> Result<PathBuf, InboxError> {
    if !inbox.is_absolute() {
        return Err(InboxError::Relative(inbox.to_path_buf()));
    }
    // Whoever owns the state directory can replace the inbox in it.
    if let Some(state_dir) = inbox.parent() {
        open_owned_by_administrators(state_dir)?;
    }
    let security = DirectorySecurity::parse(INBOX_SECURITY).map_err(InboxError::io(inbox))?;
    security.create(inbox).map_err(InboxError::io(inbox))?;
    let dir = open_owned_by_administrators(inbox)?;
    security.apply_to(&dir).map_err(InboxError::io(inbox))?;
    Ok(inbox.to_path_buf())
}

/// Creates `dir` for its owner and administrators only. Succeeds if something
/// already has that name.
pub(in crate::send) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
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
    use super::*;

    /// Runs only where the tests are elevated.
    #[test]
    fn the_default_inbox_is_created_and_accepted_again() {
        if !process_is_elevated().unwrap() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        DirectorySecurity::parse(INBOX_SECURITY)
            .unwrap()
            .create(&state_dir)
            .unwrap();
        let inbox = state_dir.join("inbox");

        prepare_default(&inbox).unwrap();
        std::fs::write(inbox.join("photo.jpg"), "pixels").unwrap();
        prepare_default(&inbox).unwrap();

        let saved = std::fs::read_to_string(inbox.join("photo.jpg")).unwrap();
        assert_eq!(saved, "pixels");
    }
}
