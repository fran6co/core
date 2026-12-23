//! Owners and access lists of files and directories.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SetKernelObjectSecurity, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{Owned, PCWSTR, PWSTR};

/// The SID of the account that Windows services run as by default.
pub const SYSTEM: &str = "S-1-5-18";
/// The SID of the Administrators group.
pub const ADMINISTRATORS: &str = "S-1-5-32-544";

/// Whether this process runs as SYSTEM or an elevated administrator.
pub fn process_is_elevated() -> io::Result<bool> {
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

/// Opens whatever has that name, a link included, to look at it and to replace
/// its access list.
pub fn open_itself(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode((FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
}

/// The SID of the owner.
pub fn owner_of(file: &File) -> io::Result<String> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` points into the descriptor, which `_descriptor` frees
    // after the last use of `owner`.
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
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
        sid_to_string(owner)
    }
}

/// # Safety
///
/// `sid` must point to a valid SID.
pub(crate) unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: `text` receives a NUL-terminated string that `Owned` frees with
    // LocalFree after it was copied.
    unsafe {
        ConvertSidToStringSidW(sid, &mut text)?;
        let _text = Owned::new(HLOCAL(text.0.cast()));
        text.to_string().map_err(io::Error::other)
    }
}

/// Who owns a file or directory and who may use it.
pub struct SecurityDescriptor(Owned<HLOCAL>);

impl SecurityDescriptor {
    /// Reads the security descriptor definition language.
    pub fn parse(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the string is NUL-terminated; the descriptor is a new
        // allocation that `Owned` frees with LocalFree.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?;
            Ok(Self(Owned::new(HLOCAL(descriptor.0))))
        }
    }

    /// Creates the directory `dir`. Returns whether it did: something else may
    /// already have that name.
    pub fn create_dir(&self, dir: &Path) -> io::Result<bool> {
        let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        };
        // SAFETY: `path` is NUL-terminated, and it and the descriptor outlive the call.
        match unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) } {
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(false),
            result => Ok(result.map(|()| true)?),
        }
    }

    /// Replaces the access list of `file`, which may be one it inherited.
    pub fn replace_access_list(&self, file: &File) -> io::Result<()> {
        // SAFETY: the handle is open and the descriptor outlives the call.
        unsafe {
            SetKernelObjectSecurity(
                HANDLE(file.as_raw_handle()),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                PSECURITY_DESCRIPTOR(self.0.0),
            )?;
        }
        Ok(())
    }
}
