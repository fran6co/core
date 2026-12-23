//! Owners and access lists of files and directories.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, HLOCAL,
};
use windows::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupGetMembers,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetAce,
    GetTokenInformation, LUID_AND_ATTRIBUTES, LookupAccountSidW, LookupPrivilegeValueW,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
    SECURITY_ATTRIBUTES, SID_NAME_USE, SetKernelObjectSecurity, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ACCESS_RIGHTS, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, FileRenameInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    READ_CONTROL, ReOpenFile, SetFileInformationByHandle, VOLUME_NAME_NT, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{Error, Owned, PCWSTR, PWSTR};

use crate::state_dir::{
    ADMINISTRATORS, Administrators, Entry, Grant, Kind, Readers, access, read_grant, sddl,
};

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

/// Lets this process find libraries that it loads by name only in System32, and
/// not next to its program. Programs call this first. For the libraries that
/// they are linked with it is too late, so their build scripts say the same to
/// the linker.
pub fn load_system_libraries_only() -> io::Result<()> {
    // SAFETY: no preconditions.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }?;
    Ok(())
}

/// The path of a program that comes with Windows, relative to System32. By its
/// name alone, one that lies next to the running program would come first.
pub fn system_program(relative: &str) -> PathBuf {
    let mut path = [0; 260];
    // SAFETY: the buffer has the length that the call is told.
    let length = unsafe { GetSystemDirectoryW(Some(&mut path)) } as usize;
    assert!((1..path.len()).contains(&length), "Windows has no System32");
    PathBuf::from(OsString::from_wide(&path[..length])).join(relative)
}

/// The path of Windows PowerShell.
pub fn powershell() -> PathBuf {
    system_program(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Makes a directory that only administrators can use. Fails if something has
/// that name, because anyone may have made it.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    let wanted = access(Readers::Administrators, Kind::Directory);
    if SecurityDescriptor::parse(&sddl(&wanted))?.create_dir(dir)? {
        Ok(())
    } else {
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

/// Opens whatever has that name, a link included, to look at it and to use its
/// security descriptor. This works while others use it.
pub fn open_itself(path: &Path, access: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    OpenOptions::new()
        .access_mode((FILE_READ_ATTRIBUTES | READ_CONTROL | access).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
}

/// Who owns an open file or directory and who may use it.
pub fn look_at(file: &File) -> io::Result<Entry> {
    let meta = file.metadata()?;
    let kind = if meta.is_symlink() {
        Kind::Link
    } else if meta.is_dir() {
        Kind::Directory
    } else {
        Kind::File {
            names: information(file)?.nNumberOfLinks,
        }
    };
    let mut owner = PSID::default();
    let mut access_list: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `owner` and `access_list` point into the descriptor, which
    // `_descriptor` frees after their last use.
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut access_list),
            None,
            Some(&mut descriptor),
        )
        .ok()?;
        let _descriptor = Owned::new(HLOCAL(descriptor.0));
        Ok(Entry {
            kind,
            owner: sid_to_string(owner)?,
            grants: grants(access_list)?,
        })
    }
}

/// What an access list allows. Denials are left out, so that this never claims
/// less than what is allowed.
///
/// # Safety
///
/// `access_list` must be null or point to a valid access list.
unsafe fn grants(access_list: *const ACL) -> io::Result<Option<Vec<Grant>>> {
    if access_list.is_null() {
        return Ok(None);
    }
    let mut grants = Vec::new();
    // SAFETY: the index is below the number of entries. All types of entries
    // start with a header, and `read_grant` asks for the rights and the SID only
    // of those that go on with them.
    unsafe {
        for index in 0..u32::from((*access_list).AceCount) {
            let mut entry = std::ptr::null_mut();
            GetAce(access_list, index, &mut entry)?;
            let header = *entry.cast::<ACE_HEADER>();
            let allowed = entry.cast::<ACCESS_ALLOWED_ACE>();
            grants.extend(read_grant(header.AceType, header.AceFlags, || {
                let sid = PSID((&raw mut (*allowed).SidStart).cast());
                Ok(((*allowed).Mask, sid_to_string(sid)?))
            })?);
        }
    }
    Ok(Some(grants))
}

/// Where an open file or directory really is, whatever path led to it.
pub fn real_path(file: &File) -> io::Result<PathBuf> {
    let mut path = vec![0; 1024];
    loop {
        // SAFETY: the handle is open.
        let length = unsafe {
            GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut path, VOLUME_NAME_NT)
        } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < path.len() {
            return Ok(OsString::from_wide(&path[..length]).into());
        }
        path.resize(length + 1, 0);
    }
}

/// What tells an open file or directory from every other one, now or later.
pub fn identity(file: &File) -> io::Result<String> {
    let info = information(file)?;
    Ok(format!(
        "{:08x}-{:08x}{:08x}",
        info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
    ))
}

fn information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }?;
    Ok(info)
}

/// Renames an open file, whatever path led to it, to an absolute path on the same
/// disk. Needs `DELETE`. Fails if something has that name.
pub fn rename_open(file: &File, to: &Path) -> io::Result<()> {
    let to: Vec<u16> = to.as_os_str().encode_wide().collect();
    let name_at = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = name_at + size_of_val(to.as_slice()) + size_of::<u16>();
    // Zeros mean: do not replace, no other directory, and a NUL after the name.
    let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the buffer is aligned for the structure and has room for it and the
    // name, which it ends with.
    unsafe {
        (*info).FileNameLength = size_of_val(to.as_slice()) as u32;
        std::ptr::copy_nonoverlapping(
            to.as_ptr(),
            info.cast::<u8>().add(name_at).cast::<u16>(),
            to.len(),
        );
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileRenameInfo,
            info.cast(),
            size as u32,
        )?;
    }
    Ok(())
}

/// Deletes an open file, whatever path led to it, once it is closed. Needs
/// `DELETE`.
pub fn delete_open(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is open and the structure has the given size.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )?;
    }
    Ok(())
}

/// Lets everyone read an open file, and only administrators change it.
pub fn let_everyone_read(file: &File) -> io::Result<()> {
    let kind = Kind::File { names: 1 };
    // The handle that wrote the file does not allow this.
    // SAFETY: the handle is open, and `File` owns the new one.
    let file = unsafe {
        File::from_raw_handle(
            ReOpenFile(
                HANDLE(file.as_raw_handle()),
                (WRITE_DAC | WRITE_OWNER).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_FLAGS_AND_ATTRIBUTES(0),
            )?
            .0,
        )
    };
    SecurityDescriptor::parse(&sddl(&access(Readers::Everyone, kind)))?.replace_all(&file)
}

/// SIDs of the direct members of the Administrators group. Members of a group
/// in it are not found.
pub fn administrators() -> io::Result<Administrators> {
    let group = name_of_group(ADMINISTRATORS)?;
    let mut buffer = std::ptr::null_mut();
    let (mut read, mut total) = (0, 0);
    // SAFETY: the name is NUL-terminated. `buffer` receives an array of `read`
    // elements, which is freed after the last use of the SIDs in it.
    unsafe {
        let status = NetLocalGroupGetMembers(
            PCWSTR::null(),
            PCWSTR(group.as_ptr()),
            0,
            &mut buffer,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            None,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let entries = buffer.cast::<LOCALGROUP_MEMBERS_INFO_0>();
        let members: io::Result<_> = (0..read as usize)
            .map(|index| sid_to_string((*entries.add(index)).lgrmi0_sid))
            .collect();
        NetApiBufferFree(Some(buffer.cast_const().cast()));
        Ok(Administrators { members: members? })
    }
}

/// Whose programs this process may run: those of administrators, and its own if
/// it has no special rights.
pub fn program_owners() -> io::Result<Administrators> {
    let mut owners = administrators()?;
    if !process_is_elevated()? {
        owners.members.push(own_account()?);
    }
    Ok(owners)
}

/// The SID of the account that this process runs as.
pub fn own_account() -> io::Result<String> {
    let mut token = Owned::<HANDLE>::default();
    // SAFETY: `token` receives a handle that `Owned` closes.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut *token) }?;
    account_of(&token)
}

/// The SID of the account that an open token is for.
pub(crate) fn account_of(token: &Owned<HANDLE>) -> io::Result<String> {
    let mut user = [0u64; 32];
    let mut returned = 0;
    // SAFETY: `user` is aligned for a TOKEN_USER, and larger than one with the
    // longest SID.
    unsafe {
        GetTokenInformation(
            **token,
            TokenUser,
            Some(user.as_mut_ptr().cast()),
            size_of_val(&user) as u32,
            &mut returned,
        )?;
        sid_to_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// The name of a group, which depends on the language of Windows,
/// NUL-terminated.
pub(crate) fn name_of_group(sid: &str) -> io::Result<Vec<u16>> {
    let sid = wide(OsStr::new(sid));
    let (mut name, mut domain) = ([0; 257], [0; 257]);
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut parsed = PSID::default();
    let mut kind = SID_NAME_USE::default();
    // SAFETY: the string is NUL-terminated, `Owned` frees the parsed SID with
    // LocalFree, and the buffers have the given lengths.
    unsafe {
        ConvertStringSidToSidW(PCWSTR(sid.as_ptr()), &mut parsed)?;
        let _parsed = Owned::new(HLOCAL(parsed.0));
        LookupAccountSidW(
            PCWSTR::null(),
            parsed,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )?;
    }
    Ok(name[..=name_len as usize].to_vec())
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Lets this process open, change and move every file, whatever its access list
/// says, until this is dropped. Needs an elevated process.
pub struct BackupRights {
    token: Owned<HANDLE>,
    before: BackupPrivileges,
}

/// A `TOKEN_PRIVILEGES` with room for two.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BackupPrivileges {
    count: u32,
    privileges: [LUID_AND_ATTRIBUTES; 2],
}

impl BackupRights {
    pub fn acquire() -> io::Result<Self> {
        let mut wanted = BackupPrivileges {
            count: 2,
            ..Default::default()
        };
        let mut rights = Self {
            token: Owned::default(),
            before: BackupPrivileges::default(),
        };
        // SAFETY: `token` receives a handle that `Owned` closes, and both
        // structures have the layout and size that the call expects.
        unsafe {
            for (name, privilege) in [SE_BACKUP_NAME, SE_RESTORE_NAME]
                .into_iter()
                .zip(&mut wanted.privileges)
            {
                LookupPrivilegeValueW(PCWSTR::null(), name, &mut privilege.Luid)?;
                privilege.Attributes = SE_PRIVILEGE_ENABLED;
            }
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut *rights.token,
            )?;
            let mut returned = 0;
            AdjustTokenPrivileges(
                *rights.token,
                false,
                Some((&raw const wanted).cast()),
                size_of::<BackupPrivileges>() as u32,
                Some((&raw mut rights.before).cast()),
                Some(&mut returned),
            )?;
            // The call succeeds even if the process does not have them.
            if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                return Err(Error::from_hresult(ERROR_NOT_ALL_ASSIGNED.to_hresult()).into());
            }
        }
        Ok(rights)
    }
}

impl Drop for BackupRights {
    fn drop(&mut self) {
        // SAFETY: the token is open and `before` was filled by the same call.
        let _ = unsafe {
            AdjustTokenPrivileges(
                *self.token,
                false,
                Some((&raw const self.before).cast()),
                0,
                None,
                None,
            )
        };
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
        let sddl = wide(OsStr::new(sddl));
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

    /// The access list, which lives as long as this.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn access_list(&self) -> io::Result<*const ACL> {
        let (mut present, mut defaulted) = Default::default();
        let mut access_list = std::ptr::null_mut();
        // SAFETY: the descriptor is valid.
        unsafe {
            windows::Win32::Security::GetSecurityDescriptorDacl(
                PSECURITY_DESCRIPTOR(self.0.0),
                &mut present,
                &mut access_list,
                &mut defaulted,
            )?;
        }
        Ok(access_list)
    }

    /// For a call that creates something with this descriptor, which has to
    /// outlive the result.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }

    /// Creates the directory `dir`. Returns whether it did: something else may
    /// already have that name.
    pub fn create_dir(&self, dir: &Path) -> io::Result<bool> {
        let path = wide(dir.as_os_str());
        let attributes = self.attributes();
        // SAFETY: `path` is NUL-terminated, and it and the descriptor outlive the call.
        match unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) } {
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(false),
            result => Ok(result.map(|()| true)?),
        }
    }

    /// Replaces the access list of `file`, which may be one it inherited. Needs
    /// `WRITE_DAC`.
    pub fn replace_access_list(&self, file: &File) -> io::Result<()> {
        self.apply(file, OBJECT_SECURITY_INFORMATION(0))
    }

    /// Replaces the owner and the access list of `file`. Needs `WRITE_DAC` and
    /// `WRITE_OWNER`.
    pub fn replace_all(&self, file: &File) -> io::Result<()> {
        self.apply(file, OWNER_SECURITY_INFORMATION)
    }

    fn apply(&self, file: &File, also: OBJECT_SECURITY_INFORMATION) -> io::Result<()> {
        // SAFETY: the handle is open and the descriptor outlives the call.
        unsafe {
            SetKernelObjectSecurity(
                HANDLE(file.as_raw_handle()),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | also,
                PSECURITY_DESCRIPTOR(self.0.0),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::LibraryLoader::LoadLibraryW;

    use super::*;

    #[test]
    fn a_library_next_to_the_program_is_not_loaded() {
        let program = std::env::current_exe().unwrap();
        let name = format!("tunnet-test-{}.dll", uuid::Uuid::new_v4());
        let library = program.with_file_name(&name);
        let system = std::env::var_os("SystemRoot").unwrap();
        let system = Path::new(&system).join("System32").join("version.dll");
        std::fs::copy(system, &library).unwrap();
        // SAFETY: the name is NUL-terminated, and the library is a harmless one.
        let load = |name: &str| unsafe { LoadLibraryW(PCWSTR(wide(OsStr::new(name)).as_ptr())) };

        load_system_libraries_only().unwrap();
        let planted = load(&name);
        let system = load("version.dll");

        let _ = std::fs::remove_file(&library);
        assert!(planted.is_err(), "loaded {}", library.display());
        assert!(system.is_ok(), "{system:?}");
    }
}
