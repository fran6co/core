//! The directories a privileged daemon makes for itself on Windows.
//!
//! `%ProgramData%` lets every account add directories below it, so each gets an
//! access list of its own, and one that is already there is not trusted for its
//! name.

use std::fs::File;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use tunnet_common::state_dir::{ADMINISTRATORS, SYSTEM};
use tunnet_common::windows_security::{SecurityDescriptor, look_at, open_itself};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, WRITE_DAC};

use super::{InboxError, Readers};

/// Owned by Administrators. SYSTEM and Administrators have full access and
/// Users may read, here and below; nothing is inherited from above.
const INBOX_SECURITY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

/// Like [`INBOX_SECURITY`], but closed to Users.
const UPLOADS_SECURITY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Full access for the owner, SYSTEM and Administrators, here and below;
/// nothing is inherited from above.
const PRIVATE_SECURITY: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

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
    let security = SecurityDescriptor::parse(security).map_err(InboxError::io(path))?;
    security.create_dir(path).map_err(InboxError::io(path))?;
    let dir = open_owned_by_administrators(path)?;
    security
        .replace_access_list(&dir)
        .map_err(InboxError::io(path))?;
    Ok(path.to_path_buf())
}

/// Creates `dir` for its owner and administrators only. Succeeds if something
/// already has that name.
pub(super) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    SecurityDescriptor::parse(PRIVATE_SECURITY)?.create_dir(dir)?;
    Ok(())
}

/// Opens a directory that is not a link and that an administrator owns.
fn open_owned_by_administrators(path: &Path) -> Result<File, InboxError> {
    let dir = open_itself(path, WRITE_DAC).map_err(InboxError::io(path))?;
    let meta = dir.metadata().map_err(InboxError::io(path))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(InboxError::Link(path.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(InboxError::NotADirectory(path.to_path_buf()));
    }
    let owner = look_at(&dir).map_err(InboxError::io(path))?.owner;
    if ![SYSTEM, ADMINISTRATORS].contains(&owner.as_str()) {
        return Err(InboxError::NotOwnedByAdministrators(path.to_path_buf()));
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use tunnet_common::windows_security::process_is_elevated;
    use windows::Win32::Foundation::{HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::{Owned, PWSTR};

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
        SecurityDescriptor::parse(INBOX_SECURITY)
            .unwrap()
            .create_dir(&state_dir)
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
        let sddl = format!("O:{own_sid}D:(A;OICI;FA;;;{own_sid})(A;OICI;FA;;;BA)");
        let planted = state_dir.join("planted");
        SecurityDescriptor::parse(&sddl)
            .unwrap()
            .create_dir(&planted)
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
