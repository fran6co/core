//! Free disk space.

use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub(super) struct DiskSpace {
    /// What ordinary accounts can still use.
    pub(super) available: u64,
    pub(super) total: u64,
}

#[cfg(unix)]
pub(super) fn disk_space(dir: &Path) -> io::Result<DiskSpace> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is NUL-terminated, and `stat` is only read after success.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stat.assume_init()
    };
    // The width of these fields depends on the platform.
    #[allow(clippy::unnecessary_cast)]
    let bytes = |blocks| (blocks as u64).saturating_mul(stat.f_frsize as u64);
    Ok(DiskSpace {
        available: bytes(stat.f_bavail),
        total: bytes(stat.f_blocks),
    })
}

#[cfg(windows)]
pub(super) fn disk_space(dir: &Path) -> io::Result<DiskSpace> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::PCWSTR;

    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let (mut available, mut total) = (0, 0);
    // SAFETY: `path` is NUL-terminated, and the results outlive the call.
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(path.as_ptr()),
            Some(&mut available),
            Some(&mut total),
            None,
        )?;
    }
    Ok(DiskSpace { available, total })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_free_space_of_a_real_disk_is_known() {
        let space = disk_space(&std::env::temp_dir()).unwrap();
        assert!(space.total > 0);
        assert!(space.available <= space.total);
    }
}
