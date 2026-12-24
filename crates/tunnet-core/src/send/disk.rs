//! Free disk space, and who still needs it.

use std::io;
use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;

/// The node leaves this much of a disk free, or a twentieth of a small one.
const SPARE_DISK_BYTES: u64 = 1024 * 1024 * 1024;
const SPARE_DISK_FRACTION: u64 = 20;

/// [`disk_space`], except in tests.
pub(super) type LookAtDisk = fn(&Path) -> io::Result<DiskSpace>;

#[derive(Debug, Clone, Copy)]
pub(super) struct DiskSpace {
    /// What ordinary accounts can still use.
    pub(super) available: u64,
    pub(super) total: u64,
}

impl DiskSpace {
    /// The free space without the part to leave free.
    pub(super) fn usable(self) -> u64 {
        let spare = SPARE_DISK_BYTES.min(self.total / SPARE_DISK_FRACTION);
        self.available.saturating_sub(spare)
    }
}

/// The bytes that uploads and the copies of downloads have claimed on one disk
/// and not written yet.
#[derive(Debug, Default)]
pub(super) struct DiskLedger(Mutex<u64>);

/// The part of one of them in a [`DiskLedger`]. Dropping it gives the claim up.
#[derive(Debug)]
pub(super) struct DiskClaim {
    ledger: Arc<DiskLedger>,
    bytes: u64,
}

/// The disk has no room for a claim.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NoRoom;

impl DiskLedger {
    /// Whether `bytes` fit in `usable` with all claims.
    pub(super) fn has_room(&self, bytes: u64, usable: u64) -> bool {
        self.0.lock().saturating_add(bytes) <= usable
    }
}

impl DiskClaim {
    pub(super) fn new(ledger: Arc<DiskLedger>) -> Self {
        Self { ledger, bytes: 0 }
    }

    /// Changes the claim to `bytes`, if they fit in `usable` with all others.
    pub(super) fn change_to(
        &mut self,
        bytes: u64,
        usable: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<Result<(), NoRoom>> {
        // Locked first, so that no other claim comes between looking and claiming.
        let mut claimed = self.ledger.0.lock();
        let others = *claimed - self.bytes;
        let all = others.saturating_add(bytes);
        if all > usable()? {
            return Ok(Err(NoRoom));
        }
        *claimed = all;
        self.bytes = bytes;
        Ok(Ok(()))
    }

    /// Gives up `bytes` of the claim, because they are written now.
    pub(super) fn spend(&mut self, bytes: u64) {
        let spent = bytes.min(self.bytes);
        *self.ledger.0.lock() -= spent;
        self.bytes -= spent;
    }
}

impl Drop for DiskClaim {
    fn drop(&mut self) {
        self.spend(self.bytes);
    }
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

/// Whether two directories share their free space, as far as it shows.
#[cfg(unix)]
pub(super) fn is_one_disk(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let disk = |dir: &Path| dir.metadata().map(|dir| dir.dev()).ok();
    disk(a) == disk(b)
}

#[cfg(windows)]
pub(super) fn is_one_disk(a: &Path, b: &Path) -> bool {
    let drive = |dir: &Path| {
        let dir = dir.canonicalize().ok()?;
        Some(dir.components().next()?.as_os_str().to_ascii_lowercase())
    };
    drive(a) == drive(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_share_what_is_usable() {
        let ledger = Arc::new(DiskLedger::default());
        let mut first = DiskClaim::new(ledger.clone());
        let mut second = DiskClaim::new(ledger.clone());
        let claim = |claim: &mut DiskClaim, bytes| claim.change_to(bytes, || Ok(100)).unwrap();

        assert_eq!(claim(&mut first, 60), Ok(()));
        assert_eq!(claim(&mut second, 41), Err(NoRoom));
        assert_eq!(claim(&mut second, 40), Ok(()));
        assert_eq!(claim(&mut first, 61), Err(NoRoom));
        assert_eq!(claim(&mut first, 50), Ok(()));
        second.spend(10);
        assert_eq!(claim(&mut first, 70), Ok(()));
        assert_eq!(claim(&mut second, u64::MAX), Err(NoRoom));
        drop(first);
        assert_eq!(claim(&mut second, 100), Ok(()));
        second.spend(1000);
        drop(second);
        assert_eq!(*ledger.0.lock(), 0);
    }

    #[test]
    fn the_free_space_of_a_real_disk_is_known() {
        let space = disk_space(&std::env::temp_dir()).unwrap();
        assert!(space.total > 0);
        assert!(space.available <= space.total);
    }
}
