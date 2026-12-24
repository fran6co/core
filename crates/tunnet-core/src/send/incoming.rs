//! How much a transfer may bring, and the disk space for it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use iroh_blobs::BlobFormat;

use super::disk::{DiskClaim, DiskLedger, LookAtDisk, NoRoom, is_one_disk};
use super::{ReceiveError, SendInner};

/// How far a transfer may exceed its offer, besides a hundredth of its size. A
/// sender of v0.10.5 reads the size of a file before its content, and a log may
/// grow in between.
const TOLERANCE_BYTES: u64 = 1024 * 1024;
const TOLERANCE_FRACTION: u64 = 100;
/// What encryption adds to each file.
const SEAL_BYTES: u64 = 28;
/// What a directory may bring besides its files: their names, their hashes and
/// their seals. Enough for about 1.5 million files with names of 100 bytes.
const LISTING_BYTES: u64 = 256 * 1024 * 1024;

/// The most that the files of a transfer may hold.
pub(super) fn most_content(offered: u64, files: u64) -> u64 {
    offered
        .saturating_add(offered / TOLERANCE_FRACTION)
        .saturating_add(TOLERANCE_BYTES)
        .saturating_add(files.saturating_mul(SEAL_BYTES))
}

/// The most that may be downloaded for a transfer.
pub(super) fn most_download(format: BlobFormat, offered: u64) -> u64 {
    let listing = match format {
        BlobFormat::Raw => 0,
        BlobFormat::HashSeq => LISTING_BYTES,
    };
    most_content(offered, 1).saturating_add(listing)
}

/// How much may arrive before looking again whether the rest still fits.
const LOOK_AGAIN_BYTES: u64 = 1024 * 1024;

/// The disk space for a transfer: in the blob store for what arrives, and in the
/// inbox for a copy of everything.
///
/// Only the copy is ever claimed, once all has arrived. Before that, others may
/// use the space first, because the sender decides how long it takes.
#[derive(Debug)]
pub(super) struct IncomingSpace {
    look: LookAtDisk,
    store: PathBuf,
    store_disk: Arc<DiskLedger>,
    inbox: PathBuf,
    /// The same as `store_disk` if the inbox is on that disk.
    inbox_disk: Arc<DiskLedger>,
    copy: DiskClaim,
    /// What is still to come.
    arriving: u64,
    size: u64,
    unchecked: u64,
}

impl IncomingSpace {
    pub(super) fn new(node: &SendInner, inbox: &Path, offered: u64) -> Self {
        // It may not have been created yet.
        let inbox = inbox.ancestors().find(|dir| dir.exists());
        let inbox = inbox.unwrap_or(&node.blobs_dir).to_path_buf();
        let inbox_disk = if is_one_disk(&node.blobs_dir, &inbox) {
            &node.disk
        } else {
            &node.inbox_disk
        };
        Self {
            look: *node.disk_space.lock(),
            store: node.blobs_dir.clone(),
            store_disk: node.disk.clone(),
            inbox,
            inbox_disk: inbox_disk.clone(),
            copy: DiskClaim::new(inbox_disk.clone()),
            arriving: 0,
            size: offered,
            unchecked: 0,
        }
    }

    pub(super) fn expect(&mut self, arriving: u64) -> Result<(), ReceiveError> {
        self.arriving = arriving;
        self.check()
    }

    /// Notes that `bytes` have arrived.
    pub(super) fn spend(&mut self, bytes: u64) -> Result<(), ReceiveError> {
        self.arriving = self.arriving.saturating_sub(bytes);
        self.unchecked += bytes;
        if self.unchecked < LOOK_AGAIN_BYTES {
            return Ok(());
        }
        self.unchecked = 0;
        self.check()
    }

    /// Claims the copy. Everything is here: `size` bytes, with what was there
    /// before.
    pub(super) fn all_arrived(&mut self, size: u64) -> Result<(), ReceiveError> {
        let look = || Ok((self.look)(&self.inbox)?.usable());
        let claimed = self.copy.change_to(size, look);
        claimed
            .map_err(unreadable)?
            .map_err(|NoRoom| ReceiveError::DiskFull)
    }

    fn check(&self) -> Result<(), ReceiveError> {
        // More may come than was offered, but never onto a full disk.
        let arriving = self.arriving.max(1);
        let has_room = if Arc::ptr_eq(&self.store_disk, &self.inbox_disk) {
            self.has_room(
                &self.store_disk,
                &self.store,
                arriving.saturating_add(self.size),
            )?
        } else {
            self.has_room(&self.store_disk, &self.store, arriving)?
                && self.has_room(&self.inbox_disk, &self.inbox, self.size)?
        };
        has_room.then_some(()).ok_or(ReceiveError::DiskFull)
    }

    fn has_room(&self, disk: &DiskLedger, dir: &Path, bytes: u64) -> Result<bool, ReceiveError> {
        let space = (self.look)(dir).map_err(unreadable)?;
        Ok(disk.has_room(bytes, space.usable()))
    }
}

fn unreadable(error: std::io::Error) -> ReceiveError {
    ReceiveError::Save(anyhow::Error::from(error).context("read the free disk space"))
}
