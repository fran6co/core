//! How much a transfer may bring, and the disk space for it.

use std::path::{Path, PathBuf};

use anyhow::Context;
use iroh_blobs::BlobFormat;

use super::disk::{DISK_CHECK_BYTES, DiskClaim, LookAtDisk, NoRoom, is_one_disk};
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

/// The disk space that a transfer has yet to use: in the blob store for what is
/// still to come, and in the inbox for a copy of everything.
#[derive(Debug)]
pub(super) struct IncomingSpace {
    look: LookAtDisk,
    store: PathBuf,
    inbox: PathBuf,
    is_one_disk: bool,
    in_store: DiskClaim,
    in_inbox: DiskClaim,
    arriving: u64,
    copy: u64,
    unchecked: u64,
}

impl IncomingSpace {
    /// Claims nothing yet.
    pub(super) fn new(node: &SendInner, inbox: &Path, offered: u64) -> Self {
        // It may not have been created yet.
        let inbox = inbox.ancestors().find(|dir| dir.exists());
        let inbox = inbox.unwrap_or(&node.blobs_dir).to_path_buf();
        Self {
            look: *node.disk_space.lock(),
            is_one_disk: is_one_disk(&node.blobs_dir, &inbox),
            store: node.blobs_dir.clone(),
            inbox,
            in_store: DiskClaim::new(node.disk.clone()),
            in_inbox: DiskClaim::new(node.inbox_disk.clone()),
            arriving: 0,
            copy: offered,
            unchecked: 0,
        }
    }

    pub(super) fn expect(&mut self, arriving: u64) -> Result<(), ReceiveError> {
        self.arriving = arriving;
        self.claim()
    }

    /// Notes that `bytes` have arrived.
    pub(super) fn spend(&mut self, bytes: u64) -> Result<(), ReceiveError> {
        let bytes_claimed = bytes.min(self.arriving);
        self.arriving -= bytes_claimed;
        self.in_store.spend(bytes_claimed);
        self.unchecked += bytes;
        if self.unchecked < DISK_CHECK_BYTES {
            return Ok(());
        }
        self.unchecked = 0;
        self.claim()
    }

    /// Notes that all has arrived, `size` bytes with what was there before.
    pub(super) fn all_arrived(&mut self, size: u64) -> Result<(), ReceiveError> {
        self.arriving = 0;
        self.copy = size;
        self.claim()
    }

    fn claim(&mut self) -> Result<(), ReceiveError> {
        let (in_store, in_inbox) = if self.is_one_disk {
            (self.arriving.saturating_add(self.copy), 0)
        } else {
            (self.arriving, self.copy)
        };
        let look = self.look;
        for (claim, bytes, dir) in [
            (&mut self.in_store, in_store, &self.store),
            (&mut self.in_inbox, in_inbox, &self.inbox),
        ] {
            claim
                .change_to(bytes, || Ok(look(dir)?.usable()))
                .context("read the free disk space")
                .map_err(ReceiveError::Save)?
                .map_err(|NoRoom| ReceiveError::DiskFull)?;
        }
        Ok(())
    }
}
