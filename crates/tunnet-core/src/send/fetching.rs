//! Downloads content like [`Remote::execute_get`], except for small files.
//!
//! The library gives each file that arrives three files in the store and writes
//! them through to the disk before it goes on. For a directory of small files
//! that takes far longer than the download, so those are added in one piece.
//! What it writes through is empty at that time, so after a power cut the store
//! may take a damaged file of any size for complete. It checks what it reads, so
//! nobody gets wrong content; see [`Unreadable`].
//!
//! [`Remote::execute_get`]: iroh_blobs::api::remote::Remote::execute_get

use std::num::NonZeroU64;

use anyhow::ensure;
use iroh::endpoint::Connection;
use iroh_blobs::Hash;
use iroh_blobs::api::Store;
use iroh_blobs::get::fsm::{
    self, AtBlobHeader, AtEndBlob, BlobContentNext, ConnectedNext, EndBlobNext,
};
use iroh_blobs::hashseq::HashSeq;
use iroh_blobs::protocol::GetRequest;
use tokio::sync::mpsc;

use super::content::TransferContent;
use super::{ReceiveError, Unreadable};

/// The most of a file that is held in memory, one at a time.
const SMALL_FILE_BYTES: u64 = 16 * 1024;

/// Sends to `progress` how much of the content has arrived in all. Before the
/// list of a directory arrives, `take_list` decides on its size. Dropping the
/// future ends the download.
pub(super) async fn fetch(
    content: &TransferContent,
    conn: Connection,
    request: GetRequest,
    progress: mpsc::Sender<u64>,
    take_list: impl FnOnce(u64) -> Result<(), ReceiveError>,
) -> anyhow::Result<()> {
    let store = content.store();
    let root = request.hash;
    let is_directory = !request.ranges.is_blob();
    let mut fetch = Fetch {
        all: content,
        store,
        progress,
        arrived: 0,
    };
    let started = fsm::start(conn, request, Default::default());
    let mut next = match started.next().await?.next().await? {
        ConnectedNext::StartRoot(start) => {
            let check = |size| match is_directory {
                true => take_list(size),
                false => Ok(()),
            };
            fetch.file(start.next(), check).await?.next()
        }
        ConnectedNext::StartChild(child) => EndBlobNext::MoreChildren(child),
        ConnectedNext::Closing(closing) => EndBlobNext::Closing(closing),
    };
    let mut files = None;
    loop {
        let child = match next {
            EndBlobNext::MoreChildren(child) => child,
            EndBlobNext::Closing(closing) => {
                closing.next().await?;
                return Ok(());
            }
        };
        let files = match &mut files {
            Some(files) => files,
            None => {
                let list = store.get_bytes(root).await.map_err(Unreadable::new)?;
                files.insert(HashSeq::try_from(list)?)
            }
        };
        // The root is number 0.
        let index = usize::try_from(child.offset() - 1)?;
        next = match files.get(index) {
            Some(hash) => fetch.file(child.next(hash), |_| Ok(())).await?.next(),
            None => EndBlobNext::Closing(child.finish()),
        };
    }
}

struct Fetch<'a> {
    all: &'a TransferContent,
    store: &'a Store,
    progress: mpsc::Sender<u64>,
    arrived: u64,
}

impl Fetch<'_> {
    /// `check` gets the size that the peer states, before any content is read. No
    /// more than that is taken.
    async fn file(
        &mut self,
        header: AtBlobHeader,
        check: impl FnOnce(u64) -> Result<(), ReceiveError>,
    ) -> anyhow::Result<AtEndBlob> {
        let hash = header.hash();
        let is_whole = header.ranges().is_all();
        let (mut content, size) = header.next().await?;
        check(size)?;
        let arriving = self.store.tags().temp_tag(hash).await?;
        if is_whole && size <= SMALL_FILE_BYTES {
            // The library checks each piece against the hash and `size`.
            let (end, file) = content.concatenate_into_vec().await?;
            self.arrived += file.len() as u64;
            self.progress.send(self.arrived).await?;
            let added = self.store.add_bytes(file).temp_tag().await?;
            ensure!(added.hash() == hash, "the peer sent another file");
            self.all.note_arrival(arriving);
            return Ok(end);
        }
        let size = NonZeroU64::new(size).filter(|_| hash != Hash::EMPTY);
        let size = size.ok_or_else(|| anyhow::anyhow!("the peer sent another file"))?;
        let import = self.store.import_bao(hash, size, 64).await?;
        let received = async {
            loop {
                match content.next().await {
                    BlobContentNext::More((rest, item)) => {
                        self.arrived = rest.stats().payload_bytes_read;
                        self.progress.send(self.arrived).await?;
                        import.tx.send(item?).await?;
                        content = rest;
                    }
                    BlobContentNext::Done(end) => {
                        drop(import.tx);
                        return anyhow::Ok(end);
                    }
                }
            }
        };
        let stored = async { anyhow::Ok(import.rx.await??) };
        // First, because its error is the cause if both fail.
        let ((), end) = tokio::try_join!(stored, received)?;
        self.all.note_arrival(arriving);
        Ok(end)
    }
}
