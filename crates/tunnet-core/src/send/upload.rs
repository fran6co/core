//! Files that Local API clients send as a stream of names and contents.
//!
//! An upload is kept in a private directory until its last byte has arrived.
//! The blob store cannot take that place: it keeps what an interrupted import
//! has written.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde::de::DeserializeOwned;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tunnet_common::upload::{MAX_UPLOAD_HEADER_BYTES, SendContent, SendFileRequest, UploadEntry};
use uuid::Uuid;

use super::disk::{DiskClaim, DiskLedger, DiskSpace, NoRoom, disk_space};
use super::inbox::{DaemonDir, InboxError, ProcessRights, Readers, prepare_private};
use super::received_name::{NameRules, UnsafeName, check_received_name, shortened};
use super::{SendManager, TransferRecord};
use crate::state::StatePaths;

pub(super) const MAX_UPLOADS: usize = 8;
/// How long a client may let the daemon wait for the next [`PROGRESS_BYTES`],
/// and how long an upload waits for its turn.
const STALL_LIMIT: Duration = Duration::from_secs(60);
const PROGRESS_BYTES: usize = 16 * 1024;
/// Memory for the names in one upload, about 230,000 files with paths of 50
/// bytes.
const NAMES_LIMIT_BYTES: usize = 32 * 1024 * 1024;
/// What a file costs in memory besides the bytes of its name.
const ENTRY_BYTES: usize = 96;
/// Uploads leave this much of the disk free, or a twentieth of a small one.
const SPARE_DISK_BYTES: u64 = 1024 * 1024 * 1024;
const SPARE_DISK_FRACTION: u64 = 20;
const DISK_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// Why an upload was refused. The message is for the client.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("the upload was cut off")]
    CutOff,
    #[error("the upload stalled: no new data arrived for too long")]
    Stalled,
    #[error("invalid upload: {0}")]
    Malformed(String),
    #[error("unsafe file name {name:?}: {reason}")]
    UnsafeName { name: String, reason: UnsafeName },
    #[error("{0:?} is in the upload twice, or as a file and a directory")]
    ConflictingName(String),
    #[error("too many files, or too long names, for one transfer")]
    TooManyNames,
    #[error("too many uploads at once; try again later")]
    Busy,
    #[error("not enough free disk space to send this")]
    DiskFull,
    #[error("this daemon cannot take in files: {0}")]
    Area(#[from] InboxError),
    #[error("this node was stopped or restarted meanwhile; try again")]
    Stopped,
    #[error("{0}")]
    Target(#[source] anyhow::Error),
    #[error("could not take in the upload")]
    Daemon(#[source] anyhow::Error),
}

impl UploadError {
    fn daemon(error: impl Into<anyhow::Error>) -> Self {
        Self::Daemon(error.into())
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub(super) stall: Duration,
    pub(super) names: usize,
    pub(super) disk_space: fn(&Path) -> std::io::Result<DiskSpace>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            stall: STALL_LIMIT,
            names: NAMES_LIMIT_BYTES,
            disk_space,
        }
    }
}

impl Limits {
    /// The free space of the disk of `dir`, without the part to leave free.
    fn usable_disk(&self, dir: &Path) -> std::io::Result<u64> {
        let space = (self.disk_space)(dir)?;
        let spare = SPARE_DISK_BYTES.min(space.total / SPARE_DISK_FRACTION);
        Ok(space.available.saturating_sub(spare))
    }
}

/// Where uploads are received.
pub struct UploadArea {
    rights: ProcessRights,
    pub(super) dir: DaemonDir,
    pub(super) slots: Arc<Semaphore>,
    disk: Arc<DiskLedger>,
    pub(super) limits: Limits,
    stopping: CancellationToken,
}

impl UploadArea {
    /// Removes what an earlier run of the daemon left behind.
    pub fn open(paths: &StatePaths, rights: ProcessRights) -> Self {
        let area = Self::new(paths, rights);
        area.remove_leftovers();
        area
    }

    fn new(paths: &StatePaths, rights: ProcessRights) -> Self {
        let dir = paths.uploads_dir();
        Self {
            rights,
            dir: DaemonDir::new(
                std::path::absolute(&dir).unwrap_or(dir),
                Readers::Administrators,
            ),
            slots: Arc::new(Semaphore::new(MAX_UPLOADS)),
            disk: Arc::default(),
            limits: Limits::default(),
            stopping: CancellationToken::new(),
        }
    }

    /// Ends all uploads, those that are still to come included. Call this before
    /// the node stops, or they fail one by one for reasons that mean nothing to
    /// their clients.
    pub fn stop(&self) {
        self.stopping.cancel();
    }

    fn remove_leftovers(&self) {
        match self.prepare_dir() {
            Ok(dir) => remove_uploads(&dir),
            Err(error) => {
                tracing::warn!(%error, "cannot take uploads from local clients until this is fixed");
            }
        }
    }

    fn prepare_dir(&self) -> Result<PathBuf, InboxError> {
        match self.rights {
            ProcessRights::Privileged => self.dir.prepare(),
            ProcessRights::Ordinary => prepare_private(self.dir.path()),
        }
    }

    /// Opens the area as root would, if `look` shows the files as root's.
    #[cfg(all(test, unix))]
    pub(super) fn open_as_root(paths: &StatePaths, look: super::inbox::Look) -> Self {
        let mut area = Self::new(paths, ProcessRights::Privileged);
        area.dir = area.dir.with_look(look);
        area.remove_leftovers();
        area
    }

    /// Receives an upload in the format of [`tunnet_common::upload`], and offers
    /// it to its target once it is complete. Dropping the future drops the
    /// upload, until its last byte has arrived.
    pub async fn receive<S, E>(
        &self,
        send: &SendManager,
        body: &mut S,
    ) -> Result<Vec<TransferRecord>, UploadError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Display,
    {
        tokio::select! {
            biased;
            () = self.stopping.cancelled() => Err(UploadError::Stopped),
            received = self.receive_and_offer(send, body) => received,
        }
    }

    async fn receive_and_offer<S, E>(
        &self,
        send: &SendManager,
        body: &mut S,
    ) -> Result<Vec<TransferRecord>, UploadError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Display,
    {
        let slot = tokio::time::timeout(self.limits.stall, self.slots.clone().acquire_owned())
            .await
            .map_err(|_| UploadError::Busy)?
            .map_err(UploadError::daemon)?;
        let mut body = UploadReader::new(body, self.limits.stall);
        let request: SendFileRequest = body.header().await?;
        check_name(&request.name)?;
        send.resolve_targets(&request.target)
            .map_err(UploadError::Target)?;

        let (SendContent::File { size } | SendContent::Directory { size }) = request.content;
        let needs = DiskNeeds {
            arriving: size,
            largest: 0,
            // The one in the store, and in a Direct network the encrypted one.
            copies: if send.content_key().is_some() { 2 } else { 1 },
        };
        let claim = DiskClaim::new(self.disk.clone());
        let mut upload =
            StagedUpload::create(&self.prepare_dir()?, self.limits, needs, claim, slot)?;
        match request.content {
            SendContent::File { size } => {
                upload.receive_file(size, &mut body).await?;
                match body.header().await? {
                    UploadEntry::End => {}
                    UploadEntry::File { .. } => {
                        return Err(UploadError::Malformed("more than one file".into()));
                    }
                }
            }
            SendContent::Directory { .. } => {
                while let UploadEntry::File { name, size } = body.header().await? {
                    check_name(&name)?;
                    upload.add_name(name, size)?;
                    upload.receive_file(size, &mut body).await?;
                }
            }
        }
        body.expect_end().await?;
        upload.needs.arriving = 0;
        upload.claim_disk()?;

        // On its own task: an import that stops half-way leaves data in the store.
        let send = send.clone();
        tokio::spawn(async move { send.send_upload(upload, request).await })
            .await
            .map_err(UploadError::daemon)?
    }
}

fn check_name(name: &str) -> Result<(), UploadError> {
    check_received_name(name, NameRules::LOCAL).map_err(|reason| UploadError::UnsafeName {
        name: shortened(name),
        reason,
    })
}

/// The contents of an upload, in files numbered in the order they arrived.
/// Dropping it deletes them.
pub(super) struct StagedUpload {
    dir: PathBuf,
    file_count: usize,
    /// The files of a directory.
    pub(super) names: BTreeMap<EntryName, StagedFile>,
    names_bytes: usize,
    needs: DiskNeeds,
    /// Kept until the import has ended.
    claim: DiskClaim,
    limits: Limits,
    slot: Option<OwnedSemaphorePermit>,
}

/// The disk space an upload has yet to use.
#[derive(Debug, Clone, Copy)]
struct DiskNeeds {
    /// What is still to come, as announced.
    arriving: u64,
    /// The largest file. Files are imported one by one, and deleted here after.
    largest: u64,
    /// How often a file exists besides here while it is imported.
    copies: u64,
}

impl DiskNeeds {
    fn total(&self) -> u64 {
        let importing = self.largest.saturating_mul(self.copies);
        self.arriving.saturating_add(importing)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StagedFile {
    pub(super) index: usize,
    pub(super) size: u64,
}

/// A `/`-separated name. In their order, what is below a directory comes right
/// after the directory's own name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EntryName(pub(super) String);

impl EntryName {
    fn contains(&self, other: &Self) -> bool {
        let below = other.0.strip_prefix(&self.0);
        below.is_some_and(|below| below.is_empty() || below.starts_with('/'))
    }
}

impl Ord for EntryName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.split('/').cmp(other.0.split('/'))
    }
}

impl PartialOrd for EntryName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl StagedUpload {
    fn create(
        uploads: &Path,
        limits: Limits,
        needs: DiskNeeds,
        claim: DiskClaim,
        slot: OwnedSemaphorePermit,
    ) -> Result<Self, UploadError> {
        let mut upload = Self {
            dir: uploads.join(Uuid::new_v4().to_string()),
            file_count: 0,
            names: BTreeMap::new(),
            names_bytes: 0,
            needs,
            claim,
            limits,
            slot: Some(slot),
        };
        // Nobody else can enter `uploads`, whatever the mode of what is in it.
        std::fs::create_dir(&upload.dir)
            .with_context(|| format!("create {}", upload.dir.display()))
            .map_err(UploadError::Daemon)?;
        upload.claim_disk()?;
        Ok(upload)
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(super) fn file_path(&self, index: usize) -> PathBuf {
        self.dir.join(index.to_string())
    }

    /// Claims what is needed from now on, and checks that it still fits.
    fn claim_disk(&mut self) -> Result<(), UploadError> {
        self.claim
            .change_to(self.needs.total(), || self.limits.usable_disk(&self.dir))
            .context("read the free disk space")
            .map_err(UploadError::Daemon)?
            .map_err(|NoRoom| UploadError::DiskFull)
    }

    /// Names the next file.
    fn add_name(&mut self, name: String, size: u64) -> Result<(), UploadError> {
        self.names_bytes += ENTRY_BYTES + name.len();
        if self.names_bytes > self.limits.names {
            return Err(UploadError::TooManyNames);
        }
        let name = EntryName(name);
        // As long as no two names conflict, one that does conflicts with a neighbour.
        let before = self.names.range(..=&name).next_back();
        let after = self.names.range(&name..).next();
        if before.is_some_and(|(before, _)| before.contains(&name))
            || after.is_some_and(|(after, _)| name.contains(after))
        {
            return Err(UploadError::ConflictingName(shortened(&name.0)));
        }
        let index = self.file_count;
        self.names.insert(name, StagedFile { index, size });
        Ok(())
    }

    async fn receive_file<S, E>(
        &mut self,
        size: u64,
        body: &mut UploadReader<'_, S>,
    ) -> Result<(), UploadError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Display,
    {
        self.needs.arriving = self.needs.arriving.max(size);
        self.needs.largest = self.needs.largest.max(size);
        self.claim_disk()?;
        let path = self.file_path(self.file_count);
        self.file_count += 1;

        let mut file = tokio::fs::File::create_new(&path)
            .await
            .map_err(UploadError::daemon)?;
        let mut left = size;
        let mut unchecked = 0;
        while left > 0 {
            let chunk = body.content(left).await?;
            let len = chunk.len() as u64;
            file.write_all(&chunk).await.map_err(UploadError::daemon)?;
            left -= len;
            self.needs.arriving -= len;
            self.claim.spend(len);
            unchecked += len;
            if unchecked >= DISK_CHECK_BYTES {
                self.claim_disk()?;
                unchecked = 0;
            }
        }
        file.flush().await.map_err(UploadError::daemon)
    }
}

impl Drop for StagedUpload {
    fn drop(&mut self) {
        let dir = std::mem::take(&mut self.dir);
        let slot = self.slot.take();
        let remove = move || {
            remove_dir(&dir);
            drop(slot);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(remove)),
            Err(_) => remove(),
        }
    }
}

fn remove_dir(dir: &Path) {
    match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!(%error, dir = %dir.display(), "cannot remove uploaded files");
        }
        _ => {}
    }
}

/// Removes the uploads in `dir`, and nothing else that may be there.
fn remove_uploads(dir: &Path) {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    for entry in entries {
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if is_dir && entry.file_name().to_str().is_some_and(is_upload_name) {
            remove_dir(&entry.path());
        }
    }
}

/// Whether [`StagedUpload::create`] gives such names.
fn is_upload_name(name: &str) -> bool {
    Uuid::try_parse(name).is_ok_and(|uuid| uuid.to_string() == name)
}

struct UploadReader<'a, S> {
    body: &'a mut S,
    chunk: Bytes,
    patience: Patience,
}

impl<'a, S, E> UploadReader<'a, S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: Display,
{
    fn new(body: &'a mut S, stall_limit: Duration) -> Self {
        Self {
            body,
            chunk: Bytes::new(),
            patience: Patience::new(stall_limit),
        }
    }

    async fn header<T: DeserializeOwned>(&mut self) -> Result<T, UploadError> {
        let len = self.exactly(size_of::<u32>()).await?;
        let len = len
            .iter()
            .fold(0, |len, byte| len << 8 | usize::from(*byte));
        if len > MAX_UPLOAD_HEADER_BYTES {
            return Err(UploadError::Malformed("a header is too long".into()));
        }
        let json = self.exactly(len).await?;
        serde_json::from_slice(&json).map_err(|e| UploadError::Malformed(e.to_string()))
    }

    async fn exactly(&mut self, len: usize) -> Result<Vec<u8>, UploadError> {
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let left = (len - bytes.len()) as u64;
            bytes.extend_from_slice(&self.content(left).await?);
        }
        Ok(bytes)
    }

    /// The next bytes, at least one and at most `max`.
    async fn content(&mut self, max: u64) -> Result<Bytes, UploadError> {
        while self.chunk.is_empty() {
            self.chunk = self.next_chunk().await?.ok_or(UploadError::CutOff)?;
        }
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        Ok(self.chunk.split_to(max.min(self.chunk.len())))
    }

    async fn expect_end(&mut self) -> Result<(), UploadError> {
        if self.chunk.is_empty() && self.next_chunk().await?.is_none() {
            return Ok(());
        }
        Err(UploadError::Malformed("data after its end".into()))
    }

    async fn next_chunk(&mut self) -> Result<Option<Bytes>, UploadError> {
        let asked = Instant::now();
        let chunk = tokio::time::timeout(self.patience.left(), self.body.next())
            .await
            .map_err(|_| UploadError::Stalled)?
            .transpose()
            .map_err(|error| {
                tracing::debug!(%error, "an upload was cut off");
                UploadError::CutOff
            })?;
        let received = chunk.as_ref().map_or(0, Bytes::len);
        self.patience.record(asked.elapsed(), received);
        Ok(chunk)
    }
}

/// How much longer to wait for a client. Only time spent waiting for it counts,
/// and only [`PROGRESS_BYTES`] of new data make up for it.
#[derive(Debug)]
struct Patience {
    limit: Duration,
    waited: Duration,
    received: usize,
}

impl Patience {
    fn new(limit: Duration) -> Self {
        Self {
            limit,
            waited: Duration::ZERO,
            received: 0,
        }
    }

    fn left(&self) -> Duration {
        self.limit.saturating_sub(self.waited)
    }

    fn record(&mut self, waited: Duration, received: usize) {
        self.waited += waited;
        self.received += received;
        if self.received >= PROGRESS_BYTES {
            self.waited = Duration::ZERO;
            self.received = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);
    const LONG: Duration = Duration::from_secs(40);

    #[test]
    fn a_client_that_brings_little_uses_up_the_patience() {
        let mut patience = Patience::new(LIMIT);

        patience.record(LONG, PROGRESS_BYTES - 1);
        assert_eq!(patience.left(), LIMIT - LONG);
        patience.record(LONG, 0);
        assert_eq!(patience.left(), Duration::ZERO);
    }

    #[test]
    fn a_client_that_keeps_bringing_data_never_does() {
        let mut patience = Patience::new(LIMIT);

        for _ in 0..100 {
            patience.record(LONG, PROGRESS_BYTES / 2);
            assert_eq!(patience.left(), LIMIT - LONG);
            patience.record(Duration::ZERO, PROGRESS_BYTES / 2);
            assert_eq!(patience.left(), LIMIT);
        }
    }

    #[test]
    fn a_small_disk_keeps_a_twentieth_and_a_large_one_a_gibibyte() {
        const GIB: u64 = 1 << 30;
        let usable = |disk_space| {
            let limits = Limits {
                disk_space,
                ..Default::default()
            };
            limits.usable_disk(Path::new("/")).unwrap()
        };
        let small = |_: &Path| {
            Ok(DiskSpace {
                available: 100,
                total: 1000,
            })
        };
        let large = |_: &Path| {
            Ok(DiskSpace {
                available: 2 * GIB,
                total: 1000 * GIB,
            })
        };

        assert_eq!(usable(small), 50);
        assert_eq!(usable(large), GIB);
    }
}
