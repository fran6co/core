//! A blob store that can delete content.
//!
//! iroh-blobs deletes only in a loop that it runs beside the store, at intervals.
//! The loop is made to wait here for a [`Run`], so that the owner of the store
//! decides when something is deleted, and what.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use futures_util::StreamExt;
use iroh_blobs::api::Tag;
use iroh_blobs::api::blobs::BlobStatus;
use iroh_blobs::hashseq::HashSeq;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::{InlineOptions, Options, PathOptions};
use iroh_blobs::store::{GcConfig, ProtectCb, ProtectOutcome};
use iroh_blobs::{Hash, HashAndFormat};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tunnet_common::persistence::create_private_dir_all;

/// Begins the name of a tag that keeps content for good. v0.10.5 does the same.
pub(crate) const PIN_PREFIX: &str = "pin-";

/// The longest list of the files of a directory that anything here reads, which is
/// about a million files. A peer can send anything as a list, and it is held in
/// memory. Whatever is longer never counts as a list.
pub(crate) const MAX_LIST_BYTES: u64 = 32 * 1024 * 1024;

/// Comes right after all names that begin with [`PIN_PREFIX`].
const AFTER_PINS: &str = "pin.";
/// How long a start may take to delete old transfers, besides one run. A new
/// version that starts too slowly is taken back.
const START_LIMIT: Duration = Duration::from_secs(5);

/// Whoever adds content waits for one run, so a run should not take longer. The
/// time depends on the disk and the size of the files, so the first is small. No
/// run is smaller than that: each also takes some time for nothing but looking.
const SHORT_RUN: Duration = Duration::from_millis(500);
const FIRST_BATCH: usize = 256;
const MOST_DELETED_AT_ONCE: usize = 5000;
/// How often to check that the store still works while it deletes.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How many files the next run may delete, after one of `batch` that `took` so
/// long. To list the store takes `listing`, and every run does so twice.
fn next_batch(batch: usize, took: Duration, listing: Duration) -> usize {
    if took.saturating_sub(2 * listing) < SHORT_RUN {
        (batch * 4).min(MOST_DELETED_AT_ONCE)
    } else {
        (batch / 2).max(FIRST_BATCH)
    }
}

/// Deletes what is planned, unless it has a tag by now.
struct Run {
    contents: Contents,
    plan: Plan,
    done: oneshot::Sender<()>,
}

struct Plan {
    unneeded: HashSet<Hash>,
    listing: Duration,
    /// Where another run goes on, if anything is left for it.
    next: Option<Hash>,
}

impl Plan {
    /// Everything else that is in the store by now, and what has come into use
    /// since the plan was made.
    async fn kept(&self, contents: &Contents) -> anyhow::Result<HashSet<Hash>> {
        // Before the tags: every list among it has its tag already.
        let stored = contents.store.list().hashes().await?;
        let Tagged {
            content, arriving, ..
        } = contents.tagged().await?;
        let mut kept = content;
        kept.extend(
            stored
                .into_iter()
                .filter(|hash| !self.unneeded.contains(hash)),
        );
        // The loop skips the files of a list that it is told to keep.
        kept.retain(|hash| !arriving.contains(hash));
        Ok(kept)
    }
}

/// Dropping it ends the loop. Nothing is deleted from the store after that.
pub(crate) struct CollectedStore {
    contents: Contents,
    runs: mpsc::Sender<Run>,
    ended: CancellationToken,
    /// How many files the next run may delete.
    batch: AtomicUsize,
}

impl CollectedStore {
    pub(crate) async fn open(dir: &Path, inline: InlineOptions) -> anyhow::Result<Self> {
        create_private_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
        let (runs, waiting) = mpsc::channel(1);
        let ended = CancellationToken::new();
        let mut options = Options::new(dir);
        let max_inlined = inline.max_data_inlined;
        options.inline = inline;
        let paths = options.path.clone();
        options.gc = Some(GcConfig {
            interval: Duration::from_millis(1),
            add_protected: Some(wait_for_runs(waiting, ended.clone())),
        });
        let store = FsStore::load_with_opts(dir.join("blobs.db"), options)
            .await
            .map_err(|e| anyhow::anyhow!("open the blob store {}: {e}", dir.display()))?;
        Ok(Self {
            contents: Contents {
                store,
                paths,
                max_inlined,
            },
            runs,
            ended,
            batch: AtomicUsize::new(FIRST_BATCH),
        })
    }

    pub(crate) fn store(&self) -> &FsStore {
        &self.contents.store
    }

    /// How much of some content is here, or a little more.
    #[cfg(feature = "send")]
    pub(crate) async fn stored_bytes(&self, hash: Hash) -> anyhow::Result<u64> {
        self.contents.stored_bytes(hash).await
    }

    /// Deletes some content that is neither in `needed` nor tagged, and returns
    /// what to pass as `after` to go on, or `None` at the end of the store.
    /// Nobody may start to use any meanwhile.
    pub(crate) async fn delete_unneeded(
        &self,
        needed: HashSet<Hash>,
        after: Option<Hash>,
    ) -> anyhow::Result<Option<Hash>> {
        let Some(plan) = self.plan(needed, after).await? else {
            return Ok(None);
        };
        let next = plan.next;
        self.run(plan).await?;
        Ok(next)
    }

    /// Returns `None` if there is nothing to delete.
    async fn plan(
        &self,
        mut needed: HashSet<Hash>,
        after: Option<Hash>,
    ) -> anyhow::Result<Option<Plan>> {
        let mut tagged = self.contents.tagged().await?;
        if !tagged.too_long.is_empty() {
            for tag in tagged.too_long {
                tracing::warn!(%tag, "deleting a directory with too many files");
                self.store().tags().delete(tag).await?;
            }
            tagged = self.contents.tagged().await?;
        }
        let Tagged {
            content, arriving, ..
        } = tagged;
        needed.extend(content);
        let started = Instant::now();
        let mut unneeded = self.store().list().hashes().await?;
        let listing = started.elapsed();
        unneeded.retain(|hash| !needed.contains(hash) && !arriving.contains(hash));
        // The library may keep some of it, so a run does not begin there again.
        unneeded.retain(|hash| Some(*hash) > after);
        unneeded.sort_unstable();
        if unneeded.is_empty() {
            return Ok(None);
        }
        let batch = self.batch.load(Ordering::Relaxed);
        let is_all = unneeded.len() <= batch;
        unneeded.truncate(batch);
        let next = unneeded.last().copied().filter(|_| !is_all);
        Ok(Some(Plan {
            unneeded: unneeded.into_iter().collect(),
            listing,
            next,
        }))
    }

    async fn run(&self, plan: Plan) -> anyhow::Result<()> {
        let listing = plan.listing;
        let started = Instant::now();
        let (done, mut is_done) = oneshot::channel();
        let contents = self.contents.clone();
        let run = Run {
            contents,
            plan,
            done,
        };
        self.runs.send(run).await?;
        loop {
            tokio::select! {
                done = &mut is_done => {
                    done.context("the blob store failed or was closed")?;
                    let batch = self.batch.load(Ordering::Relaxed);
                    let batch = next_batch(batch, started.elapsed(), listing);
                    self.batch.store(batch, Ordering::Relaxed);
                    return Ok(());
                }
                // An error ends the loop without a word.
                () = tokio::time::sleep(CHECK_INTERVAL) => {
                    self.store().list().hashes().await.context("the blob store failed")?;
                }
            }
        }
    }

    /// Deletes what v0.10.5 and earlier left in a store: the files of all
    /// transfers, except pinned ones. Keeps `needed`. Nothing may use the store
    /// yet.
    pub(crate) async fn delete_old_transfers(&self, needed: HashSet<Hash>) -> anyhow::Result<()> {
        let tags = self.store().tags();
        tags.delete_range(..PIN_PREFIX).await?;
        tags.delete_range(AFTER_PINS..).await?;
        let started = Instant::now();
        let mut after = None;
        loop {
            after = self.delete_unneeded(needed.clone(), after).await?;
            if after.is_none() {
                break;
            }
            if started.elapsed() > START_LIMIT {
                tracing::info!("the next start goes on deleting the files of old transfers");
                break;
            }
        }
        Ok(())
    }

    #[cfg(feature = "send")]
    pub(crate) fn is_closed(&self) -> bool {
        self.ended.is_cancelled()
    }

    #[cfg(any(feature = "send", test))]
    pub(crate) async fn close(&self) {
        self.ended.cancel();
        self.store().shutdown().await.ok();
    }
}

impl Drop for CollectedStore {
    fn drop(&mut self) {
        self.ended.cancel();
    }
}

/// The loop calls this before each run, so also after the one before.
fn wait_for_runs(runs: mpsc::Receiver<Run>, ended: CancellationToken) -> ProtectCb {
    struct Loop {
        runs: mpsc::Receiver<Run>,
        running: Option<oneshot::Sender<()>>,
    }
    let state = Arc::new(tokio::sync::Mutex::new(Loop {
        runs,
        running: None,
    }));
    Arc::new(move |needed| {
        let (state, ended) = (state.clone(), ended.clone());
        Box::pin(async move {
            let mut state = state.lock().await;
            if let Some(done) = state.running.take() {
                let _ = done.send(());
            }
            tokio::select! {
                biased;
                () = ended.cancelled() => end_loop().await,
                Some(Run { contents, plan, done }) = state.runs.recv() => {
                    // On a task, because the library wants a future that is `Sync`.
                    let kept = tokio::spawn(async move { plan.kept(&contents).await });
                    let Ok(Ok(kept)) = kept.await else {
                        return ProtectOutcome::Abort;
                    };
                    *needed = kept;
                    state.running = Some(done);
                    ProtectOutcome::Continue
                }
            }
        })
    })
}

/// The loop has no other end, and holds on to the store and its threads. Tokio
/// ends the task, and no panic is reported.
async fn end_loop() -> ProtectOutcome {
    if cfg!(panic = "unwind") {
        std::panic::resume_unwind(Box::new("the blob store was closed"));
    }
    std::future::pending().await
}

/// What tags keep.
#[derive(Default)]
struct Tagged {
    content: HashSet<Hash>,
    /// Lists of directories that are not complete yet, so their files are not
    /// known. The loop looks at their tags again when it begins, and keeps by
    /// itself what arrives after that.
    arriving: HashSet<Hash>,
    /// The lasting tags of directories whose list is above [`MAX_LIST_BYTES`].
    /// `content` has the list as well, so that the loop does not read it.
    too_long: Vec<Tag>,
}

/// A store, and where it keeps its files.
#[derive(Clone)]
struct Contents {
    store: FsStore,
    paths: PathOptions,
    /// Content up to this size is in the database instead.
    max_inlined: u64,
}

impl Contents {
    /// The library follows tags too, but goes on without the files of a directory
    /// whenever it cannot read the list.
    async fn tagged(&self) -> anyhow::Result<Tagged> {
        let mut roots: HashMap<HashAndFormat, Vec<Tag>> = HashMap::new();
        let mut tags = self.store.tags().list().await?;
        while let Some(tag) = tags.next().await {
            let tag = tag?;
            let root = roots.entry(tag.hash_and_format()).or_default();
            root.push(tag.name);
        }
        let mut temporary = self.store.tags().list_temp_tags().await?;
        while let Some(content) = temporary.next().await {
            roots.entry(content).or_default();
        }
        let mut tagged = Tagged::default();
        for (HashAndFormat { hash, format }, tags) in roots {
            let status = self.store.status(hash).await?;
            if !format.is_hash_seq() {
                tagged.content.insert(hash);
            } else if self.stored_bytes(hash).await? > MAX_LIST_BYTES {
                tagged.content.insert(hash);
                tagged.too_long.extend(tags);
            } else if let BlobStatus::Complete { size } = status {
                tagged.content.insert(hash);
                tagged.content.extend(self.read_list(hash, size).await?);
            } else {
                tagged.arriving.insert(hash);
            }
        }
        Ok(tagged)
    }

    /// See [`CollectedStore::stored_bytes`].
    async fn stored_bytes(&self, hash: Hash) -> anyhow::Result<u64> {
        Ok(match self.store.status(hash).await? {
            BlobStatus::Complete { size } => size,
            BlobStatus::NotFound => 0,
            // The store knows the size only at the end.
            BlobStatus::Partial { .. } => {
                let file = tokio::fs::metadata(self.paths.data_path(&hash)).await;
                file.map_or(0, |file| file.len())
            }
        })
    }

    /// The files of a directory, or none if its list is damaged: without it, they
    /// are of no use. Fails if the list may be in order.
    async fn read_list(&self, hash: Hash, size: u64) -> anyhow::Result<Vec<Hash>> {
        let list = match self.store.get_bytes(hash).await {
            Ok(list) => list,
            Err(error) => {
                // The store may only be short of file handles, so look at the file.
                let list = tokio::fs::read(self.paths.data_path(&hash)).await;
                let is_damaged = match &list {
                    Ok(list) => Hash::new(list) != hash,
                    Err(e) => e.kind() == ErrorKind::NotFound && size > self.max_inlined,
                };
                if is_damaged {
                    tracing::warn!(%hash, "the list of a directory is damaged; its files are deleted");
                    return Ok(Vec::new());
                }
                let unknown = || format!("read the directory {hash}: {error}");
                list.with_context(unknown)?.into()
            }
        };
        // A peer may have sent anything as a list.
        Ok(HashSeq::try_from(list).into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use iroh_blobs::store::fs::options::InlineOptions;

    use super::*;

    #[test]
    fn the_next_batch_depends_on_how_long_the_last_one_took_to_delete() {
        const MOST: usize = MOST_DELETED_AT_ONCE;
        let none = Duration::ZERO;
        let quick = Duration::from_millis(1);
        let slow = Duration::from_secs(10);

        // Few runs are lost on the way to large ones.
        assert_eq!(next_batch(FIRST_BATCH, quick, none), 4 * FIRST_BATCH);
        assert_eq!(next_batch(MOST, quick, none), MOST);
        assert_eq!(next_batch(MOST, slow, none), MOST / 2);
        // A slow disk still gets somewhere,
        assert_eq!(next_batch(FIRST_BATCH, slow, none), FIRST_BATCH);
        // and so does a store that takes long to list.
        assert_eq!(next_batch(FIRST_BATCH, slow, slow), 4 * FIRST_BATCH);
    }

    async fn open(dir: &Path) -> CollectedStore {
        let opened = CollectedStore::open(dir, InlineOptions::default());
        let opened = tokio::time::timeout(Duration::from_secs(20), opened).await;
        opened.expect("the store is free").unwrap()
    }

    #[tokio::test]
    async fn only_unneeded_content_is_deleted_and_only_until_the_loop_ends() {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let mut added = Vec::new();
        for text in ["needed", "tagged", "in use", "unneeded"] {
            added.push(store.add_bytes(text).temp_tag().await.unwrap());
        }
        let hashes: Vec<_> = added.iter().map(|tag| tag.hash()).collect();
        store
            .tags()
            .set("a tag", added[1].hash_and_format())
            .await
            .unwrap();
        let _in_use = added.remove(2);
        added.clear();

        let needed = HashSet::from([hashes[0]]);
        let next = collected.delete_unneeded(needed, None).await.unwrap();
        assert_eq!(next, None);

        let mut left = Vec::new();
        for hash in &hashes {
            left.push(store.has(*hash).await.unwrap());
        }
        assert_eq!(left, [true, true, true, false]);

        drop(collected);
        // Longer than many intervals of the loop.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(store.has(hashes[0]).await.unwrap());
    }

    /// A download does not wait for a deletion, and brings the list first.
    #[tokio::test]
    async fn a_directory_that_begins_to_arrive_during_a_deletion_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let unneeded = store.add_bytes("unneeded").temp_tag().await.unwrap().hash();
        let file = Hash::new("a file");
        let list: HashSeq = [file].into_iter().collect();
        let list = bytes::Bytes::from(list);
        let directory = HashAndFormat::hash_seq(Hash::new(&list));
        let _downloading = store.tags().temp_tag(directory).await.unwrap();

        let plan = collected.plan(HashSet::new(), None).await.unwrap().unwrap();
        for content in [list, "a file".into()] {
            drop(store.add_bytes(content).temp_tag().await.unwrap());
        }
        collected.run(plan).await.unwrap();

        let mut left = Vec::new();
        for hash in [unneeded, directory.hash, file] {
            left.push(store.has(hash).await.unwrap());
        }
        assert_eq!(left, [false, true, true]);
    }

    /// The run looks at what is in use once more, so a plan can be out of date.
    #[tokio::test]
    async fn an_old_file_that_a_new_directory_needs_after_the_plan_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let file = store.add_bytes("a file").temp_tag().await.unwrap().hash();
        let list: HashSeq = [file].into_iter().collect();

        let plan = collected.plan(HashSet::new(), None).await.unwrap().unwrap();
        let list = store.add_bytes(list).temp_tag().await.unwrap();
        let directory = HashAndFormat::hash_seq(list.hash());
        let _in_use = store.tags().temp_tag(directory).await.unwrap();
        drop(list);
        collected.run(plan).await.unwrap();

        assert!(store.has(file).await.unwrap());
        assert!(store.has(directory.hash).await.unwrap());
    }

    /// The library looks at each hash once, and does not follow the list if it
    /// comes across the file first. That is up to chance, so this tries often.
    #[tokio::test]
    async fn a_directory_whose_list_is_in_use_as_a_file_too_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        for round in 0..30 {
            drop(store.add_bytes("unneeded").temp_tag().await.unwrap());
            let content = format!("file {round}");
            let file = Hash::new(&content);
            let list = bytes::Bytes::from([file].into_iter().collect::<HashSeq>());
            let hash = Hash::new(&list);
            let as_directory = HashAndFormat::hash_seq(hash);
            let _downloading = store.tags().temp_tag(as_directory).await.unwrap();
            let _the_same = store.tags().temp_tag(hash).await.unwrap();

            let plan = collected.plan(HashSet::new(), None).await.unwrap().unwrap();
            for content in [list, content.into()] {
                drop(store.add_bytes(content).temp_tag().await.unwrap());
            }
            collected.run(plan).await.unwrap();

            assert!(store.has(file).await.unwrap(), "round {round}");
        }
        assert!(!store.has(Hash::new("unneeded")).await.unwrap());
    }

    /// The library keeps the files in the part of a list that has arrived, so a
    /// run may delete nothing.
    #[tokio::test]
    async fn a_deletion_ends_although_the_library_keeps_everything() {
        const BATCH: usize = 4;
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let mut kept = Vec::new();
        for index in 0..5 * BATCH {
            kept.push(
                store
                    .add_bytes(vec![1; index + 1])
                    .temp_tag()
                    .await
                    .unwrap(),
            );
        }
        let hashes: Vec<_> = kept.iter().map(|tag| tag.hash()).collect();
        kept.clear();

        let mut after = None;
        for _ in 0..5 {
            collected.batch.store(BATCH, Ordering::Relaxed);
            let plan = collected
                .plan(HashSet::new(), after)
                .await
                .unwrap()
                .unwrap();
            for hash in &hashes {
                kept.push(store.tags().temp_tag(*hash).await.unwrap());
            }
            after = plan.next;
            collected.run(plan).await.unwrap();
            kept.clear();
        }

        assert_eq!(after, None, "it goes round");
        assert_eq!(store.list().hashes().await.unwrap().len(), hashes.len());
    }

    /// The loop would otherwise keep it open, with all its threads.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_that_is_dropped_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path()).await);

        let database = std::fs::File::open(dir.path().join("blobs.db")).unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while database.try_lock().is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the database is free");
    }

    /// A store with a pinned directory of one file, and the file with its list.
    struct Pinned {
        dir: tempfile::TempDir,
        file: Hash,
        list: Hash,
        list_path: PathBuf,
    }

    impl Pinned {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let collected = open(dir.path()).await;
            let store = collected.store().clone();
            let file = store.add_bytes("a file").temp_tag().await.unwrap().hash();
            // Too long to be kept in the database.
            let list: HashSeq = std::iter::repeat_n(file, 1000).collect();
            let list = store.add_bytes(list).temp_tag().await.unwrap().hash();
            let directory = HashAndFormat::hash_seq(list);
            store.tags().set("pin-1", directory).await.unwrap();
            collected.close().await;
            let list_path = dir.path().join(format!("data/{}.data", list.to_hex()));
            Self {
                dir,
                file,
                list,
                list_path,
            }
        }
    }

    /// Without its list, nobody can use what is left of the directory.
    #[rstest::rstest]
    #[tokio::test]
    async fn a_damaged_list_does_not_stop_deletions(#[values(false, true)] is_missing: bool) {
        let pinned = Pinned::new().await;
        if is_missing {
            std::fs::remove_file(&pinned.list_path).unwrap();
        } else {
            let list = std::fs::File::options().write(true).open(&pinned.list_path);
            list.unwrap().set_len(100).unwrap();
        }
        let collected = open(pinned.dir.path()).await;
        let store = collected.store();
        drop(store.add_bytes("unneeded").temp_tag().await.unwrap());

        let deleted = collected.delete_unneeded(HashSet::new(), None).await;

        assert_eq!(deleted.unwrap(), None);
        assert_eq!(store.list().hashes().await.unwrap(), [pinned.list]);
    }

    /// To read it could end the process, now and at every later start.
    #[rstest::rstest]
    #[tokio::test]
    async fn a_list_that_is_too_long_goes_without_being_read(
        #[values("partial-directory-1", "pin-1")] tag: &str,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let file = store.add_bytes("a file").temp_tag().await.unwrap().hash();
        let list: HashSeq = std::iter::repeat_n(file, 1024 * 1024 + 1).collect();
        let list = store.add_bytes(list).temp_tag().await.unwrap().hash();
        let directory = HashAndFormat::hash_seq(list);
        store.tags().set(tag, directory).await.unwrap();
        collected.close().await;
        drop((collected, store));
        // Whoever reads it fails.
        let list = dir.path().join(format!("data/{}.data", list.to_hex()));
        std::fs::remove_file(&list).unwrap();
        std::fs::create_dir(&list).unwrap();

        let collected = open(dir.path()).await;

        let deleted = collected.delete_unneeded(HashSet::new(), None).await;
        assert_eq!(deleted.unwrap(), None);
        assert_eq!(collected.store().list().hashes().await.unwrap(), []);
    }

    /// Only its running download keeps it, until that has failed.
    #[tokio::test]
    async fn a_list_that_is_too_long_is_not_read_while_it_is_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let collected = open(dir.path()).await;
        let store = collected.store().clone();
        let file = store.add_bytes("a file").temp_tag().await.unwrap().hash();
        let list: HashSeq = std::iter::repeat_n(file, 1024 * 1024 + 1).collect();
        let list = store.add_bytes(list).temp_tag().await.unwrap().hash();
        let in_use = store.tags().temp_tag(HashAndFormat::hash_seq(list)).await;

        let deleted = collected.delete_unneeded(HashSet::new(), None).await;

        assert_eq!(deleted.unwrap(), None);
        // Whoever had read it would have kept the file.
        assert_eq!(store.list().hashes().await.unwrap(), [list]);
        drop(in_use);
    }

    /// The list may be in order, and the process only short of file handles.
    #[tokio::test]
    async fn nothing_is_deleted_if_a_list_cannot_be_read_for_another_reason() {
        let pinned = Pinned::new().await;
        std::fs::remove_file(&pinned.list_path).unwrap();
        std::fs::create_dir(&pinned.list_path).unwrap();

        let collected = open(pinned.dir.path()).await;

        let deleted = collected.delete_unneeded(HashSet::new(), None).await;
        deleted.unwrap_err();
        assert!(collected.store().has(pinned.file).await.unwrap());
    }
}
