//! What transfers leave on the disk.

use super::super::content::TransferContent;
use super::removals::Trickle;
use super::*;

const MIB: usize = 1024 * 1024;

/// The size of all files in `dir`.
fn bytes_in(dir: &Path) -> u64 {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => bytes_in(&entry.path()),
            Ok(meta) => meta.len(),
            // Deleted since it was listed.
            Err(_) => 0,
        })
        .sum()
}

impl Node {
    fn stored_bytes(&self) -> u64 {
        bytes_in(&self.tmp.path().join("blobs"))
    }

    async fn expect_at_most(&self, bytes: u64) {
        let shrinks = async {
            while self.stored_bytes() > bytes {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(20), shrinks)
            .await
            .is_err()
        {
            panic!("{} bytes are left, not {bytes}", self.stored_bytes());
        }
    }

    /// Writes a file of one MiB that no other name gives.
    fn large_file(&self, name: &str) -> PathBuf {
        let path = self.tmp.path().join(name);
        let line = format!("{name:>15}\n");
        std::fs::write(&path, line.repeat(MIB / line.len())).unwrap();
        path
    }

    /// Sends `path`, and returns how that ended on both sides.
    async fn send_to(&self, receiver: &Self, path: &Path) -> [TransferStatus; 2] {
        let sent = self.mgr.send_file(path, "receiver", None).await.unwrap();
        let id = &sent[0].transfer_id;
        let ends = [self.finished(id).await, receiver.finished(id).await];
        // The receiver closes the connection after each transfer.
        let peer = receiver.router.endpoint().id();
        self.mgr.inner.pool.drop_peer(peer).await;
        ends.map(|end| end.status)
    }

    fn answer_offers_with(&self, consent: SendConsentMode) {
        let change = SendConfigChange {
            consent: Some(consent),
            ..Default::default()
        };
        self.mgr.change_config(change).unwrap();
    }
}

#[tokio::test]
async fn transfers_that_have_ended_leave_nothing_in_the_store() {
    let (sender, receiver) = Node::spawn_pair().await;
    for node in [&sender, &receiver] {
        *node.mgr.inner.content.retention.lock() = Duration::ZERO;
    }
    let small = sender.tmp.path().join("small");
    std::fs::write(&small, "first").unwrap();
    let completed = [TransferStatus::Completed; 2];
    assert_eq!(sender.send_to(&receiver, &small).await, completed);
    let before = [&sender, &receiver].map(Node::stored_bytes);

    for index in 0..8 {
        let source = sender.large_file(&format!("accepted {index}"));
        assert_eq!(sender.send_to(&receiver, &source).await, completed);
    }
    let many = sender.tmp.path().join("many");
    std::fs::create_dir(&many).unwrap();
    for index in 0..500 {
        let text = format!("{index:>15}\n").repeat(640);
        std::fs::write(many.join(index.to_string()), text).unwrap();
    }
    assert_eq!(sender.send_to(&receiver, &many).await, completed);

    receiver.answer_offers_with(SendConsentMode::Deny);
    for index in 0..4 {
        let source = sender.large_file(&format!("refused {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Rejected; 2]);
    }

    receiver.answer_offers_with(SendConsentMode::AutoAccept);
    // All of it arrives, but it cannot be saved.
    let inbox = receiver.mgr.inbox_path();
    std::fs::rename(&inbox, inbox.with_file_name("moved")).unwrap();
    std::fs::write(&inbox, "in the way").unwrap();
    for index in 0..4 {
        let source = sender.large_file(&format!("failed {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Failed; 2]);
    }
    std::fs::remove_file(&inbox).unwrap();
    std::fs::write(&small, "last").unwrap();
    assert_eq!(sender.send_to(&receiver, &small).await, completed);

    // The database keeps a few MiB to write in, whatever has gone through it.
    for (node, before) in [&sender, &receiver].into_iter().zip(before) {
        node.expect_at_most(before + 8 * MIB as u64).await;
    }
}

/// The node may use what is in its store plus three MiB.
fn disk_of_three_mib(dir: &Path) -> std::io::Result<disk::DiskSpace> {
    let store = dir.ancestors().find(|dir| dir.join("blobs").is_dir());
    let used = bytes_in(&store.unwrap_or(dir).join("blobs/data"));
    Ok(disk::DiskSpace {
        available: (4 * MIB as u64).saturating_sub(used),
        total: 20 * MIB as u64,
    })
}

/// Each needs one MiB in the store and one in the inbox.
#[tokio::test]
async fn the_space_of_a_transfer_that_has_ended_can_be_used_again() {
    let (sender, receiver) = Node::spawn_pair().await;
    *receiver.mgr.inner.disk_space.lock() = disk_of_three_mib;

    for index in 0..4 {
        let source = sender.large_file(&format!("photo {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Completed; 2], "photo {index}");
        let data = receiver.tmp.path().join("blobs/data");
        tokio::time::timeout(Duration::from_secs(20), async {
            while bytes_in(&data) > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the store gives the space back");
    }
}

impl Node {
    /// How much of `content` the node holds.
    async fn held_bytes(&self, content: HashAndFormat) -> u64 {
        held_bytes(&self.mgr.inner.store, content).await
    }

    async fn delete_unused(&self) {
        let deleting = self.mgr.inner.content.delete_unused();
        let ended = tokio::time::timeout(Duration::from_secs(20), deleting).await;
        ended.expect("deleting ends").unwrap();
    }

    /// Stops the node, and opens its store as the next start does.
    async fn reopen_store(&self) -> Arc<TransferContent> {
        self.mgr.shutdown().await;
        let dir = self.tmp.path().join("blobs");
        let content = TransferContent::open(&dir).await.unwrap();
        content.delete_unused().await.unwrap();
        content
    }
}

async fn held_bytes(store: &FsStore, content: HashAndFormat) -> u64 {
    store.remote().local(content).await.unwrap().local_bytes()
}

fn content_of(record: &TransferRecord) -> HashAndFormat {
    HashAndFormat {
        hash: parse_hash(&record.hash).unwrap(),
        format: match record.format {
            SendBlobFormat::Blob => BlobFormat::Raw,
            SendBlobFormat::HashSeq => BlobFormat::HashSeq,
        },
    }
}

/// Interrupts a transfer once some of it has arrived.
async fn interrupted() -> (Trickle, HashAndFormat) {
    let transfer = Trickle::offer().await;
    let receiving = transfer.receiver.mgr.accept(&transfer.id).unwrap();
    let mut task = None;
    transfer
        .start(async { task = Some(tokio::spawn(receiving)) })
        .await;
    task.unwrap().abort();
    let received = transfer.receiver.finished(&transfer.id).await;
    assert_eq!(received.status, TransferStatus::Failed);
    (transfer, content_of(&received))
}

#[tokio::test]
async fn an_interrupted_download_can_go_on_until_it_is_too_old() {
    let (transfer, content) = interrupted().await;
    let receiver = &transfer.receiver;

    receiver.delete_unused().await;
    assert!(receiver.held_bytes(content).await > 0);

    let next_start = receiver.reopen_store().await;
    assert!(held_bytes(next_start.store(), content).await > 0);

    *next_start.retention.lock() = Duration::ZERO;
    drop(next_start.download(content).await.unwrap());
    next_start.delete_unused().await.unwrap();
    assert_eq!(held_bytes(next_start.store(), content).await, 0);
}

#[rstest]
#[case::file(false)]
#[case::directory(true)]
#[tokio::test]
async fn pinned_content_stays(#[case] is_directory: bool) {
    let (sender, receiver) = Node::spawn_pair().await;
    let change = SendConfigChange {
        pin_blobs: Some(true),
        ..Default::default()
    };
    receiver.mgr.change_config(change).unwrap();
    let source = sender.tmp.path().join("album");
    if is_directory {
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("1.jpg"), "one").unwrap();
        std::fs::write(source.join("2.jpg"), "two").unwrap();
    } else {
        std::fs::write(&source, "pixels").unwrap();
    }

    let ends = sender.send_to(&receiver, &source).await;

    assert_eq!(ends, [TransferStatus::Completed; 2]);
    let content = content_of(&receiver.finished_transfer().await);
    receiver.delete_unused().await;
    let is_whole = async |store: &FsStore| {
        let local = store.remote().local(content).await.unwrap();
        local.is_complete()
    };
    assert!(is_whole(&receiver.mgr.inner.store).await);
    let next_start = receiver.reopen_store().await;
    assert!(is_whole(next_start.store()).await);
    sender.delete_unused().await;
    assert_eq!(sender.held_bytes(content).await, 0);
}

/// The store writes each file of its own to the disk three times before it goes
/// on, so a directory of many small ones would take minutes on a slow disk.
#[tokio::test]
async fn small_files_do_not_become_files_in_the_store() {
    let (sender, receiver) = Node::spawn_pair().await;
    let change = SendConfigChange {
        pin_blobs: Some(true),
        ..Default::default()
    };
    receiver.mgr.change_config(change).unwrap();
    let source = sender.tmp.path().join("notes");
    std::fs::create_dir(&source).unwrap();
    for name in ["1.txt", "2.txt", "3.txt"] {
        std::fs::write(source.join(name), name.repeat(2000)).unwrap();
    }

    let ends = sender.send_to(&receiver, &source).await;

    assert_eq!(ends, [TransferStatus::Completed; 2]);
    let content = content_of(&receiver.finished_transfer().await);
    assert!(receiver.held_bytes(content).await > 30_000);
    assert_eq!(bytes_in(&receiver.tmp.path().join("blobs/data")), 0);
}

/// The two sides do not learn at the same time that a transfer has ended.
#[tokio::test]
async fn a_peer_can_finish_its_download_after_the_transfer_has_ended_here() {
    // The files that have not been asked for yet are the ones at risk.
    let directory = |source: &Path| {
        std::fs::create_dir(source).unwrap();
        for name in ["1.jpg", "2.jpg", "3.jpg"] {
            std::fs::write(source.join(name), name.repeat(100_000)).unwrap();
        }
    };
    let transfer = Trickle::offer_what(async |_, _| {}, directory).await;
    let Trickle {
        sender, receiver, ..
    } = &transfer;
    let receiving = receiver.mgr.accept(&transfer.id).unwrap();
    transfer
        .start(async {
            tokio::spawn(receiving);
        })
        .await;

    // Not the connection of the download, which the receiver opened.
    sender.mgr.inner.pool.close_all().await;
    let sent = sender.finished(&transfer.id).await;
    assert_eq!(sent.status, TransferStatus::Failed);
    sender.delete_unused().await;
    transfer.serve_the_rest();

    let received = receiver.finished(&transfer.id).await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    let content = content_of(&received);
    tokio::time::timeout(Duration::from_secs(20), async {
        while sender.held_bytes(content).await > 0 {
            sender.delete_unused().await;
        }
    })
    .await
    .expect("then it goes");
}

#[tokio::test]
async fn content_is_never_taken_into_use_while_some_is_deleted() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let source = node.large_file("photo");
    let content = &node.mgr.inner.content;
    let deleting = content.taking.write().await;
    let expected = HashAndFormat::raw(Hash::new(std::fs::read(&source).unwrap()));

    let mut import = std::pin::pin!(content.import(&source));
    let mut download = std::pin::pin!(content.download(expected));
    let wait = Duration::from_millis(200);
    assert!(tokio::time::timeout(wait, &mut import).await.is_err());
    assert!(tokio::time::timeout(wait, &mut download).await.is_err());

    drop(deleting);
    assert_eq!(import.await.unwrap().content(), expected);
    download.await.unwrap();
}

#[tokio::test]
async fn deleting_waits_for_an_import_and_holds_up_no_other() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let source = node.large_file("photo");
    let content = &node.mgr.inner.content;
    let long_import = content.taking.read().await;

    let mut deleting = std::pin::pin!(content.delete_unused());
    let wait = Duration::from_millis(200);
    assert!(tokio::time::timeout(wait, &mut deleting).await.is_err());
    let other = tokio::time::timeout(Duration::from_secs(20), content.import(&source));
    other.await.expect("the import does not wait").unwrap();

    drop(long_import);
    deleting.await.unwrap();
}

/// One account could otherwise keep the store from ever giving space back.
#[tokio::test]
async fn imports_that_overlap_cannot_put_off_deleting_for_good() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let content = &node.mgr.inner.content;
    let first_import = content.taking.read().await;

    tokio::time::pause();
    let mut deleting = std::pin::pin!(content.delete_unused());
    let long = Duration::from_secs(10 * 60);
    assert!(tokio::time::timeout(long, &mut deleting).await.is_err());
    tokio::time::resume();

    let next_import = content.taking.try_read();
    assert!(next_import.is_err(), "it goes before the deletion");
    drop(first_import);
    deleting.await.unwrap();
}

/// A user sends the same file again right after a transfer has failed.
#[tokio::test(flavor = "multi_thread")]
async fn content_that_comes_back_while_it_is_deleted_is_whole() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let source = node.large_file("photo");
    let content = &node.mgr.inner.content;

    for round in 0..100 {
        let held = content.import(&source).await.unwrap();
        let hash = held.content().hash;
        let stored = content.store().get_bytes(hash).await;
        assert_eq!(stored.unwrap().len(), MIB, "round {round}");
        // From here on it is deleted.
        drop(held);
    }
}

#[tokio::test]
async fn content_that_a_document_needs_too_stays() {
    let (sender, receiver) = Node::spawn_pair().await;
    let documents = tempfile::tempdir().unwrap();
    let documents = FsStore::load(documents.path()).await.unwrap();
    let record = documents.add_bytes("a record").temp_tag().await.unwrap();
    sender.mgr.serve_documents((*documents).clone());
    let source = sender.tmp.path().join("record");
    std::fs::write(&source, "a record").unwrap();

    let ends = sender.send_to(&receiver, &source).await;

    assert_eq!(ends, [TransferStatus::Completed; 2]);
    let content = record.hash_and_format();
    for node in [&sender, &receiver] {
        node.delete_unused().await;
        assert_eq!(node.held_bytes(content).await, 0);
    }
    assert!(documents.has(content.hash).await.unwrap());
    // Peers get it like the content of a transfer.
    let peer = sender.router.endpoint().id();
    let download = receiver
        .mgr
        .download_from_peer(peer, content.hash, content.format, 8, "t")
        .await;
    download.unwrap();
}

/// A member can file anything as content of a document, but not the files of
/// someone else's directory.
#[tokio::test]
async fn a_directory_arrives_although_a_document_has_its_list() {
    let (sender, receiver) = Node::spawn_pair().await;
    let documents = tempfile::tempdir().unwrap();
    let documents = FsStore::load(documents.path()).await.unwrap();
    sender.mgr.serve_documents((*documents).clone());
    receiver.ask_before_receiving();
    let source = sender.tmp.path().join("album");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("1.jpg"), "one").unwrap();
    let sent = sender.mgr.send_file(&source, "receiver", None).await;
    let sent = &sent.unwrap()[0];
    receiver.wait_for_question(&sent.transfer_id).await;
    let list = content_of(sent).hash;
    let list = sender.mgr.inner.store.get_bytes(list).await.unwrap();
    documents.add_bytes(list).await.unwrap();

    let accepted = receiver.mgr.accept_pending(&sent.transfer_id).await;

    let received = accepted.unwrap();
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    let expected = [directory("inbox/album"), file("inbox/album/1.jpg", "one")];
    assert_eq!(receiver.received(), expected);
}
