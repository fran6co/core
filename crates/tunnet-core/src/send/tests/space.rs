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

    for (node, before) in [&sender, &receiver].into_iter().zip(before) {
        node.expect_at_most(before + 2 * MIB as u64).await;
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

fn peer() -> EndpointId {
    iroh::SecretKey::generate().public()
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
    let sender = transfer.sender.router.endpoint().id();
    drop(next_start.download(sender, content).await.unwrap());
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

/// The library makes three files for each file that arrives, writes them through
/// to the disk one by one, and forgets one of them. A directory of many small
/// files took minutes on a slow disk.
#[rstest]
#[case::file(false)]
#[case::directory(true)]
#[tokio::test]
async fn small_files_leave_no_file_behind(#[case] is_directory: bool) {
    let (sender, receiver) = Node::spawn_pair().await;
    let source = sender.tmp.path().join("notes");
    if is_directory {
        std::fs::create_dir(&source).unwrap();
        for name in ["1.txt", "2.txt", "empty"] {
            let text = if name == "empty" { "" } else { name };
            std::fs::write(source.join(name), text.repeat(2000)).unwrap();
        }
    } else {
        std::fs::write(&source, "a note").unwrap();
    }

    let ends = sender.send_to(&receiver, &source).await;

    assert_eq!(ends, [TransferStatus::Completed; 2]);
    receiver.delete_unused().await;
    let data = receiver.tmp.path().join("blobs/data");
    let left = std::fs::read_dir(data).unwrap();
    let left: Vec<_> = left.map(|file| file.unwrap().file_name()).collect();
    assert!(left.is_empty(), "{left:?}");
}

/// Each side has the list, and the sender only the file that is missing.
#[tokio::test]
async fn a_directory_of_small_files_goes_on_with_what_is_there() {
    let (sender, receiver) = Node::spawn_pair().await;
    let _taking = (sender.taking().await, receiver.taking().await);
    let stores = [&sender, &receiver].map(|node| &node.mgr.inner.store);
    let mut lists = Vec::new();
    for (store, here) in stores.into_iter().zip(["2.txt", "1.txt"]) {
        store.add_bytes(here).await.unwrap();
        let files = ["1.txt", "2.txt"].map(|name| (name.to_string(), Hash::new(name)));
        let list = Collection::from_iter(files).store(store).await.unwrap();
        lists.push(list);
    }
    let HashAndFormat { hash, format } = lists[1].hash_and_format();
    let peer = sender.router.endpoint().id();

    let mgr = &receiver.mgr;
    let download = mgr.download_from_peer(peer, hash, format, 10, "t").await;

    download.unwrap();
    let local = stores[1].remote().local(lists[1].hash_and_format()).await;
    assert!(local.unwrap().is_complete());
}

/// A power cut can do this, because no content is written through to the disk.
#[rstest]
#[tokio::test]
async fn a_damaged_file_is_never_saved_and_downloaded_again(
    #[values(false, true)] is_list: bool,
    #[values(false, true)] is_missing: bool,
) {
    let (sender, receiver) = Node::spawn_pair().await;
    let source = sender.tmp.path().join("notes");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("1.txt"), "a note").unwrap();
    std::fs::write(source.join("2.txt"), "damaged").unwrap();
    // All of it arrives, but it cannot be saved yet.
    let inbox = receiver.mgr.inbox_path();
    std::fs::rename(&inbox, inbox.with_file_name("moved")).unwrap();
    std::fs::write(&inbox, "in the way").unwrap();
    let ends = sender.send_to(&receiver, &source).await;
    assert_eq!(ends, [TransferStatus::Failed; 2]);
    std::fs::remove_file(&inbox).unwrap();
    std::fs::rename(inbox.with_file_name("moved"), &inbox).unwrap();
    let hash = match is_list {
        true => content_of(&receiver.finished_transfer().await).hash,
        false => Hash::new("damaged"),
    };
    let data = format!("blobs/data/{}.data", hash.to_hex());
    let data = receiver.tmp.path().join(data);
    receiver.mgr.inner.store.wait_idle().await.unwrap();
    if is_missing {
        std::fs::remove_file(data).unwrap();
    } else {
        File::options()
            .write(true)
            .open(data)
            .unwrap()
            .set_len(3)
            .unwrap();
    }

    // The store takes it for complete, so the damage shows when it is read.
    let ends = sender.send_to(&receiver, &source).await;
    assert_eq!(ends, [TransferStatus::Failed; 2]);
    assert_eq!(receiver.received(), []);

    receiver.delete_unused().await;
    if is_missing {
        // The library gives up on this hash until it is opened again.
        let next_start = receiver.reopen_store().await;
        let left = next_start.store().list().hashes().await.unwrap();
        assert!(left.is_empty(), "{left:?}");
        return;
    }
    let ends = sender.send_to(&receiver, &source).await;
    assert_eq!(ends, [TransferStatus::Completed; 2]);
    let expected = [
        directory("inbox/notes"),
        file("inbox/notes/1.txt", "a note"),
        file("inbox/notes/2.txt", "damaged"),
    ];
    assert_eq!(receiver.received(), expected);
}

/// Answers one request for content with `size` and `content`, whatever it asks for.
async fn serve_anything(endpoint: Endpoint, size: u64, content: Vec<u8>) {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let (mut send, mut request) = conn.accept_bi().await.unwrap();
    request.read_to_end(10_000).await.unwrap();
    // The receiver may stop listening.
    let _ = send.write_all(&size.to_le_bytes()).await;
    let _ = send.write_all(&content).await;
    let _ = send.finish();
    conn.closed().await;
}

#[rstest]
#[case::the_right_one(6, b"pixels".to_vec(), true)]
#[case::another_file(6, b"PIXELS".to_vec(), false)]
#[case::a_longer_one(6, vec![b'x'; 10 * MIB], false)]
#[case::a_shorter_one(6, b"pix".to_vec(), false)]
#[case::another_size(3, b"pix".to_vec(), false)]
#[case::nothing(0, vec![], false)]
#[tokio::test]
async fn only_the_right_small_file_counts_as_there(
    #[case] size: u64,
    #[case] content: Vec<u8>,
    #[case] is_right: bool,
) {
    let lookup = MemoryLookup::new();
    let receiver = Node::spawn(&lookup).await;
    let peer = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(vec![iroh_blobs::ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    lookup.add_endpoint_info(peer.addr());
    let id = peer.id();
    let serving = tokio::spawn(serve_anything(peer, size, content));
    let expected = Hash::new("pixels");

    let mgr = &receiver.mgr;
    let download = mgr.download_from_peer(id, expected, BlobFormat::Raw, 6, "t");
    let ended = tokio::time::timeout(Duration::from_secs(20), download).await;

    assert_eq!(ended.expect("the download ends").is_ok(), is_right);
    assert_eq!(mgr.inner.store.has(expected).await.unwrap(), is_right);
    serving.abort();
}

/// A deletion may have looked at the store before they arrived.
#[tokio::test(flavor = "multi_thread")]
async fn files_that_arrive_during_a_deletion_are_kept() {
    let (sender, receiver) = Node::spawn_pair().await;
    let content = receiver.mgr.inner.content.clone();
    let deleting = tokio::spawn(async move {
        loop {
            // Without anything to delete, there would be no run.
            let unneeded = content.store().add_bytes("x").temp_tag().await;
            drop(unneeded.unwrap());
            content.delete_unused().await.unwrap();
        }
    });
    for round in 0..5 {
        let source = sender.tmp.path().join(format!("album {round}"));
        std::fs::create_dir(&source).unwrap();
        for index in 0..100 {
            let text = format!("{round} {index}");
            std::fs::write(source.join(index.to_string()), text).unwrap();
        }

        let ends = sender.send_to(&receiver, &source).await;

        assert_eq!(ends, [TransferStatus::Completed; 2], "round {round}");
    }
    deleting.abort();
}

#[tokio::test]
async fn a_file_that_arrives_during_a_deletion_has_a_tag_until_its_end() {
    let (sender, receiver) = Node::spawn_pair().await;
    let content = &receiver.mgr.inner.content;
    // Before anything else, the node deletes what an earlier run has left.
    content.delete_unused().await.unwrap();
    let _taking = receiver.taking().await;
    *content.arrived_meanwhile.lock() = Some(Vec::new());
    let source = sender.tmp.path().join("album");
    std::fs::create_dir(&source).unwrap();
    for (name, size) in [("small", 100), ("large", 100_000)] {
        std::fs::write(source.join(name), name.repeat(size)).unwrap();
    }

    let ends = sender.send_to(&receiver, &source).await;

    assert_eq!(ends, [TransferStatus::Completed; 2]);
    let tags = content.arrived_meanwhile.lock().take().unwrap();
    for (name, size) in [("small", 100), ("large", 100_000)] {
        let hash = Hash::new(name.repeat(size));
        assert!(tags.iter().any(|tag| tag.hash() == hash), "{name}");
    }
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
    let mut download = std::pin::pin!(content.download(peer(), expected));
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
