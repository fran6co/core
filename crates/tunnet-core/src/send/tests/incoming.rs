//! Transfers whose size is not the one offered, or that the disk cannot hold.

use std::cell::Cell;

use super::super::disk::{DiskClaim, DiskSpace};
use super::removals::Trickle;
use super::*;

const MIB: usize = 1024 * 1024;
const MORE: &str = "the sender sent more than it offered";
const NO_ROOM: &str = "not enough free disk space for the transfer";

async fn expect_refusal(receiver: &Node, answer: TransferDone, reason: &str) {
    assert_eq!(answer.error.as_deref(), Some(reason));
    let received = receiver.finished(&answer.transfer_id).await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(reason));
    assert_eq!(receiver.received(), []);
}

/// The sender serves two MiB of four, so only a receiver that stops by itself
/// ever ends the transfer.
#[tokio::test]
async fn a_download_stops_once_it_brings_more_than_was_offered() {
    let blocks = Arc::new(Semaphore::new(2 * MIB / (16 * 1024)));
    let serving = Serving::WhenAllowed(blocks);
    let (sender, receiver) = Node::spawn_pair_with_sender(serving).await;
    let (mut offer, _) = sender.file_offer("a.txt", &"x".repeat(4 * MIB)).await;
    offer.size = 10;

    let answered = sender.offer(&receiver, offer);
    let answer = tokio::time::timeout(Duration::from_secs(20), answered).await;

    let answer = answer.expect("the receiver waits for all of it");
    expect_refusal(&receiver, answer, MORE).await;
}

/// The names in a directory may take far more than its files, so what it brings
/// says little.
#[tokio::test]
async fn a_directory_whose_files_are_larger_than_offered_is_not_saved() {
    let (sender, receiver) = Node::spawn_pair().await;
    let large = "x".repeat(2 * MIB);
    let (offer, _) = sender.directory_offer(&[("a.txt", &large)]).await;
    assert_eq!(offer.size, 0);

    let answer = sender.offer(&receiver, offer).await;

    expect_refusal(&receiver, answer, MORE).await;
}

#[rstest]
#[case::file(false)]
#[case::a_file_listed_often(true)]
#[tokio::test]
async fn content_that_is_already_here_counts_as_well(#[case] listed_often: bool) {
    let (sender, receiver) = Node::spawn_pair().await;
    let text = "x".repeat(2 * MIB);
    let taking = receiver.taking().await;
    let store = &receiver.mgr.inner.store;
    store.add_bytes(text.clone()).await.unwrap();
    drop(taking);
    let (mut offer, _) = if listed_often {
        let files = [("a", text.as_str()), ("b", &text), ("c", &text)];
        sender.directory_offer(&files).await
    } else {
        sender.file_offer("a.txt", &text).await
    };
    offer.size = if listed_often { 2 * MIB as u64 } else { 10 };

    let answer = sender.offer(&receiver, offer).await;

    expect_refusal(&receiver, answer, MORE).await;
}

/// It reads the size of a file before its content.
#[tokio::test]
async fn a_log_that_grew_while_v0_10_5_offered_it_arrives() {
    let (sender, receiver) = Node::spawn_pair().await;
    let text = "x".repeat(2 * MIB);
    let (mut offer, _) = sender.file_offer("log.txt", &text).await;
    offer.size -= MIB as u64;

    let answer = sender.offer(&receiver, offer).await;

    assert_eq!(answer.error, None);
    assert!(receiver.received() == [file("inbox/log.txt", &text)]);
}

/// The size of a directory is that of its files alone. No disk takes such names,
/// but a few of them make up for thousands of files.
#[tokio::test]
async fn the_names_in_a_directory_do_not_count_as_more_than_was_offered() {
    let (sender, receiver) = Node::spawn_pair().await;
    let names = ["a", "b", "c"].map(|letter| letter.repeat(MIB));
    let (offer, hash) = sender
        .directory_offer(&names.each_ref().map(|name| (name.as_str(), "")))
        .await;
    assert_eq!(offer.size, 0);
    let peer = sender.mgr.inner.self_endpoint_id.parse().unwrap();

    let format = BlobFormat::HashSeq;
    let content = HashAndFormat { hash, format };
    let _in_use = receiver
        .mgr
        .inner
        .content
        .download(peer, content)
        .await
        .unwrap();
    let downloaded = receiver
        .mgr
        .download_from_peer(peer, hash, format, offer.size, "t")
        .await;

    downloaded.unwrap();
    assert_eq!(receiver.mgr.content_size(&offer, hash).await.unwrap(), 0);
}

/// The node may use 500 bytes of it.
fn nearly_full_disk(_: &Path) -> std::io::Result<DiskSpace> {
    Ok(DiskSpace {
        available: 1000,
        total: 10_000,
    })
}

/// Offers a file of `size` bytes to a node with such a disk, prepared by
/// `prepare`. Every offer needs a new connection, so a new pair of nodes too.
async fn offer_to_a_full_disk(size: usize, prepare: impl AsyncFnOnce(&Node, &str)) -> TransferDone {
    let (sender, receiver) = Node::spawn_pair().await;
    *receiver.mgr.inner.disk_space.lock() = nearly_full_disk;
    let text = "x".repeat(size);
    prepare(&receiver, &text).await;
    let (offer, _) = sender.file_offer("a.txt", &text).await;
    sender.offer(&receiver, offer).await
}

/// A file is in the store and in the inbox once it is saved.
#[rstest]
#[case::new(false, 250)]
#[case::already_in_the_store(true, 500)]
#[tokio::test]
async fn a_transfer_must_leave_the_spare_disk_space_free(
    #[case] is_here: bool,
    #[case] fits: usize,
) {
    for (size, refusal) in [(fits, None), (fits + 1, Some(NO_ROOM))] {
        let answer = offer_to_a_full_disk(size, async |receiver, text| {
            if is_here {
                let _taking = receiver.taking().await;
                let store = &receiver.mgr.inner.store;
                store.add_bytes(text.to_owned()).await.unwrap();
            }
        });
        assert_eq!(answer.await.error.as_deref(), refusal, "{size} bytes");
    }
}

#[tokio::test]
async fn a_transfer_too_large_for_the_disk_is_refused_before_it_arrives() {
    let (sender, receiver) = Node::spawn_pair_with_sender(Serving::Never).await;
    *receiver.mgr.inner.disk_space.lock() = nearly_full_disk;
    let (mut offer, _) = sender.file_offer("a.txt", "pixels").await;
    offer.size = 251;

    let answered = sender.offer(&receiver, offer);
    let answer = tokio::time::timeout(Duration::from_secs(20), answered).await;

    let answer = answer.expect("the receiver waits for the file");
    expect_refusal(&receiver, answer, NO_ROOM).await;
}

#[tokio::test]
async fn a_transfer_leaves_the_disk_space_that_uploads_have_claimed() {
    for (size, refusal) in [(50, None), (51, Some(NO_ROOM))] {
        let mut upload = None;
        let answer = offer_to_a_full_disk(size, async |receiver, _| {
            let mut claim = DiskClaim::new(receiver.mgr.inner.disk.clone());
            claim.change_to(400, || Ok(500)).unwrap().unwrap();
            upload = Some(claim);
        });
        assert_eq!(answer.await.error.as_deref(), refusal, "{size} bytes");
    }
}

/// A disk on which the node may use three MiB, until others have filled it.
fn disk_that_fills_up(_: &Path) -> std::io::Result<DiskSpace> {
    let is_full = IS_FULL.get();
    Ok(DiskSpace {
        available: if is_full { 0 } else { 4 * MIB as u64 },
        total: 20 * MIB as u64,
    })
}

thread_local! {
    /// A test and its nodes run on one thread.
    static IS_FULL: Cell<bool> = const { Cell::new(false) };
}

/// A sender that is accepted without a question may offer as much as fits, and
/// then send next to nothing for as long as it likes.
#[rstest]
#[case::it_arrives_after_all(false, None)]
#[case::others_fill_the_disk(true, Some(NO_ROOM))]
#[tokio::test]
async fn a_slow_transfer_holds_no_disk_space_that_others_need(
    #[case] fill: bool,
    #[case] error: Option<&str>,
) {
    let transfer = Trickle::offer_after(async |_, receiver| {
        *receiver.mgr.inner.disk_space.lock() = disk_that_fills_up;
    })
    .await;
    let mgr = &transfer.receiver.mgr;
    let receiving = mgr.accept(&transfer.id).unwrap();
    transfer
        .start(async {
            tokio::spawn(receiving);
        })
        .await;

    // It needs one MiB in the store and one in the inbox.
    let mut upload = DiskClaim::new(mgr.inner.disk.clone());
    let claimed = upload.change_to(3 * MIB as u64, || {
        Ok(disk_that_fills_up(Path::new(""))?.usable())
    });

    assert_eq!(claimed.unwrap(), Ok(()), "the upload is refused");
    drop(upload);
    IS_FULL.set(fill);
    transfer.serve_the_rest();
    let received = transfer.receiver.finished_transfer().await;
    assert_eq!(received.error.as_deref(), error);
}
