//! Transfers whose size is not the one offered, or that the disk cannot hold.

use super::super::disk::{DiskClaim, DiskSpace};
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
    receiver
        .mgr
        .inner
        .store
        .add_bytes(text.clone())
        .await
        .unwrap();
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

/// Their names, hashes and seals take more than the tolerance, and the size of
/// the directory is that of its files.
#[tokio::test]
async fn a_directory_of_many_empty_files_with_long_names_arrives() {
    let (sender, receiver) = Node::spawn_pair().await;
    let key = Some("5a".repeat(32));
    sender.mgr.set_content_key(key.clone());
    receiver.mgr.set_content_key(key);
    let source = sender.tmp.path().join("photos");
    std::fs::create_dir(&source).unwrap();
    for number in 0..6000 {
        std::fs::write(source.join(format!("{number:0200}")), "").unwrap();
    }

    let sent = sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    assert_eq!(sent[0].size, 0);
    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    assert_eq!(receiver.received().len(), 1 + 6000);
}

/// The node may use 500 bytes of it.
fn nearly_full_disk(_: &Path) -> std::io::Result<DiskSpace> {
    Ok(DiskSpace {
        available: 1000,
        total: 10_000,
    })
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
    let (sender, receiver) = Node::spawn_pair().await;
    *receiver.mgr.inner.disk_space.lock() = nearly_full_disk;
    let offer = async |size| {
        let text = "x".repeat(size);
        if is_here {
            receiver
                .mgr
                .inner
                .store
                .add_bytes(text.clone())
                .await
                .unwrap();
        }
        sender.file_offer("a.txt", &text).await.0
    };

    let answer = sender.offer(&receiver, offer(fits + 1).await).await;
    expect_refusal(&receiver, answer, NO_ROOM).await;

    let answer = sender.offer(&receiver, offer(fits).await).await;
    assert_eq!(answer.error, None);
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
async fn transfers_and_uploads_share_the_free_disk_space() {
    let (sender, receiver) = Node::spawn_pair().await;
    let inner = &receiver.mgr.inner;
    *inner.disk_space.lock() = nearly_full_disk;
    let mut upload = DiskClaim::new(inner.disk.clone());
    upload.change_to(400, || Ok(500)).unwrap().unwrap();

    let (offer, _) = sender.file_offer("a.txt", &"x".repeat(51)).await;
    let answer = sender.offer(&receiver, offer).await;
    expect_refusal(&receiver, answer, NO_ROOM).await;

    drop(upload);
    let (offer, _) = sender.file_offer("a.txt", &"x".repeat(51)).await;
    assert_eq!(sender.offer(&receiver, offer).await.error, None);
}
