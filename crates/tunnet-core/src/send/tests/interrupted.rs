//! Transfers that are cut short or get in each other's way.

use super::*;

#[rstest]
#[case::file(false)]
#[case::directory(true)]
#[tokio::test]
async fn a_save_that_is_dropped_halfway_leaves_nothing(#[case] is_directory: bool) {
    let node = Node::spawn(&MemoryLookup::new()).await;
    // Far more than one poll of the save can write.
    let large = "0123456789abcdef".repeat(1024 * 1024);
    let (offer, hash) = if is_directory {
        node.directory_offer(&[("a/small", "x"), ("b", &large)])
            .await
    } else {
        node.file_offer("photo.jpg", &large).await
    };

    {
        let mut saving = std::pin::pin!(node.mgr.export_to_inbox(&offer, hash));
        while node.received().is_empty() {
            let polled = tokio::time::timeout(Duration::ZERO, &mut saving).await;
            assert!(polled.is_err(), "saved in one go");
            tokio::task::yield_now().await;
        }
    }

    assert!(node.received().is_empty(), "something is left");
}

#[tokio::test]
async fn an_offer_cannot_take_the_id_of_a_transfer_that_has_not_ended() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;
    let (mut second, _) = sender.file_offer("other.jpg", "other").await;
    second.transfer_id = id.clone();
    let (_conn, _send, mut answer) = sender
        .offer_without_reading(&receiver, second.clone(), 1000)
        .await;

    let answer = tokio::time::timeout(Duration::from_secs(20), read_wire(&mut answer))
        .await
        .expect("the second offer is answered")
        .unwrap();

    assert!(
        matches!(&answer, SendWireMsg::Decision(decision) if !decision.accepted),
        "{answer:?}"
    );
    receiver.mgr.accept_pending(&id).await.unwrap();
    assert_eq!(receiver.received(), [file("inbox/photo.jpg", "pixels")]);

    // Once it has ended, its sender may try again under the same id.
    let (_conn, _send, _recv) = sender.offer_without_reading(&receiver, second, 1000).await;
    receiver.wait_for_question(&id).await;
}
