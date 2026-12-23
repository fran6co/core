//! Refusing offers, and peers that do not take the answer.

use super::*;

/// A receiver with one pending offer from a peer that never reads.
async fn offer_nobody_reads_the_answer_to(sender: &Node, receiver: &Node) -> (String, impl Sized) {
    receiver.ask_before_receiving();
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    let id = offer.transfer_id.clone();
    let peer = sender.offer_without_reading(receiver, offer, 0).await;
    receiver.wait_for_question(&id).await;
    (id, peer)
}

#[tokio::test]
async fn refusing_a_peer_that_never_reads_returns_within_the_time_limit() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (id, _peer) = offer_nobody_reads_the_answer_to(&sender, &receiver).await;

    tokio::time::pause();
    tokio::time::timeout(2 * ANSWER_TIMEOUT, receiver.mgr.reject_pending(&id, None))
        .await
        .expect("refusing returns")
        .unwrap();

    let received = receiver.mgr.list_history().pop().expect("it has ended");
    assert_eq!(received.status, TransferStatus::Rejected);
    assert_eq!(received.error.as_deref(), Some("rejected"));
}

#[tokio::test]
async fn a_refused_transfer_has_ended_before_the_peer_takes_the_answer() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (id, _peer) = offer_nobody_reads_the_answer_to(&sender, &receiver).await;
    let (client_tx, mut client_rx) = mpsc::channel(16);
    receiver.mgr.set_client_tx(client_tx);

    let mut refusing = std::pin::pin!(receiver.mgr.reject_pending(&id, Some("no room".into())));
    tokio::time::timeout(Duration::ZERO, &mut refusing)
        .await
        .expect_err("the peer does not take the answer");

    let received = receiver.mgr.list_history().pop().expect("it has ended");
    assert_eq!(received.status, TransferStatus::Rejected);
    assert_eq!(received.error.as_deref(), Some("no room"));
    let report = client_rx.recv().await.unwrap();
    assert!(
        matches!(&report, ClientMsg::TransferFailed { error, rejected: true, .. } if error == "no room"),
        "{report:?}"
    );
}

#[tokio::test]
async fn an_offer_denied_by_policy_ends_even_if_the_peer_never_reads() {
    let (sender, receiver) = Node::spawn_pair().await;
    receiver
        .mgr
        .change_config(SendConfigChange {
            consent: Some(SendConsentMode::Deny),
            ..Default::default()
        })
        .unwrap();
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    let _peer = sender.offer_without_reading(&receiver, offer, 0).await;

    let received = receiver.finished_transfer().await;

    assert_eq!(received.status, TransferStatus::Rejected);
}

#[rstest]
#[case::by_policy(SendConsentMode::Deny, "denied by consent policy")]
#[case::by_command(SendConsentMode::Prompt, "no room")]
#[tokio::test]
async fn the_sender_learns_why_it_was_refused(
    #[case] consent: SendConsentMode,
    #[case] reason: &str,
) {
    let (sender, receiver) = Node::spawn_pair().await;
    let change = SendConfigChange {
        consent: Some(consent),
        ..Default::default()
    };
    receiver.mgr.change_config(change).unwrap();
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    let sent = sender.mgr.send_file(&source, "receiver", None).await;
    if consent == SendConsentMode::Prompt {
        let id = &sent.unwrap()[0].transfer_id;
        receiver.wait_for_question(id).await;
        let refused = receiver.mgr.reject_pending(id, Some(reason.into())).await;
        refused.unwrap();
    }

    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Rejected, "{sent:?}");
    assert_eq!(sent.error.as_deref(), Some(reason));
}
