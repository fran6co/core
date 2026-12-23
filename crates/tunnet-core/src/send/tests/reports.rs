//! What the control plane hears about transfers.

use super::removals::Trickle;
use super::*;

/// The way to a control plane that takes nothing yet, with no room left.
fn full_channel() -> (mpsc::Sender<ClientMsg>, mpsc::Receiver<ClientMsg>) {
    let (client_tx, client_rx) = mpsc::channel(1);
    client_tx.try_send(ClientMsg::Pong { nonce: 0 }).unwrap();
    (client_tx, client_rx)
}

/// The reports up to the one that ends a transfer.
async fn reports(client_rx: &mut mpsc::Receiver<ClientMsg>) -> Vec<&'static str> {
    let mut reports = Vec::new();
    loop {
        let report = tokio::time::timeout(Duration::from_secs(20), client_rx.recv()).await;
        let report = match report.expect("the last report arrives").unwrap() {
            ClientMsg::Pong { .. } => "pong",
            ClientMsg::TransferOffer { .. } => "offer",
            ClientMsg::TransferProgress { .. } => "progress",
            ClientMsg::TransferComplete { .. } => "complete",
            ClientMsg::TransferFailed { .. } => "failed",
            other => panic!("unexpected {other:?}"),
        };
        reports.push(report);
        if matches!(report, "complete" | "failed") {
            return reports;
        }
    }
}

#[tokio::test]
async fn a_download_completes_while_no_report_can_leave() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;
    let (client_tx, mut client_rx) = full_channel();
    receiver.mgr.set_client_tx(client_tx);

    let mgr = receiver.mgr.clone();
    let accepting = tokio::spawn(async move { mgr.accept_pending(&id).await });

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    accepting.await.unwrap().unwrap();
    assert_eq!(receiver.received(), [file("inbox/photo.jpg", "pixels")]);
    assert_eq!(reports(&mut client_rx).await, ["pong", "complete"]);
}

#[tokio::test]
async fn an_offer_is_taken_while_no_report_can_leave() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = full_channel();
    receiver.mgr.set_client_tx(client_tx);
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;

    let done = tokio::time::timeout(Duration::from_secs(20), sender.offer(&receiver, offer))
        .await
        .expect("the offer is answered");

    assert_eq!(done.status, "completed");
    assert_eq!(reports(&mut client_rx).await, ["pong", "offer", "complete"]);
}

#[tokio::test]
async fn sending_a_file_does_not_wait_for_the_control_plane() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = full_channel();
    sender.mgr.set_client_tx(client_tx);
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    let sending = sender.mgr.send_file(&source, "receiver", None);
    tokio::time::timeout(Duration::from_secs(20), sending)
        .await
        .expect("sending returns")
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    assert_eq!(reports(&mut client_rx).await, ["pong", "offer", "complete"]);
}

#[tokio::test]
async fn the_last_report_waits_for_a_new_way_to_the_control_plane() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;
    let (client_tx, client_rx) = mpsc::channel(1);
    receiver.mgr.set_client_tx(client_tx);
    drop(client_rx);

    receiver.mgr.accept_pending(&id).await.unwrap();
    let (client_tx, mut client_rx) = mpsc::channel(16);
    receiver.mgr.set_client_tx(client_tx);

    assert_eq!(reports(&mut client_rx).await, ["complete"]);
}

/// Refuses `count` offers in a row, each with a message of `message_len` bytes.
/// They share one id, which is free again after each refusal.
async fn refuse_offers(sender: &Node, receiver: &Node, count: usize, message_len: usize) {
    let change = SendConfigChange {
        consent: Some(SendConsentMode::Deny),
        ..Default::default()
    };
    receiver.mgr.change_config(change).unwrap();
    let (mut offer, _) = sender.file_offer("spam.jpg", "pixels").await;
    offer.message = Some("x".repeat(message_len));
    for _ in 0..count {
        let peer = sender.offer_without_reading(receiver, offer.clone(), 1000);
        let (_conn, _send, mut answer) = peer.await;
        let answer = read_wire(&mut answer).await.unwrap();
        assert!(
            matches!(&answer, SendWireMsg::Decision(decision) if !decision.accepted),
            "{answer:?}"
        );
    }
}

#[rstest]
#[case::large(20, 1_000_000)]
#[case::many(600, 0)]
#[tokio::test]
async fn what_offers_make_wait_is_limited(#[case] count: usize, #[case] message_len: usize) {
    const MAX_BYTES: usize = 16 * 1024 * 1024;
    const MAX_REPORTS: usize = 1000;
    let (sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = mpsc::channel(1);
    receiver.mgr.set_client_tx(client_tx.clone());
    let known = pending_offer(&sender, &receiver).await;
    let report = client_rx.recv().await.unwrap();
    assert!(matches!(report, ClientMsg::TransferOffer { .. }));
    client_tx.try_send(ClientMsg::Pong { nonce: 0 }).unwrap();

    refuse_offers(&sender, &receiver, count, message_len).await;
    receiver.mgr.reject_pending(&known, None).await.unwrap();

    assert!(matches!(
        client_rx.recv().await,
        Some(ClientMsg::Pong { .. })
    ));
    let (mut waited, mut bytes) = (0, 0);
    loop {
        // An offer comes with its end, or not at all.
        match client_rx.recv().await.unwrap() {
            ClientMsg::TransferOffer { message, .. } => bytes += message.unwrap().len(),
            ClientMsg::TransferFailed { transfer_id, .. } if transfer_id == known => break,
            other => panic!("unexpected {other:?}"),
        }
        waited += 2;
        let end = client_rx.recv().await.unwrap();
        assert!(matches!(end, ClientMsg::TransferFailed { .. }), "{end:?}");
    }
    assert!(waited > 0);
    assert!(waited <= MAX_REPORTS, "{waited} reports waited");
    assert!(bytes <= MAX_BYTES, "{bytes} bytes waited");
}

#[tokio::test]
async fn an_offer_whose_report_does_not_fit_goes_on_unreported() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = full_channel();
    receiver.mgr.set_client_tx(client_tx);
    refuse_offers(&sender, &receiver, 20, 1_000_000).await;
    let change = SendConfigChange {
        consent: Some(SendConsentMode::AutoAccept),
        ..Default::default()
    };
    receiver.mgr.change_config(change).unwrap();
    let (mut offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    offer.message = Some("x".repeat(1_000_000));
    let unreported = offer.transfer_id.clone();

    let done = sender.offer(&receiver, offer).await;

    assert_eq!(done.status, "completed");
    assert_eq!(receiver.received(), [file("inbox/photo.jpg", "pixels")]);
    // Once there is room again, offers are reported as before.
    receiver.mgr.report_unsent("last".into(), "x".into());
    let (offer, _) = sender.file_offer("other.jpg", "pixels").await;
    let reported = offer.transfer_id.clone();
    let mut heard = Vec::new();
    let mut offer = Some(offer);
    loop {
        match client_rx.recv().await.unwrap() {
            ClientMsg::TransferOffer { transfer_id, .. } => heard.push(transfer_id),
            ClientMsg::TransferFailed { transfer_id, .. } if transfer_id == "last" => {
                let offer = offer.take().unwrap();
                assert_eq!(sender.offer(&receiver, offer).await.status, "completed");
            }
            ClientMsg::TransferComplete { transfer_id, .. } => {
                heard.push(transfer_id);
                if heard.ends_with(&[reported.clone(), reported.clone()]) {
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(!heard.contains(&unreported), "reported after all");
}

#[tokio::test]
async fn an_unreported_offer_stays_so_when_there_is_room_again() {
    let (client_tx, mut client_rx) = mpsc::channel(1);
    let mut known = None;
    let transfer = Trickle::offer_after(async |sender, receiver| {
        receiver.mgr.set_client_tx(client_tx);
        receiver.ask_before_receiving();
        // On a connection of its own: each takes one offer.
        let (offer, _) = sender.file_offer("known.jpg", "pixels").await;
        let id = offer.transfer_id.clone();
        let peer = sender.offer_without_reading(receiver, offer, 1000).await;
        receiver.wait_for_question(&id).await;
        known = Some((id, peer));
        // Leaves no room for a report of any size.
        refuse_offers(sender, receiver, 600, 0).await;
    })
    .await;
    let (known, _peer) = known.unwrap();
    let refused = transfer.receiver.mgr.reject_pending(&known, None).await;
    refused.unwrap();
    // The last one that waits.
    while !matches!(
        client_rx.recv().await.unwrap(),
        ClientMsg::TransferFailed { transfer_id, .. } if transfer_id == known
    ) {}

    let receiver = &transfer.receiver;
    let accept = async {
        let (mgr, id) = (receiver.mgr.clone(), transfer.id.clone());
        tokio::spawn(async move { mgr.accept_pending(&id).await });
    };
    transfer.start(accept).await;
    transfer.serve_the_rest();
    let received = receiver.finished(&transfer.id).await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");

    receiver.mgr.report_unsent("last".into(), "x".into());
    let report = client_rx.recv().await.unwrap();
    assert!(
        matches!(&report, ClientMsg::TransferFailed { transfer_id, .. } if transfer_id == "last"),
        "{report:?}"
    );
}
