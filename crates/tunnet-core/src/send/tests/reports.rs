//! What the control plane hears about transfers.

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
