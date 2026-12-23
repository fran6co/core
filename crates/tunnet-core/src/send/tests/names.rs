//! Very long names that a peer chose.

use std::io::Write;

use super::*;

/// Checks that little is left of a name made of many `é`.
pub(super) fn assert_short(text: &str) {
    let quoted = text.matches('é').count();
    assert!(quoted < 200, "{quoted} characters of it: {text:.200}");
}

/// Collects what this crate logs on the current thread.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("tunnet_core::send=trace")
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().clone()).unwrap()
    }
}

#[tokio::test]
async fn a_very_long_unsafe_name_is_shortened_wherever_it_is_quoted() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = mpsc::channel(16);
    receiver.mgr.set_client_tx(client_tx);
    let name = format!("../{}", "é".repeat(400_000));
    let (offer, _) = sender.directory_offer(&[(&name, "bad")]).await;
    let (log, _logging) = Log::start();

    let done = sender.offer(&receiver, offer).await;

    let answered = done.error.expect("a reason");
    assert!(
        answered.starts_with("unsafe file name \"../éé"),
        "{answered:.200}"
    );
    assert!(
        answered.ends_with("it has a `.` or `..` component"),
        "{answered:.200}"
    );
    assert_short(&answered);
    let recorded = receiver.finished_transfer().await.error;
    assert_eq!(recorded, Some(answered.clone()));
    let reported = loop {
        if let ClientMsg::TransferFailed { error, .. } = client_rx.recv().await.unwrap() {
            break error;
        }
    };
    assert_eq!(reported, answered);
    while !log.text().contains("accept offer failed") {
        tokio::task::yield_now().await;
    }
    assert_short(&log.text());
}

#[rstest]
#[case::file(None)]
#[case::directory(Some("x"))]
#[case::file_in_a_directory(Some("LONG"))]
#[case::directory_in_a_directory(Some("LONG/x"))]
#[tokio::test]
async fn a_name_too_long_for_the_disk_is_shortened_in_the_reason(#[case] entry: Option<&str>) {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let long = "é".repeat(400_000);
    let (offer, hash) = match entry {
        None => node.file_offer(&long, "x").await,
        Some(entry) => {
            let entry = entry.replace("LONG", &long);
            let (mut offer, hash) = node.directory_offer(&[(&entry, "x")]).await;
            if entry == "x" {
                offer.file_name = long;
            }
            (offer, hash)
        }
    };

    let error = node.mgr.export_to_inbox(&offer, hash).await.unwrap_err();

    let error = anyhow::Error::from(error);
    let reason = format!("{error:#}");
    assert!(reason.contains("éé"), "{reason:.200}");
    assert_short(&reason);
    assert_short(&format!("{error:?}"));
    assert_eq!(node.received(), []);
}

/// A peer that answers `offer` with a decision, if `decides`, and then with an
/// offer.
async fn answer_with_an_offer(endpoint: Endpoint, offer: TransferOffer, decides: bool) {
    let conn = endpoint.accept().await.unwrap().await.unwrap();
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    read_wire(&mut recv).await.unwrap();
    if decides {
        let accepted = SendWireMsg::Decision(TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: true,
            reason: None,
        });
        write_wire(&mut send, &accepted).await.unwrap();
    }
    write_wire(&mut send, &SendWireMsg::Offer(offer))
        .await
        .unwrap();
    conn.closed().await;
}

#[rstest]
#[case::instead_of_a_decision(false)]
#[case::instead_of_the_final_answer(true)]
#[tokio::test]
async fn a_receiver_cannot_put_a_very_long_name_in_the_senders_reason(#[case] decides: bool) {
    let lookup = MemoryLookup::new();
    let sender = Node::spawn(&lookup).await;
    let receiver = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(vec![SEND_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    lookup.add_endpoint_info(receiver.addr());
    let peer = receiver.id();
    let (offer, hash) = sender.file_offer("photo.jpg", "pixels").await;
    let answer = TransferOffer {
        file_name: "é".repeat(400_000),
        ..offer.clone()
    };
    let answering = tokio::spawn(answer_with_an_offer(receiver, answer, decides));

    let ended = sender
        .mgr
        .run_outbound(peer, offer, "tag".into(), hash, SendBlobFormat::Blob)
        .await;

    assert_short(&format!("{:?}", ended.unwrap_err()));
    answering.abort();
}
