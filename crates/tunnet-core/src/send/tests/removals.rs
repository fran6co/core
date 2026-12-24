//! A sender that is removed from the network.

use super::*;
use crate::direct::AuthCache;

pub(super) const REMOVED: &str = "the sender was removed from the network";

/// A file of many blocks, offered by a sender that serves one block per permit.
pub(super) struct Trickle {
    pub(super) sender: Node,
    pub(super) receiver: Node,
    pub(super) blocks: Arc<Semaphore>,
    pub(super) id: String,
}

impl Trickle {
    /// Leaves the offer pending.
    pub(super) async fn offer() -> Self {
        Self::offer_after(async |_, _| {}).await
    }

    /// Like [`Self::offer`], once `prepare` has run on the sender and the receiver.
    pub(super) async fn offer_after(prepare: impl AsyncFnOnce(&Node, &Node)) -> Self {
        let content = "0123456789abcdef".repeat(64 * 1024);
        Self::offer_what(prepare, |source| std::fs::write(source, content).unwrap()).await
    }

    /// Like [`Self::offer_after`], with what `create` puts at the path it gets.
    pub(super) async fn offer_what(
        prepare: impl AsyncFnOnce(&Node, &Node),
        create: impl FnOnce(&Path),
    ) -> Self {
        let blocks = Arc::new(Semaphore::new(0));
        let serving = Serving::WhenAllowed(blocks.clone());
        let (sender, receiver) = Node::spawn_pair_with_sender(serving).await;
        prepare(&sender, &receiver).await;
        receiver.ask_before_receiving();
        let source = sender.tmp.path().join("photo.jpg");
        create(&source);
        let sent = sender.mgr.send_file(&source, "receiver", None).await;
        let id = sent.unwrap()[0].transfer_id.clone();
        receiver.wait_for_question(&id).await;
        Self {
            sender,
            receiver,
            blocks,
            id,
        }
    }

    /// Runs `accept`, and returns once some of the file has arrived.
    pub(super) async fn start(&self, accept: impl Future<Output = ()>) {
        let (events_tx, mut events) = tokio::sync::broadcast::channel(1000);
        self.receiver.mgr.set_events_tx(events_tx);
        self.blocks.add_permits(3);
        accept.await;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let event = events.recv().await.unwrap();
                if matches!(event, LocalEvent::TransferProgress { bytes, .. } if bytes > 0) {
                    break;
                }
            }
        })
        .await
        .expect("the download starts");
    }

    pub(super) fn serve_the_rest(&self) {
        self.blocks.add_permits(10_000);
    }
}

impl Node {
    fn remove_all_peers(&self) {
        self.routes.replace_network(
            Uuid::nil(),
            &[],
            &DnsConfig::default(),
            "test",
            &self.mgr.inner.self_endpoint_id,
            2,
        );
    }
}

#[rstest]
#[case::managed(false)]
#[case::direct(true)]
#[tokio::test]
async fn a_removal_of_the_sender_ends_the_download(#[case] direct: bool) {
    let transfer = Trickle::offer().await;
    let receiver = &transfer.receiver;
    let sender_id = &transfer.sender.mgr.inner.self_endpoint_id;
    let auth = AuthCache::new();
    if direct {
        auth.insert(sender_id.clone(), Uuid::nil());
        receiver
            .mgr
            .set_transport_auth(TransportAuth::direct(&auth, &receiver.routes));
    }
    let accept = async {
        let (mgr, id) = (receiver.mgr.clone(), transfer.id.clone());
        tokio::spawn(async move { mgr.accept_pending(&id).await });
    };
    transfer.start(accept).await;

    auth.remove_network(sender_id, Uuid::nil());
    receiver.remove_all_peers();
    transfer.serve_the_rest();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(REMOVED));
    assert_eq!(receiver.received(), []);
    let sent = transfer.sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Failed);
}

#[tokio::test]
async fn an_offer_of_a_removed_sender_can_no_longer_be_accepted() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;

    receiver.remove_all_peers();
    let accepted = receiver.mgr.accept_pending(&id).await;

    assert_eq!(receiver.received(), []);
    accepted.expect_err("the sender is no longer a member");
    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(REMOVED));
}
