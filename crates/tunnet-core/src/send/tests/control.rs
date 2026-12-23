//! Transfers that the control plane decides on, through the core driver.

use tokio::task::JoinHandle;
use tunnet_common::SnapshotDelta;
use tunnet_common::ws::ServerMsg;

use super::removals::{REMOVED, Trickle};
use super::*;
use crate::EffectiveConfigStore;
use crate::sync::{ManagedDriverCtx, ManagedRevisions, spawn_managed_driver};
use crate::ws_client::PendingControl;

/// The core driver of a node, with this test as its control plane.
struct Driver {
    commands: mpsc::Sender<ServerMsg>,
    client_tx: mpsc::Sender<ClientMsg>,
    routes: RoutingTable,
    version: u64,
    task: JoinHandle<()>,
}

impl Driver {
    fn spawn(node: &Node) -> Self {
        let inner = &node.mgr.inner;
        inner
            .pool
            .set_transport_auth(TransportAuth::managed(&node.routes));
        // Nothing listens there, so only this test sends commands.
        let pending = PendingControl::new(
            "http://127.0.0.1:9".into(),
            inner.self_endpoint_id.clone(),
            ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        );
        let commands = pending.server_tx.clone();
        let client_tx = pending.client_tx.clone();
        let ctx = ManagedDriverCtx {
            routes: node.routes.clone(),
            acl: inner.acl.clone(),
            revisions: Arc::new(ManagedRevisions::new(1, 1)),
            paths: StatePaths::from_dir(node.tmp.path().join("state")),
            network_id: Uuid::nil(),
            self_endpoint_id: inner.self_endpoint_id.clone(),
            self_hostname: "receiver".into(),
            agent_version: "test",
            poll_secs: 30,
            poll_client: None,
            #[cfg(feature = "serve")]
            serves: None,
            #[cfg(feature = "tunnel")]
            tunnels: None,
            send: Some(node.mgr.clone()),
            tunnel_pool: None,
            pool: Some(inner.pool.clone()),
            effective_config: Some(EffectiveConfigStore::new()),
        };
        Self {
            commands,
            client_tx,
            routes: node.routes.clone(),
            version: 1,
            task: spawn_managed_driver(pending, ctx),
        }
    }

    async fn command(&self, command: ServerMsg) {
        self.commands.send(command).await.unwrap();
    }

    async fn accept(&self, transfer_id: &str) {
        let transfer_id = transfer_id.into();
        self.command(ServerMsg::AcceptTransfer { transfer_id })
            .await;
    }

    async fn reject(&self, transfer_id: &str) {
        let transfer_id = transfer_id.into();
        let reason = Some("no room".into());
        self.command(ServerMsg::RejectTransfer {
            transfer_id,
            reason,
        })
        .await;
    }

    /// Removes `peers`, and returns once the driver has applied that. It takes
    /// commands in order, so it is done with the earlier ones by then.
    async fn remove(&mut self, peers: &[&Node]) {
        self.version += 1;
        let version = self.version;
        let ids = peers.iter().map(|p| p.mgr.inner.self_endpoint_id.clone());
        let mut changes = self.routes.subscribe_changes();
        self.command(ServerMsg::Delta(SnapshotDelta {
            added: vec![],
            removed: ids.collect(),
            version,
        }))
        .await;
        let applied = changes.wait_for(|applied| *applied == version);
        tokio::time::timeout(Duration::from_secs(20), applied)
            .await
            .expect("the driver applies the change of members")
            .unwrap();
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn a_removal_applies_while_a_transfer_from_that_peer_runs() {
    let transfer = Trickle::offer().await;
    let Trickle {
        sender, receiver, ..
    } = &transfer;
    let mut driver = Driver::spawn(receiver);
    transfer.start(driver.accept(&transfer.id)).await;
    let running = receiver.mgr.list_active().pop().expect("it runs");
    assert_eq!(running.status, TransferStatus::Transferring);

    driver.remove(&[sender]).await;

    assert!(receiver.routes.peers().is_empty());
    transfer.serve_the_rest();
    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(REMOVED));
    assert_eq!(receiver.received(), []);
}

#[tokio::test]
async fn the_driver_does_not_wait_for_a_peer_that_never_reads_a_refusal() {
    let (sender, receiver) = Node::spawn_pair().await;
    receiver.ask_before_receiving();
    let mut driver = Driver::spawn(&receiver);
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    let id = offer.transfer_id.clone();
    let _peer = sender.offer_without_reading(&receiver, offer, 0).await;
    receiver.wait_for_question(&id).await;

    // The clock then only moves on when everything waits.
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    driver.reject(&id).await;
    driver.remove(&[]).await;

    let waited = started.elapsed();
    assert!(waited < ANSWER_TIMEOUT, "{waited:?}");
    let received = receiver.mgr.list_history().pop().expect("it has ended");
    assert_eq!(received.status, TransferStatus::Rejected);
}

#[rstest]
#[case::aborted(false)]
#[case::told_to_enroll_again(true)]
#[tokio::test]
async fn a_download_ends_with_the_driver_that_started_it(#[case] enroll: bool) {
    let transfer = Trickle::offer().await;
    let receiver = &transfer.receiver;
    let driver = Driver::spawn(receiver);
    transfer.start(driver.accept(&transfer.id)).await;

    if enroll {
        let reason = "the key has changed".into();
        driver.command(ServerMsg::ForceReenroll { reason }).await;
    } else {
        driver.task.abort();
    }

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    let reason = "the transfer was interrupted";
    assert_eq!(received.error.as_deref(), Some(reason));
    assert_eq!(receiver.received(), []);
    let sent = transfer.sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Failed);
}

/// Only the first command about an offer counts, whatever else comes while it
/// is carried out.
#[rstest]
#[case::accepted(true, TransferStatus::Completed)]
#[case::refused(false, TransferStatus::Rejected)]
#[tokio::test]
async fn a_transfer_is_decided_on_once(#[case] accept: bool, #[case] status: TransferStatus) {
    let transfer = Trickle::offer().await;
    let receiver = &transfer.receiver;
    let (client_tx, mut client_rx) = mpsc::channel(1000);
    receiver.mgr.set_client_tx(client_tx);
    let mut driver = Driver::spawn(receiver);
    // Before the driver takes the first, so that it finds them in a row.
    for accept in [accept, true, false, true] {
        match accept {
            true => driver.accept(&transfer.id).await,
            false => driver.reject(&transfer.id).await,
        }
    }
    transfer.serve_the_rest();
    driver.remove(&[]).await;

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, status, "{received:?}");
    let files = usize::from(status == TransferStatus::Completed);
    assert_eq!(receiver.received().len(), files);
    let sent = transfer.sender.finished_transfer().await;
    assert_eq!(sent.status, status, "{sent:?}");
    let mut endings = 0;
    while let Ok(report) = client_rx.try_recv() {
        endings += usize::from(!matches!(report, ClientMsg::TransferProgress { .. }));
    }
    assert_eq!(endings, 1);
}

/// While the control plane is out of reach, the reports of a few transfers fill
/// the channel to it, and members change by polling only.
#[rstest]
#[case::heartbeat(None)]
#[case::ping(Some(ServerMsg::Ping { nonce: 1 }))]
#[case::settings(Some(ServerMsg::AgentConfigUpdate { policy: Default::default() }))]
#[case::file_that_cannot_be_sent(Some(ServerMsg::SendFile {
    transfer_id: "photo".into(),
    path: "/does/not/exist".into(),
    target: "sender".into(),
    message: None,
}))]
#[tokio::test]
async fn the_driver_does_not_wait_for_room_to_report(#[case] command: Option<ServerMsg>) {
    let (sender, receiver) = Node::spawn_pair().await;
    let mut driver = Driver::spawn(&receiver);
    driver.remove(&[]).await;
    let filler = || ClientMsg::Pong { nonce: 0 };
    while driver.client_tx.try_send(filler()).is_ok() {}

    match command {
        Some(command) => driver.command(command).await,
        None => {
            tokio::time::pause();
            tokio::time::sleep(Duration::from_secs(20)).await;
            tokio::time::resume();
        }
    }

    driver.remove(&[&sender]).await;
    assert!(receiver.routes.peers().is_empty());
}

#[tokio::test]
async fn the_control_plane_hears_of_a_file_that_cannot_be_sent() {
    let (_sender, receiver) = Node::spawn_pair().await;
    let (client_tx, mut client_rx) = mpsc::channel(16);
    receiver.mgr.set_client_tx(client_tx);
    let driver = Driver::spawn(&receiver);

    let path = "/does/not/exist".into();
    driver
        .command(ServerMsg::SendFile {
            transfer_id: "photo".into(),
            path,
            target: "sender".into(),
            message: None,
        })
        .await;

    let report = tokio::time::timeout(Duration::from_secs(20), client_rx.recv()).await;
    let report = report.expect("a report").unwrap();
    assert!(
        matches!(&report, ClientMsg::TransferFailed { transfer_id, rejected: false, .. } if transfer_id == "photo"),
        "{report:?}"
    );
}
