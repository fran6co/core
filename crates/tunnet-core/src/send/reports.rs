//! Tells the control plane about transfers without making them wait for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc::error::SendError;
use tokio::sync::{mpsc, watch};
use tunnet_common::ws::ClientMsg;

/// How many reports may wait before those without a transfer are dropped.
const MANY: usize = 1000;

type ClientTx = mpsc::Sender<ClientMsg>;

pub(super) struct Reports {
    client_tx: watch::Sender<Option<ClientTx>>,
    /// Offers and endings, in order. Unbounded, but each transfer adds at most
    /// two, and its record stays in memory anyway.
    queue: mpsc::UnboundedSender<ClientMsg>,
    /// How many of them have not left yet.
    queued: Arc<AtomicUsize>,
}

impl Reports {
    /// Spawns the task that hands over the queued reports. It ends once this is
    /// dropped and the queue is empty.
    pub(super) fn start() -> Self {
        let (client_tx, client_rx) = watch::channel(None);
        let (queue, queue_rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        tokio::spawn(hand_over(queue_rx, client_rx, queued.clone()));
        Self {
            client_tx,
            queue,
            queued,
        }
    }

    pub(super) fn set_client_tx(&self, client_tx: ClientTx) {
        self.client_tx.send_replace(Some(client_tx));
    }

    /// Delivers `report` as soon as there is room for it. Without a control
    /// plane, drops it.
    pub(super) fn send(&self, report: ClientMsg) {
        if self.client_tx.borrow().is_some() {
            self.queued.fetch_add(1, Ordering::Relaxed);
            let _ = self.queue.send(report);
        }
    }

    /// Like [`Self::send`], for a report that no transfer limits the number of.
    pub(super) fn send_unless_many(&self, report: ClientMsg) {
        if self.queued.load(Ordering::Relaxed) < MANY {
            self.send(report);
        }
    }

    /// Drops `report` unless there is room for it now, behind the queued ones.
    pub(super) fn send_if_room(&self, report: ClientMsg) {
        if self.queued.load(Ordering::Relaxed) > 0 {
            return;
        }
        if let Some(client_tx) = &*self.client_tx.borrow() {
            let _ = client_tx.try_send(report);
        }
    }
}

async fn hand_over(
    mut queue: mpsc::UnboundedReceiver<ClientMsg>,
    mut client_rx: watch::Receiver<Option<ClientTx>>,
    queued: Arc<AtomicUsize>,
) {
    while let Some(mut report) = queue.recv().await {
        loop {
            let client_tx = client_rx.borrow_and_update().clone();
            let Some(client_tx) = client_tx else { break };
            match client_tx.send(report).await {
                Ok(()) => break,
                Err(SendError(unsent)) => report = unsent,
            }
            // The agent opens a new channel when it restarts its control actor.
            if client_rx.changed().await.is_err() {
                return;
            }
        }
        queued.fetch_sub(1, Ordering::Relaxed);
    }
}
