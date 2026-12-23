//! Tells the control plane about transfers without making them wait for it.

use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::mpsc::error::SendError;
use tokio::sync::{mpsc, watch};
use tunnet_common::ws::ClientMsg;

/// How many reports may wait before [`Reports::send_if_it_fits`] drops more,
const MAX_WAITING: usize = 1000;
/// and how much space they may take, as JSON.
const MAX_WAITING_BYTES: usize = 16 * 1024 * 1024;

type ClientTx = mpsc::Sender<ClientMsg>;

pub(super) struct Reports {
    client_tx: watch::Sender<Option<ClientTx>>,
    /// Offers and endings, in order. An inbound offer is only added if it fits,
    /// and its one end only if the offer was, whatever waits by then. So peers
    /// can exceed the limits by one end for each open transfer that was reported
    /// before. Files that this node sends are not limited.
    queue: mpsc::UnboundedSender<Queued>,
    /// What is in the queue or being handed over.
    waiting: Arc<Mutex<Waiting>>,
}

struct Queued {
    report: ClientMsg,
    size: usize,
}

#[derive(Default)]
struct Waiting {
    count: usize,
    bytes: usize,
}

impl Waiting {
    fn has_room_for(&self, size: usize) -> bool {
        self.count < MAX_WAITING && self.bytes.saturating_add(size) <= MAX_WAITING_BYTES
    }
}

impl Reports {
    /// Spawns the task that hands over the queued reports. It ends once this is
    /// dropped and the queue is empty.
    pub(super) fn start() -> Self {
        let (client_tx, client_rx) = watch::channel(None);
        let (queue, queue_rx) = mpsc::unbounded_channel();
        let waiting = Arc::<Mutex<Waiting>>::default();
        tokio::spawn(hand_over(queue_rx, client_rx, waiting.clone()));
        Self {
            client_tx,
            queue,
            waiting,
        }
    }

    pub(super) fn set_client_tx(&self, client_tx: ClientTx) {
        self.client_tx.send_replace(Some(client_tx));
    }

    /// Delivers `report` as soon as there is room for it, however much waits.
    /// Without a control plane, drops it.
    pub(super) fn send(&self, report: ClientMsg) {
        self.enqueue(report, |_, _| true);
    }

    /// Like [`Self::send`], but drops `report` and returns false if too much
    /// waits already.
    pub(super) fn send_if_it_fits(&self, report: ClientMsg) -> bool {
        self.enqueue(report, Waiting::has_room_for)
    }

    fn enqueue(&self, report: ClientMsg, admit: impl Fn(&Waiting, usize) -> bool) -> bool {
        if self.client_tx.borrow().is_none() {
            return true;
        }
        let size = json_size(&report);
        let mut waiting = self.waiting.lock();
        if !admit(&waiting, size) {
            return false;
        }
        waiting.count += 1;
        waiting.bytes += size;
        let _ = self.queue.send(Queued { report, size });
        true
    }

    /// Drops `report` unless it can leave now, behind the ones that wait.
    pub(super) fn send_now(&self, report: ClientMsg) {
        if self.waiting.lock().count > 0 {
            return;
        }
        if let Some(client_tx) = &*self.client_tx.borrow() {
            let _ = client_tx.try_send(report);
        }
    }
}

fn json_size(report: &ClientMsg) -> usize {
    struct Counter(usize);

    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut counter = Counter(0);
    // Neither the counter nor these messages can fail.
    let _ = serde_json::to_writer(&mut counter, report);
    counter.0
}

async fn hand_over(
    mut queue: mpsc::UnboundedReceiver<Queued>,
    mut client_rx: watch::Receiver<Option<ClientTx>>,
    waiting: Arc<Mutex<Waiting>>,
) {
    while let Some(Queued { mut report, size }) = queue.recv().await {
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
        let mut waiting = waiting.lock();
        waiting.count -= 1;
        waiting.bytes -= size;
    }
}
