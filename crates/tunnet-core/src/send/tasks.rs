//! Carries out what the control plane decides about offers.

use tokio::task::JoinSet;

use super::SendManager;

/// How many downloads, and how many refusals, run at once.
const MAX_TASKS: usize = 64;

/// Accepts and refuses offers without holding up its owner. Each command takes
/// effect in the order it is given; only the exchange with the sender runs on.
/// Dropping this stops what still runs.
pub struct TransferTasks {
    send: SendManager,
    downloads: JoinSet<()>,
    refusals: JoinSet<()>,
}

impl TransferTasks {
    pub fn new(send: SendManager) -> Self {
        Self {
            send,
            downloads: JoinSet::new(),
            refusals: JoinSet::new(),
        }
    }

    pub fn accept(&mut self, transfer_id: &str) {
        if !has_room(&mut self.downloads) {
            tracing::warn!(%transfer_id, "too many transfers at once; the offer stays pending");
            return;
        }
        match self.send.accept(transfer_id) {
            Ok(receiving) => {
                let transfer_id = transfer_id.to_string();
                self.downloads.spawn(async move {
                    if let Err(error) = receiving.await {
                        tracing::warn!(?error, %transfer_id, "an accepted transfer failed");
                    }
                });
            }
            Err(error) => tracing::warn!(%error, "cannot accept a transfer"),
        }
    }

    pub fn reject(&mut self, transfer_id: &str, reason: Option<String>) {
        match self.send.refuse(transfer_id, reason) {
            Ok(telling) if has_room(&mut self.refusals) => {
                self.refusals.spawn(telling);
            }
            Ok(_) => {
                tracing::debug!(%transfer_id, "too many refusals at once; the sender gets no reason");
            }
            Err(error) => tracing::warn!(%error, "cannot refuse a transfer"),
        }
    }

    /// Stops what still runs, and returns once it has ended.
    pub async fn stop(&mut self) {
        self.downloads.shutdown().await;
        self.refusals.shutdown().await;
    }
}

fn has_room(tasks: &mut JoinSet<()>) -> bool {
    while let Some(ended) = tasks.try_join_next() {
        if let Err(error) = ended {
            tracing::error!(%error, "a transfer task broke off");
        }
    }
    tasks.len() < MAX_TASKS
}
