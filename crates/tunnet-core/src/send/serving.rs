//! Hands out the content that peers ask for.

use iroh::endpoint::Connection;
use iroh_blobs::api::Store;
use iroh_blobs::api::blobs::BlobStatus;
use iroh_blobs::protocol::Request;
use iroh_blobs::provider::events::EventSender;
use iroh_blobs::provider::{StreamPair, handle_get};

use super::SendManager;
use crate::blob_store::MAX_LIST_BYTES;

impl SendManager {
    /// Answers every request on `conn`, from the store that has the content.
    pub(super) async fn serve(&self, conn: Connection, events: EventSender) {
        while let Ok(request) = StreamPair::accept(&conn, events.clone()).await {
            let mgr = self.clone();
            tokio::spawn(async move {
                if let Err(error) = mgr.answer(request).await {
                    tracing::debug!(%error, "a peer did not get what it asked for");
                }
            });
        }
    }

    async fn answer(&self, mut stream: StreamPair) -> anyhow::Result<()> {
        let request = stream.read_request().await?;
        let Request::Get(request) = request else {
            anyhow::bail!("no node of this network asks like that");
        };
        // Until the peer has it all, even if the transfer ends here before.
        let offers = self.inner.content.offers_of(request.hash);
        // A document may have the list of a directory, but never its files.
        let store = match offers.is_empty() {
            true => self.store_with(request.hash).await?,
            false => self.inner.content.store().as_ref().clone(),
        };
        // The library reads all of it to look up the files.
        let status = store.blobs().status(request.hash).await?;
        let may_be_list = matches!(status, BlobStatus::Complete { size } if size <= MAX_LIST_BYTES);
        anyhow::ensure!(
            may_be_list || request.ranges.is_blob(),
            "this is no directory"
        );
        handle_get(stream, store, request).await?;
        Ok(())
    }

    /// For content that no transfer offers.
    async fn store_with(&self, hash: iroh_blobs::Hash) -> anyhow::Result<Store> {
        let documents = self.inner.documents.lock().clone();
        if let Some(documents) = documents
            && documents.has(hash).await?
        {
            return Ok(documents);
        }
        Ok(self.inner.content.store().as_ref().clone())
    }
}
