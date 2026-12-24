//! Opens the store that has the content of the documents.
//!
//! Losing some of it can cost a network its members, so nothing is deleted while
//! a document is open: iroh-docs cannot protect what arrives during a deletion.
//! Only what earlier versions kept here as well goes, and only before that.

use std::collections::HashSet;

use anyhow::Context;
use iroh_blobs::Hash;
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::store::fs::options::InlineOptions;
use iroh_docs::store::Store;

use crate::blob_store::CollectedStore;
use crate::state::{DirectState, StatePaths};

/// No document may be open yet.
pub(crate) async fn open_document_content(
    paths: &StatePaths,
    networks: &[DirectState],
) -> anyhow::Result<FsStore> {
    let collected = CollectedStore::open(&paths.blobs_dir(), InlineOptions::default()).await?;
    let deleted = match content_of_documents(paths, networks) {
        Ok(needed) => collected.delete_old_transfers(needed).await,
        Err(error) => Err(error),
    };
    if let Err(error) = deleted {
        tracing::warn!(error = %format_args!("{error:#}"), "leaving the files of old transfers in the store");
    }
    // Without `collected`, nothing can be deleted any more.
    Ok(collected.store().clone())
}

/// What any document refers to, also one of a network that fails to start or was
/// left. Fails if the document of a network is missing: its content may be all
/// that is left of it.
fn content_of_documents(
    paths: &StatePaths,
    networks: &[DirectState],
) -> anyhow::Result<HashSet<Hash>> {
    let path = paths.docs_root_dir().join("docs.redb");
    let mut documents = HashSet::new();
    let mut content = HashSet::new();
    if path.exists() {
        let mut store = Store::persistent(&path).context("open the documents")?;
        for document in store.list_namespaces()? {
            documents.insert(document?.0.to_string());
        }
        content = store.content_hashes()?.collect::<anyhow::Result<_>>()?;
    }
    for network in networks {
        if let Some(document) = &network.namespace_id
            && !documents.contains(document)
        {
            anyhow::bail!("the document of '{}' is missing", network.network_name);
        }
    }
    Ok(content)
}
