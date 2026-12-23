use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::protocol::{AcceptError, Router};
use tunnet_common::policy::PolicyBundle;

use super::*;
use crate::acl::SelfIdentity;

#[derive(Debug, Clone, Copy)]
enum SendProtocol {
    Offers,
    Blobs,
}

#[derive(Clone)]
struct SendHandler {
    mgr: SendManager,
    protocol: SendProtocol,
}

impl std::fmt::Debug for SendHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.protocol.fmt(f)
    }
}

impl ProtocolHandler for SendHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match self.protocol {
            SendProtocol::Offers => self.mgr.handle_offer_connection(conn).await,
            SendProtocol::Blobs => self.mgr.handle_blobs_connection(conn).await,
        }
        Ok(())
    }
}

/// A transfer manager on a real endpoint. Its inbox is `area/inbox`, so
/// `area` shows anything that lands next to the inbox instead of in it.
struct Node {
    tmp: tempfile::TempDir,
    mgr: SendManager,
    _router: Router,
}

impl Node {
    async fn spawn(lookup: &MemoryLookup) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let endpoint_hex = endpoint.id().to_string();
        let routes = RoutingTable::new();
        let acl = AclEngine::new(
            SelfIdentity {
                endpoint_hex: endpoint_hex.clone(),
                ip: "10.0.0.1".parse().unwrap(),
                tags: vec![],
                network: "test".into(),
            },
            routes.clone(),
            PolicyBundle::default(),
        );
        let mgr = SendManager::open(
            tmp.path().join("blobs"),
            ConnPool::new(endpoint.clone(), SEND_ALPN),
            routes.clone(),
            acl,
            endpoint_hex,
            SendConfig {
                consent: SendConsentMode::AutoAccept,
                inbox_path: tmp.path().join("area/inbox"),
                pin_blobs: false,
            },
        )
        .await
        .unwrap();
        let handler = |protocol| SendHandler {
            mgr: mgr.clone(),
            protocol,
        };
        let _router = Router::builder(endpoint)
            .accept(SEND_ALPN, handler(SendProtocol::Offers))
            .accept(iroh_blobs::ALPN, handler(SendProtocol::Blobs))
            .spawn();
        Self { tmp, mgr, _router }
    }

    /// Everything under `area`, with file contents, except `area/inbox` itself.
    fn received(&self) -> Vec<(String, Option<String>)> {
        fn walk(root: &Path, dir: &Path, found: &mut Vec<(String, Option<String>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_str().unwrap())
                    .collect::<Vec<_>>()
                    .join("/");
                if path.is_dir() {
                    if name != "inbox" {
                        found.push((name, None));
                    }
                    walk(root, &path, found);
                } else {
                    let text = std::fs::read_to_string(&path).unwrap();
                    found.push((name, Some(text)));
                }
            }
        }
        let area = self.tmp.path().join("area");
        let mut found = Vec::new();
        walk(&area, &area, &mut found);
        found.sort();
        found
    }

    /// Offers this node a directory whose names a hostile sender chose freely.
    async fn directory_offer(&self, entries: &[(&str, &str)]) -> (TransferOffer, Hash) {
        let store = &self.mgr.inner.store;
        let mut collection = Collection::default();
        for (name, text) in entries {
            let tag = store.add_bytes(text.to_string()).await.unwrap();
            collection.push(name.to_string(), tag.hash);
        }
        let hash = collection.store(store.as_ref()).await.unwrap().hash();
        let offer = TransferOffer {
            transfer_id: Uuid::new_v4().to_string(),
            hash: hash.to_hex(),
            format: SendBlobFormat::HashSeq,
            file_name: "photos".into(),
            size: 0,
            sender_endpoint_id: self.mgr.inner.self_endpoint_id.clone(),
            message: None,
            is_directory: true,
        };
        (offer, hash)
    }
}

fn file(name: &str, text: &str) -> (String, Option<String>) {
    (name.into(), Some(text.into()))
}

fn directory(name: &str) -> (String, Option<String>) {
    (name.into(), None)
}

#[tokio::test]
async fn opening_a_manager_uses_the_given_inbox_and_leaves_the_real_one_alone() {
    let real_inbox = SendConfig::default().inbox_path;
    let modified = || {
        std::fs::metadata(&real_inbox)
            .and_then(|m| m.modified())
            .ok()
    };
    let before = modified();

    let node = Node::spawn(&MemoryLookup::new()).await;

    assert!(node.tmp.path().join("area/inbox").is_dir());
    assert_eq!(modified(), before, "touched {}", real_inbox.display());
}

#[tokio::test]
async fn a_directory_with_a_parent_name_is_refused_before_anything_is_written() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let (offer, hash) = node
        .directory_offer(&[("good.txt", "good"), ("../../x", "bad")])
        .await;

    let result = node.mgr.export_to_inbox(&offer, hash).await;

    assert_eq!(node.received(), []);
    result.expect_err("an unsafe name refuses the transfer");
}

#[tokio::test]
async fn a_directory_with_an_absolute_name_is_refused_before_anything_is_written() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let absolute = node.tmp.path().join("area/cron.d/x");
    let (offer, hash) = node
        .directory_offer(&[("good.txt", "good"), (absolute.to_str().unwrap(), "bad")])
        .await;

    let result = node.mgr.export_to_inbox(&offer, hash).await;

    assert_eq!(node.received(), []);
    result.expect_err("an unsafe name refuses the transfer");
}

#[tokio::test]
async fn a_directory_that_cannot_be_written_completely_is_removed() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let (offer, hash) = node
        .directory_offer(&[("a", "written"), ("a/b", "impossible")])
        .await;

    let result = node.mgr.export_to_inbox(&offer, hash).await;

    assert_eq!(node.received(), []);
    result.expect_err("`a` cannot be both a file and a directory");
}

#[tokio::test]
async fn a_directory_never_lands_in_one_that_exists() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let existing = node.tmp.path().join("area/inbox/photos");
    std::fs::create_dir(&existing).unwrap();
    std::fs::write(existing.join("mine.txt"), "mine").unwrap();
    let (offer, hash) = node.directory_offer(&[("mine.txt", "theirs")]).await;

    node.mgr.export_to_inbox(&offer, hash).await.unwrap();

    assert_eq!(
        node.received(),
        [
            directory("inbox/photos"),
            directory("inbox/photos-1"),
            file("inbox/photos-1/mine.txt", "theirs"),
            file("inbox/photos/mine.txt", "mine"),
        ]
    );
}
