use iroh::Endpoint;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{ConnectOptions, QuicTransportConfig};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh_blobs::provider::events::{EventMask, EventSender, ProviderMessage, ThrottleMode};
use rstest::rstest;
use tokio::sync::Semaphore;
use tunnet_common::policy::PolicyBundle;
use tunnet_common::{DnsConfig, PeerEntry};

use super::*;
use crate::acl::SelfIdentity;
use crate::state::StatePaths;

#[cfg(feature = "managed")]
mod control;
mod incoming;
mod interrupted;
mod lists;
mod names;
mod refusals;
mod removals;
mod reports;
mod space;
#[cfg(all(unix, feature = "local_api"))]
mod upload;

#[derive(Debug, Clone)]
enum SendProtocol {
    Offers,
    Blobs(Serving),
}

/// How a node serves the files it offers.
#[derive(Debug, Clone)]
enum Serving {
    Normally,
    /// Without the checks of this crate.
    AsTheLibrary,
    Never,
    /// Waits this long before each block of 16 KiB.
    Slowly(Duration),
    /// Takes a permit for each block of 16 KiB.
    WhenAllowed(Arc<Semaphore>),
}

impl Serving {
    async fn wait_before_block(&self) {
        match self {
            Self::Normally | Self::AsTheLibrary => {}
            Self::Never => std::future::pending().await,
            Self::Slowly(delay) => tokio::time::sleep(*delay).await,
            Self::WhenAllowed(blocks) => blocks.acquire().await.unwrap().forget(),
        }
    }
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
        match &self.protocol {
            SendProtocol::Offers => self.mgr.handle_offer_connection(conn).await,
            SendProtocol::Blobs(Serving::Normally) => self.mgr.handle_blobs_connection(conn).await,
            SendProtocol::Blobs(Serving::AsTheLibrary) => {
                let blobs = iroh_blobs::BlobsProtocol::new(&self.mgr.inner.store, None);
                blobs.accept(conn).await?;
            }
            SendProtocol::Blobs(Serving::Never) => {
                conn.closed().await;
            }
            SendProtocol::Blobs(serving @ (Serving::Slowly(_) | Serving::WhenAllowed(_))) => {
                let mask = EventMask {
                    throttle: ThrottleMode::Intercept,
                    ..EventMask::DEFAULT
                };
                let (events, mut requests) = EventSender::channel(1, mask);
                let throttle = async {
                    while let Some(request) = requests.recv().await {
                        if let ProviderMessage::Throttle(block) = request {
                            serving.wait_before_block().await;
                            block.tx.send(Ok(())).await.ok();
                        }
                    }
                };
                tokio::select! {
                    () = self.mgr.serve(conn, events) => {}
                    () = throttle => {}
                }
            }
        }
        Ok(())
    }
}

/// A transfer manager on a real endpoint. Its inbox is `area/inbox`, so
/// `area` shows anything that lands next to the inbox instead of in it.
struct Node {
    tmp: tempfile::TempDir,
    mgr: SendManager,
    routes: RoutingTable,
    router: Router,
}

impl Node {
    async fn spawn(lookup: &MemoryLookup) -> Self {
        Self::spawn_with(lookup, Serving::Normally, ordinary).await
    }

    async fn spawn_with(
        lookup: &MemoryLookup,
        serving: Serving,
        policy: fn(&StatePaths) -> InboxPolicy,
    ) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let policy = policy(&StatePaths::from_dir(tmp.path().join("state")));
        let inbox = Some(tmp.path().join("area/inbox"));
        Self::open(lookup, serving, policy, tmp, inbox).await
    }

    async fn open(
        lookup: &MemoryLookup,
        serving: Serving,
        policy: InboxPolicy,
        tmp: tempfile::TempDir,
        inbox: Option<PathBuf>,
    ) -> Self {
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
                inbox,
                pin_blobs: false,
            },
            policy,
        )
        .await
        .unwrap();
        let handler = |protocol| SendHandler {
            mgr: mgr.clone(),
            protocol,
        };
        let router = Router::builder(endpoint)
            .accept(SEND_ALPN, handler(SendProtocol::Offers))
            .accept(iroh_blobs::ALPN, handler(SendProtocol::Blobs(serving)))
            .spawn();
        Self {
            tmp,
            mgr,
            routes,
            router,
        }
    }

    /// Two nodes that are members of the same network.
    async fn spawn_pair() -> (Self, Self) {
        Self::spawn_pair_with(Serving::Normally, ordinary).await
    }

    async fn spawn_pair_with_sender(serving: Serving) -> (Self, Self) {
        Self::spawn_pair_with(serving, ordinary).await
    }

    async fn spawn_pair_with(
        serving: Serving,
        receiver_policy: fn(&StatePaths) -> InboxPolicy,
    ) -> (Self, Self) {
        let lookup = MemoryLookup::new();
        let sender = Self::spawn_with(&lookup, serving, ordinary).await;
        let receiver = Self::spawn_with(&lookup, Serving::Normally, receiver_policy).await;
        sender.add_peer(&receiver, "receiver");
        receiver.add_peer(&sender, "sender");
        (sender, receiver)
    }

    fn add_peer(&self, peer: &Self, hostname: &str) {
        self.routes.replace_network(
            Uuid::nil(),
            &[PeerEntry {
                ip: "10.0.0.2".parse().unwrap(),
                endpoint_id: peer.mgr.inner.self_endpoint_id.clone(),
                hostname: hostname.into(),
                tags: vec![],
                ssh_host_key: None,
            }],
            &DnsConfig::default(),
            "test",
            &self.mgr.inner.self_endpoint_id,
            1,
        );
    }

    /// Waits until this node's only transfer has ended.
    async fn finished_transfer(&self) -> TransferRecord {
        let finished = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(record) = self.mgr.list_history().pop() {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        match finished.await {
            Ok(record) => record,
            Err(_) => panic!("still in progress: {:?}", self.mgr.list_active()),
        }
    }

    /// Waits until the transfer `id` has ended on this node.
    async fn finished(&self, id: &str) -> TransferRecord {
        let finished = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let ended = self.mgr.list_history();
                if let Some(record) = ended.into_iter().find(|t| t.transfer_id == id) {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        finished.await.expect("the transfer ends")
    }

    /// Makes an offer as a peer that skips this crate's sending side would, and
    /// returns the final answer to it.
    async fn offer(&self, peer: &Self, offer: TransferOffer) -> TransferDone {
        let peer = peer.mgr.inner.self_endpoint_id.parse().unwrap();
        let conn = self.mgr.inner.pool.get_alpn(peer, SEND_ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_wire(&mut send, &SendWireMsg::Offer(offer))
            .await
            .unwrap();
        match read_wire(&mut recv).await.unwrap() {
            SendWireMsg::Decision(decision) => assert!(decision.accepted),
            other => panic!("expected a decision, got {other:?}"),
        }
        match read_wire(&mut recv).await.expect("a final answer") {
            SendWireMsg::Done(done) => done,
            other => panic!("expected the final answer, got {other:?}"),
        }
    }

    /// Makes an offer as a peer that never reads the answers, and lets at most
    /// `window` bytes of them be sent. Hold the result to keep it connected.
    async fn offer_without_reading(
        &self,
        peer: &Self,
        offer: TransferOffer,
        window: usize,
    ) -> (Connection, SendStream, RecvStream) {
        let peer: EndpointId = peer.mgr.inner.self_endpoint_id.parse().unwrap();
        let transport = QuicTransportConfig::builder()
            .stream_receive_window(u32::try_from(window).unwrap().into())
            .build();
        let options = ConnectOptions::new().with_transport_config(transport);
        let conn = self
            .router
            .endpoint()
            .connect_with_opts(peer, SEND_ALPN, options)
            .await
            .unwrap()
            .await
            .unwrap();
        let (mut send, recv) = conn.open_bi().await.unwrap();
        write_wire(&mut send, &SendWireMsg::Offer(offer))
            .await
            .unwrap();
        (conn, send, recv)
    }

    /// Like [`Self::offer_without_reading`], with room for a "yes" and no more.
    async fn offer_reading_only_the_decision(
        &self,
        peer: &Self,
        offer: TransferOffer,
    ) -> (Connection, SendStream, RecvStream) {
        let decision = SendWireMsg::Decision(TransferDecision {
            transfer_id: offer.transfer_id.clone(),
            accepted: true,
            reason: None,
        });
        let window = size_of::<u32>() + decision.encode().unwrap().len();
        self.offer_without_reading(peer, offer, window).await
    }

    fn limit_stalls_to(&self, limit: Duration) {
        *self.mgr.inner.download_stall_limit.lock() = limit;
    }

    fn ask_before_receiving(&self) {
        self.mgr
            .change_config(SendConfigChange {
                consent: Some(SendConsentMode::Prompt),
                ..Default::default()
            })
            .unwrap();
    }

    async fn wait_for_question(&self, transfer_id: &str) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !self.mgr.inner.pending.lock().contains_key(transfer_id) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the offer arrives");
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

    /// Hold this while adding to the store directly, as an import does. The node
    /// deletes what nothing needs as it starts.
    async fn taking(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.mgr.inner.content.taking.read().await
    }

    /// Offers this node a directory whose names a hostile sender chose freely.
    async fn directory_offer(&self, entries: &[(&str, &str)]) -> (TransferOffer, Hash) {
        let _taking = self.taking().await;
        let store = &self.mgr.inner.store;
        let mut collection = Collection::default();
        for (name, text) in entries {
            let tag = store.add_bytes(text.to_string()).await.unwrap();
            collection.push(name.to_string(), tag.hash);
        }
        let listed = collection.store(store.as_ref()).await.unwrap();
        // Nothing else keeps it, because no transfer has begun.
        let tag = store.tags().create(listed.hash_and_format()).await;
        tag.unwrap();
        let hash = listed.hash();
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

    /// Offers this node a single file, encrypted if the node has a content key.
    async fn file_offer(&self, name: &str, text: &str) -> (TransferOffer, Hash) {
        let content = match self.mgr.content_key() {
            Some(key) => crate::direct::grants::encrypt_content(&key, text.as_bytes()).unwrap(),
            None => text.as_bytes().to_vec(),
        };
        let _taking = self.taking().await;
        let tag = self.mgr.inner.store.add_bytes(content).await.unwrap();
        let offer = TransferOffer {
            transfer_id: Uuid::new_v4().to_string(),
            hash: tag.hash.to_hex(),
            format: SendBlobFormat::Blob,
            file_name: name.into(),
            size: text.len() as u64,
            sender_endpoint_id: self.mgr.inner.self_endpoint_id.clone(),
            message: None,
            is_directory: false,
        };
        (offer, tag.hash)
    }
}

fn ordinary(paths: &StatePaths) -> InboxPolicy {
    InboxPolicy::new(ProcessRights::Ordinary, paths)
}

/// Judges the inbox as root would, if the files of the tests were root's.
#[cfg(unix)]
fn posing_as_root(paths: &StatePaths) -> InboxPolicy {
    InboxPolicy::new(ProcessRights::Privileged, paths).with_look(inbox::look_as_root)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn file(name: &str, text: &str) -> (String, Option<String>) {
    (name.into(), Some(text.into()))
}

fn directory(name: &str) -> (String, Option<String>) {
    (name.into(), None)
}

#[tokio::test]
async fn opening_a_manager_uses_the_given_inbox_and_leaves_the_real_one_alone() {
    let policy = ordinary(&StatePaths::resolve(None));
    let real_inbox = policy.default_inbox();
    let modified = || {
        std::fs::metadata(real_inbox)
            .and_then(|m| m.modified())
            .ok()
    };
    let before = modified();

    let node = Node::spawn(&MemoryLookup::new()).await;

    assert!(node.tmp.path().join("area/inbox").is_dir());
    assert_eq!(modified(), before, "touched {}", real_inbox.display());
}

/// Opens a node whose blob store has files that interrupted imports left, and
/// returns what is still there. `prepare` gets the path of those files.
#[cfg(unix)]
async fn left_after_start(
    policy: fn(&StatePaths) -> InboxPolicy,
    prepare: impl FnOnce(&Path),
) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let temp = tmp.path().join("blobs/temp");
    std::fs::create_dir_all(temp.join("directory.temp")).unwrap();
    std::fs::write(temp.join("1.temp"), "half").unwrap();
    std::fs::write(temp.join("mine.txt"), "mine").unwrap();
    set_mode(&tmp.path().join("blobs"), 0o755);
    set_mode(&temp, 0o755);
    prepare(&temp);
    let policy = policy(&StatePaths::from_dir(tmp.path().join("state")));
    let inbox = Some(tmp.path().join("inbox"));

    let _node = Node::open(&MemoryLookup::new(), Serving::Normally, policy, tmp, inbox).await;

    let entries = std::fs::read_dir(&temp).unwrap();
    let mut left: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    left
}

#[cfg(unix)]
#[rstest]
#[case::ordinary(ordinary)]
#[case::privileged(posing_as_root)]
#[tokio::test]
async fn half_imported_files_are_removed_at_start(#[case] policy: fn(&StatePaths) -> InboxPolicy) {
    let left = left_after_start(policy, |_| {}).await;

    assert_eq!(left, ["directory.temp", "mine.txt"]);
}

/// Judges like [`posing_as_root`], but the blob store belongs to alice.
#[cfg(unix)]
fn blobs_of_alice(paths: &StatePaths) -> InboxPolicy {
    InboxPolicy::new(ProcessRights::Privileged, paths).with_look(|path| {
        let mut entry = inbox::look_as_root(path)?;
        if path.ends_with("blobs") {
            entry.owner = 1000;
        }
        Ok(entry)
    })
}

#[cfg(unix)]
#[rstest]
#[case::owned(blobs_of_alice, 0o755)]
#[case::writable(posing_as_root, 0o777)]
#[tokio::test]
async fn a_privileged_daemon_deletes_nothing_in_a_blob_store_others_can_change(
    #[case] policy: fn(&StatePaths) -> InboxPolicy,
    #[case] mode: u32,
) {
    let prepare = |temp: &Path| set_mode(temp.parent().unwrap(), mode);

    let left = left_after_start(policy, prepare).await;

    assert_eq!(left, ["1.temp", "directory.temp", "mine.txt"]);
}

#[cfg(unix)]
#[rstest]
#[case::ordinary(ordinary)]
#[case::privileged(posing_as_root)]
#[tokio::test]
async fn a_link_in_place_of_the_temporary_files_is_not_followed(
    #[case] policy: fn(&StatePaths) -> InboxPolicy,
) {
    let replace_by_link = |temp: &Path| {
        let elsewhere = temp.with_file_name("elsewhere");
        std::fs::rename(temp, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, temp).unwrap();
    };

    let left = left_after_start(policy, replace_by_link).await;

    assert_eq!(left, ["1.temp", "directory.temp", "mine.txt"]);
}

/// The library never returns from opening a store that is in use.
#[cfg(unix)]
#[tokio::test]
async fn another_process_does_not_remove_files_that_are_being_imported() {
    let first = Node::spawn(&MemoryLookup::new()).await;
    let blobs = first.tmp.path().join("blobs");
    let importing = blobs.join("temp/1.temp");
    std::fs::write(&importing, "half").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(&blobs, tmp.path().join("blobs")).unwrap();
    let policy = ordinary(&StatePaths::from_dir(tmp.path().join("state")));
    let inbox = Some(tmp.path().join("inbox"));

    let lookup = MemoryLookup::new();
    let second = Node::open(&lookup, Serving::Normally, policy, tmp, inbox);
    let second = tokio::time::timeout(Duration::from_secs(2), second).await;

    assert!(second.is_err(), "opened twice");
    assert!(importing.exists());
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

/// Sends a directory holding `files` and returns what the receiver ends up with.
#[cfg(unix)]
async fn send_directory(files: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    send_directory_with(None, files).await
}

#[cfg(unix)]
async fn send_directory_with(
    content_key: Option<String>,
    files: &[(&str, &str)],
) -> Vec<(String, Option<String>)> {
    let (sender, receiver) = Node::spawn_pair().await;
    sender.mgr.set_content_key(content_key.clone());
    receiver.mgr.set_content_key(content_key);
    let source = sender.tmp.path().join("photos");
    for (name, text) in files {
        let path = source.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    receiver.received()
}

#[cfg(unix)]
#[tokio::test]
async fn a_backslash_in_a_sent_name_is_an_ordinary_character_on_unix() {
    let received = send_directory(&[(r"a\b.txt", "text")]).await;

    assert_eq!(
        received,
        [
            directory("inbox/photos"),
            file(r"inbox/photos/a\b.txt", "text")
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn an_ordinary_directory_arrives_intact() {
    let received = send_directory(&[
        ("top.txt", "top"),
        ("2024/12:30 lunch.txt", "colon and space"),
        ("2024/été/日本 🗻.txt", "non-ASCII"),
        ("2024/été/...dots ", "dots and trailing space"),
        ("NUL", "a device on Windows only"),
    ])
    .await;

    assert_eq!(
        received,
        [
            directory("inbox/photos"),
            directory("inbox/photos/2024"),
            file("inbox/photos/2024/12:30 lunch.txt", "colon and space"),
            directory("inbox/photos/2024/été"),
            file("inbox/photos/2024/été/...dots ", "dots and trailing space"),
            file("inbox/photos/2024/été/日本 🗻.txt", "non-ASCII"),
            file("inbox/photos/NUL", "a device on Windows only"),
            file("inbox/photos/top.txt", "top"),
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn an_encrypted_directory_arrives_intact() {
    let key = Some("5a".repeat(32));

    let received = send_directory_with(key, &[("a/1.txt", "one"), ("2.txt", "two")]).await;

    assert_eq!(
        received,
        [
            directory("inbox/photos"),
            file("inbox/photos/2.txt", "two"),
            directory("inbox/photos/a"),
            file("inbox/photos/a/1.txt", "one"),
        ]
    );
}

#[tokio::test]
async fn a_saved_transfer_is_completed_on_both_sides() {
    let (sender, receiver) = Node::spawn_pair().await;
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Completed, "{sent:?}");
    assert_eq!(receiver.received(), [file("inbox/photo.jpg", "pixels")]);
}

#[tokio::test]
async fn a_transfer_that_cannot_be_saved_is_failed_on_both_sides() {
    let (sender, receiver) = Node::spawn_pair().await;
    let inbox = receiver.tmp.path().join("area/inbox");
    std::fs::remove_dir(&inbox).unwrap();
    std::fs::write(&inbox, "in the way").unwrap();
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    let reason = received.error.expect("a reason");
    assert!(
        reason.starts_with("could not save the transfer: "),
        "{reason}"
    );
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Failed);
    assert_eq!(sent.error.as_deref(), Some("could not save the transfer"));
}

#[tokio::test]
async fn an_unsafe_name_fails_the_transfer_on_both_sides() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (offer, _) = sender
        .directory_offer(&[("good.txt", "good"), ("../../x", "bad")])
        .await;

    let done = sender.offer(&receiver, offer).await;

    let reason = r#"unsafe file name "../../x": it has a `.` or `..` component"#;
    assert_eq!(done.status, "failed");
    assert_eq!(done.error.as_deref(), Some(reason));
    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(reason));
    assert_eq!(receiver.received(), []);
}

#[tokio::test]
async fn an_accepted_offer_with_an_invalid_hash_is_failed_on_both_sides() {
    let (sender, receiver) = Node::spawn_pair().await;
    let (mut offer, _) = sender.directory_offer(&[]).await;
    offer.hash = "not a hash".into();

    let done = sender.offer(&receiver, offer).await;

    assert_eq!(done.status, "failed");
    assert_eq!(done.error.as_deref(), Some("the offer has an invalid hash"));
    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(
        received.error.as_deref(),
        Some("the offer has an invalid hash")
    );
}

/// Offers a file to a receiver that asks first, and waits for the question.
async fn pending_offer(sender: &Node, receiver: &Node) -> String {
    receiver.ask_before_receiving();
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();
    let sent = sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();
    let id = sent[0].transfer_id.clone();
    receiver.wait_for_question(&id).await;
    id
}

#[tokio::test]
async fn a_transfer_ends_even_if_the_caller_who_accepted_it_goes_away() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;

    tokio::time::timeout(Duration::ZERO, receiver.mgr.accept_pending(&id))
        .await
        .expect_err("the caller goes away before the download ends");

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Completed, "{sent:?}");
}

#[tokio::test]
async fn accepting_an_offer_whose_sender_left_fails_the_transfer() {
    let (sender, receiver) = Node::spawn_pair().await;
    let id = pending_offer(&sender, &receiver).await;
    sender.router.shutdown().await.unwrap();

    receiver
        .mgr
        .accept_pending(&id)
        .await
        .expect_err("nobody is left to send the file");

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert!(received.error.is_some());
}

/// Both saves start before either has written: each picks its name on its first
/// poll and then waits for the store.
#[rstest]
#[case::plain(None)]
#[case::encrypted(Some("5a".repeat(32)))]
#[tokio::test]
async fn files_saved_at_once_under_one_name_do_not_overwrite_each_other(
    #[case] content_key: Option<String>,
) {
    let node = Node::spawn(&MemoryLookup::new()).await;
    node.mgr.set_content_key(content_key);
    let (first, first_hash) = node.file_offer("photo.jpg", "first").await;
    let (second, second_hash) = node.file_offer("photo.jpg", "second").await;

    let (first, second) = tokio::join!(
        node.mgr.export_to_inbox(&first, first_hash),
        node.mgr.export_to_inbox(&second, second_hash),
    );

    let inbox = node.tmp.path().join("area/inbox");
    assert_eq!(
        node.received(),
        [
            file("inbox/photo-1.jpg", "second"),
            file("inbox/photo.jpg", "first"),
        ]
    );
    assert_eq!(first.unwrap(), inbox.join("photo.jpg"));
    assert_eq!(second.unwrap(), inbox.join("photo-1.jpg"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_dangling_link_in_the_inbox_is_not_followed() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let elsewhere = node.tmp.path().join("area/elsewhere");
    let link = node.tmp.path().join("area/inbox/photo.jpg");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;

    let saved = node.mgr.export_to_inbox(&offer, hash).await.unwrap();

    assert!(!elsewhere.exists(), "written through the link");
    assert_eq!(std::fs::read_link(&link).unwrap(), elsewhere);
    assert_eq!(saved, link.with_file_name("photo-1.jpg"));
    assert_eq!(std::fs::read_to_string(saved).unwrap(), "pixels");
}

#[tokio::test]
async fn two_equal_names_in_a_directory_fail_the_transfer() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let (offer, hash) = node
        .directory_offer(&[("a.txt", "first"), ("a.txt", "second")])
        .await;

    let result = node.mgr.export_to_inbox(&offer, hash).await;

    assert_eq!(node.received(), []);
    result.expect_err("one file would replace the other");
}

#[rstest]
#[case::plain(None)]
#[case::encrypted(Some("5a".repeat(32)))]
#[tokio::test]
async fn a_file_that_cannot_be_written_is_removed_and_nothing_else(
    #[case] content_key: Option<String>,
) {
    let node = Node::spawn(&MemoryLookup::new()).await;
    node.mgr.set_content_key(content_key);
    std::fs::write(node.tmp.path().join("area/inbox/photo.jpg"), "mine").unwrap();
    let (offer, _) = node.file_offer("photo.jpg", "theirs").await;

    let result = node
        .mgr
        .export_to_inbox(&offer, Hash::new("not in the store"))
        .await;

    assert_eq!(node.received(), [file("inbox/photo.jpg", "mine")]);
    result.expect_err("there is nothing to write");
}

#[tokio::test]
async fn an_empty_file_and_a_large_one_arrive_intact() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let large = "0123456789abcde\n".repeat(200_000);
    let (offer, hash) = node
        .directory_offer(&[("empty", ""), ("large", &large)])
        .await;

    node.mgr.export_to_inbox(&offer, hash).await.unwrap();

    let photos = node.tmp.path().join("area/inbox/photos");
    assert_eq!(std::fs::read(photos.join("empty")).unwrap(), b"");
    let saved = std::fs::read_to_string(photos.join("large")).unwrap();
    assert!(saved == large, "{} bytes of {}", saved.len(), large.len());
}

#[tokio::test]
async fn a_peer_that_never_reads_does_not_hang_the_acceptance() {
    let (sender, receiver) = Node::spawn_pair().await;
    receiver.ask_before_receiving();
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    let id = offer.transfer_id.clone();
    let _peer = sender.offer_without_reading(&receiver, offer, 0).await;
    receiver.wait_for_question(&id).await;

    tokio::time::timeout(Duration::from_secs(20), receiver.mgr.accept_pending(&id))
        .await
        .expect("accepting returns")
        .expect_err("the peer never learns that it may send");

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
}

#[tokio::test]
async fn a_peer_that_stops_reading_does_not_hang_the_final_answer() {
    let (sender, receiver) = Node::spawn_pair().await;
    receiver.ask_before_receiving();
    let (client_tx, mut client_rx) = mpsc::channel(16);
    receiver.mgr.set_client_tx(client_tx);
    let (offer, _) = sender.file_offer("photo.jpg", "pixels").await;
    let id = offer.transfer_id.clone();
    let _peer = sender
        .offer_reading_only_the_decision(&receiver, offer)
        .await;
    receiver.wait_for_question(&id).await;

    let received = tokio::time::timeout(Duration::from_secs(20), receiver.mgr.accept_pending(&id))
        .await
        .expect("accepting returns")
        .unwrap();

    assert_eq!(received.status, TransferStatus::Completed);
    let mut reports = Vec::new();
    while let Ok(report) = client_rx.try_recv() {
        reports.push(report);
    }
    assert!(
        matches!(reports.last(), Some(ClientMsg::TransferComplete { .. })),
        "{reports:?}"
    );
}

const STALLED: &str = "the download stalled: no new data arrived for too long";

#[tokio::test]
async fn a_sender_that_never_serves_its_file_fails_the_transfer_on_both_sides() {
    let (sender, receiver) = Node::spawn_pair_with_sender(Serving::Never).await;
    receiver.limit_stalls_to(Duration::from_secs(1));
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Failed);
    assert_eq!(received.error.as_deref(), Some(STALLED));
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Failed);
    assert_eq!(sent.error.as_deref(), Some(STALLED));
    assert_eq!(receiver.received(), []);
}

#[tokio::test]
async fn the_stall_limit_covers_opening_the_blob_connection() {
    let lookup = MemoryLookup::new();
    let receiver = Node::spawn(&lookup).await;
    receiver.limit_stalls_to(Duration::from_millis(300));
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = iroh::SecretKey::generate().public();
    lookup.add_endpoint_info(
        iroh::EndpointAddr::new(peer).with_ip_addr(silent.local_addr().unwrap()),
    );

    let result = receiver
        .mgr
        .download_from_peer(peer, Hash::new("pixels"), BlobFormat::Raw, 6, "t")
        .await;

    assert_eq!(result.unwrap_err().to_string(), STALLED);
}

/// Asks the store about a file it has while its disk does not answer: opening
/// the pipe that takes the place of the data waits until something writes to it.
#[cfg(unix)]
#[tokio::test]
async fn checking_what_has_arrived_before_does_not_count_as_a_stall() {
    let tmp = tempfile::tempdir().unwrap();
    let blobs = tmp.path().join("blobs");
    let store = FsStore::load(&blobs).await.unwrap();
    // Too large to be kept in the database.
    let hash = store.add_bytes(vec![b'x'; 100_000]).await.unwrap().hash;
    store.shutdown().await.unwrap();
    let data = blobs.join(format!("data/{}.data", hash.to_hex()));
    std::fs::remove_file(&data).unwrap();
    let path = std::ffi::CString::new(data.to_str().unwrap()).unwrap();
    // SAFETY: the path is NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let lookup = MemoryLookup::new();
    let sender = Node::spawn(&lookup).await;
    let policy = ordinary(&StatePaths::from_dir(tmp.path().join("state")));
    let inbox = Some(tmp.path().join("area/inbox"));
    let receiver = Node::open(&lookup, Serving::Normally, policy, tmp, inbox).await;
    let peer = sender.router.endpoint().id();
    let pool = &receiver.mgr.inner.pool;
    pool.get_alpn(peer, iroh_blobs::ALPN).await.unwrap();

    let mgr = receiver.mgr.clone();
    let download = tokio::spawn(async move {
        mgr.download_from_peer(peer, hash, BlobFormat::Raw, 100_000, "t")
            .await
    });
    // The clock moves on once the download waits for nothing but the disk.
    tokio::time::pause();
    tokio::time::sleep(2 * DOWNLOAD_STALL_LIMIT).await;
    tokio::time::resume();
    let disk = std::thread::spawn(move || File::options().write(true).open(data).unwrap());

    let ended = tokio::time::timeout(Duration::from_secs(20), download).await;
    ended.expect("the download ends").unwrap().unwrap();
    disk.join().unwrap();
}

#[tokio::test]
async fn a_slow_download_that_keeps_moving_completes() {
    const BLOCKS: u32 = 25;
    let delay = Duration::from_millis(100);
    let limit = Duration::from_secs(1);
    let (sender, receiver) = Node::spawn_pair_with_sender(Serving::Slowly(delay)).await;
    receiver.limit_stalls_to(limit);
    let source = sender.tmp.path().join("photo.jpg");
    let content = "0123456789abcdef".repeat(1024 * BLOCKS as usize);
    std::fs::write(&source, &content).unwrap();

    let started = Instant::now();
    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    assert!(started.elapsed() > 2 * limit, "{:?}", started.elapsed());
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Completed, "{sent:?}");
    assert!(receiver.received() == [file("inbox/photo.jpg", &content)]);
}

#[tokio::test]
async fn giving_up_on_a_dial_does_not_block_later_ones() {
    let lookup = MemoryLookup::new();
    let receiver = Node::spawn(&lookup).await;
    receiver.limit_stalls_to(Duration::from_millis(300));
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = iroh::SecretKey::generate().public();
    lookup.add_endpoint_info(
        iroh::EndpointAddr::new(peer).with_ip_addr(silent.local_addr().unwrap()),
    );
    receiver
        .mgr
        .download_from_peer(peer, Hash::new("pixels"), BlobFormat::Raw, 6, "t")
        .await
        .unwrap_err();

    let dial = receiver.mgr.inner.pool.get_alpn(peer, iroh_blobs::ALPN);

    tokio::time::timeout(Duration::from_secs(20), dial)
        .await
        .expect("a later dial ends")
        .expect_err("nobody answers there");
}

#[cfg(unix)]
#[tokio::test]
async fn an_inbox_that_became_unsafe_fails_the_next_transfer() {
    let (sender, receiver) = Node::spawn_pair_with(Serving::Normally, posing_as_root).await;
    let (offer, hash) = receiver.file_offer("photo.jpg", "pixels").await;
    receiver.mgr.export_to_inbox(&offer, hash).await.unwrap();
    let area = receiver.tmp.path().join("area").canonicalize().unwrap();

    set_mode(&area, 0o777);
    let source = sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();
    sender
        .mgr
        .send_file(&source, "receiver", None)
        .await
        .unwrap();

    let received = receiver.finished_transfer().await;
    assert_eq!(receiver.received(), [file("inbox/photo.jpg", "pixels")]);
    assert_eq!(received.status, TransferStatus::Failed);
    let reason = format!(
        "could not save the transfer: cannot use the inbox: {} is writable by group or others",
        area.display()
    );
    assert_eq!(received.error, Some(reason));
    let sent = sender.finished_transfer().await;
    assert_eq!(sent.status, TransferStatus::Failed);
    assert_eq!(sent.error.as_deref(), Some("could not save the transfer"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_privileged_daemon_keeps_and_uses_the_path_it_checked() {
    let node = Node::spawn_with(&MemoryLookup::new(), Serving::Normally, posing_as_root).await;
    let root = node.tmp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("area/album")).unwrap();
    set_mode(&root.join("area/album"), 0o755);
    let link = root.join("link");
    std::os::unix::fs::symlink("area/inbox/../album", &link).unwrap();

    node.mgr
        .change_config(SendConfigChange {
            inbox: Some(link),
            ..Default::default()
        })
        .unwrap();

    assert_eq!(node.mgr.inbox_path(), root.join("area/album"));
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;
    let saved = node.mgr.export_to_inbox(&offer, hash).await.unwrap();
    assert_eq!(saved, root.join("area/album/photo.jpg"));
}

/// A privileged node whose state directory is `area`, with its default inbox.
#[cfg(unix)]
async fn node_with_the_default_inbox(tmp: tempfile::TempDir) -> Node {
    let policy = posing_as_root(&StatePaths::from_dir(tmp.path().join("area")));
    assert!(policy.default_inbox().starts_with(tmp.path()));
    Node::open(&MemoryLookup::new(), Serving::Normally, policy, tmp, None).await
}

#[cfg(unix)]
#[tokio::test]
async fn a_privileged_daemon_creates_its_default_inbox_for_all_to_read() {
    use std::os::unix::fs::PermissionsExt;

    let node = node_with_the_default_inbox(tempfile::tempdir().unwrap()).await;

    let inbox = std::fs::symlink_metadata(node.mgr.inbox_path()).unwrap();
    assert!(inbox.is_dir());
    assert_eq!(inbox.permissions().mode() & 0o7777, 0o755);
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;
    node.mgr.export_to_inbox(&offer, hash).await.unwrap();
    assert_eq!(node.received(), [file("inbox/photo.jpg", "pixels")]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_default_inbox_that_is_a_link_fails_transfers_until_it_is_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let link = tmp.path().join("area/inbox");
    std::fs::create_dir(tmp.path().join("area")).unwrap();
    set_mode(&tmp.path().join("area"), 0o755);
    std::fs::create_dir(tmp.path().join("elsewhere")).unwrap();
    set_mode(&tmp.path().join("elsewhere"), 0o755);
    std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &link).unwrap();
    let node = node_with_the_default_inbox(tmp).await;
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;

    let refused = node.mgr.export_to_inbox(&offer, hash).await;

    let elsewhere = std::fs::read_dir(node.tmp.path().join("elsewhere")).unwrap();
    assert_eq!(elsewhere.count(), 0);
    let refused = anyhow::Error::from(refused.unwrap_err());
    let reason = format!("cannot use the inbox: {} is a link", link.display());
    assert!(format!("{refused:#}").ends_with(&reason), "{refused:#}");

    std::fs::remove_file(&link).unwrap();
    node.mgr.export_to_inbox(&offer, hash).await.unwrap();
    assert_eq!(node.received(), [file("inbox/photo.jpg", "pixels")]);
}

/// Gives everything created in `dir` from now on the mode that `create` asks
/// for, limited to `limit` instead of to the umask.
#[cfg(target_os = "linux")]
fn set_default_access(dir: &Path, limit: u16) {
    use std::os::unix::ffi::OsStrExt;

    const VERSION: u32 = 2;
    const OWNER: u16 = 0x01;
    const GROUP: u16 = 0x04;
    const OTHERS: u16 = 0x20;
    let mut list = VERSION.to_le_bytes().to_vec();
    for (who, rights) in [(OWNER, limit >> 6), (GROUP, limit >> 3), (OTHERS, limit)] {
        list.extend(who.to_le_bytes());
        list.extend((rights & 0o7).to_le_bytes());
        list.extend(u32::MAX.to_le_bytes());
    }
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    // SAFETY: both strings are NUL-terminated and `list` has the given length.
    let result = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"system.posix_acl_default".as_ptr(),
            list.as_ptr().cast(),
            list.len(),
            0,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

#[cfg(target_os = "linux")]
#[rstest]
#[case::lax(0o777)]
#[case::strict(0o700)]
#[tokio::test]
async fn only_root_can_write_to_what_a_privileged_daemon_receives(#[case] default_access: u16) {
    use std::os::unix::fs::PermissionsExt;

    let node = Node::spawn_with(&MemoryLookup::new(), Serving::Normally, posing_as_root).await;
    let inbox = node.mgr.inbox_path();
    set_default_access(&inbox, default_access);
    let (photo, photo_hash) = node.file_offer("photo.jpg", "pixels").await;
    let (photos, photos_hash) = node
        .directory_offer(&[("a/b/1.jpg", "one"), ("a/2.jpg", "two")])
        .await;

    node.mgr.export_to_inbox(&photo, photo_hash).await.unwrap();
    node.mgr
        .export_to_inbox(&photos, photos_hash)
        .await
        .unwrap();

    let modes = [
        "photo.jpg",
        "photos",
        "photos/a",
        "photos/a/b",
        "photos/a/b/1.jpg",
        "photos/a/2.jpg",
    ]
    .map(|name| {
        let meta = std::fs::metadata(inbox.join(name)).unwrap();
        format!("{name} {:o}", meta.permissions().mode() & 0o7777)
    });
    assert_eq!(
        modes,
        [
            "photo.jpg 644",
            "photos 755",
            "photos/a 755",
            "photos/a/b 755",
            "photos/a/b/1.jpg 644",
            "photos/a/2.jpg 644",
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn under_windows_rules_a_daemon_can_start_with_the_default_inbox_named() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = posing_as_root(&StatePaths::from_dir(tmp.path().join("area")));
    let policy = policy.with_windows_rules();
    let default = policy.default_inbox().to_path_buf();
    assert!(default.starts_with(tmp.path()));
    let lookup = MemoryLookup::new();
    let node = Node::open(&lookup, Serving::Normally, policy, tmp, Some(default)).await;
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;

    let saved = node.mgr.export_to_inbox(&offer, hash).await;

    saved.map_err(anyhow::Error::from).unwrap();
    assert_eq!(node.received(), [file("inbox/photo.jpg", "pixels")]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_privileged_daemon_keeps_the_checked_path_of_the_inbox_it_starts_with() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("album")).unwrap();
    set_mode(&root.join("album"), 0o755);
    std::os::unix::fs::symlink("album", root.join("link")).unwrap();
    let policy = posing_as_root(&StatePaths::from_dir(root.join("state")));
    let lookup = MemoryLookup::new();

    let link = Some(root.join("link"));
    let node = Node::open(&lookup, Serving::Normally, policy, tmp, link).await;

    assert_eq!(node.mgr.inbox_path(), root.join("album"));
}

#[cfg(unix)]
#[rstest]
#[case::chosen("album", "album")]
#[case::default("state", "state/inbox")]
#[tokio::test]
async fn an_inbox_that_leads_elsewhere_than_when_it_was_checked_is_refused(
    #[case] replaced: &str,
    #[case] inbox: &str,
) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    for dir in ["state", "album", "elsewhere"] {
        std::fs::create_dir(root.join(dir)).unwrap();
        set_mode(&root.join(dir), 0o755);
    }
    let policy = posing_as_root(&StatePaths::from_dir(root.join("state")));
    assert_eq!(policy.default_inbox(), root.join("state/inbox"));
    let lookup = MemoryLookup::new();
    let chosen = Some(root.join(inbox)).filter(|inbox| inbox != policy.default_inbox());
    let node = Node::open(&lookup, Serving::Normally, policy, tmp, chosen).await;
    let (offer, hash) = node.file_offer("photo.jpg", "pixels").await;
    node.mgr.export_to_inbox(&offer, hash).await.unwrap();

    std::fs::rename(root.join(replaced), root.join("moved")).unwrap();
    std::os::unix::fs::symlink("elsewhere", root.join(replaced)).unwrap();
    let refused = node.mgr.export_to_inbox(&offer, hash).await;

    let refused = anyhow::Error::from(refused.expect_err("it leads elsewhere"));
    let now = root.join(inbox.replacen(replaced, "elsewhere", 1));
    let reason = format!(
        "could not save the transfer: cannot use the inbox: {} now leads to {}",
        root.join(inbox).display(),
        now.display()
    );
    assert_eq!(format!("{refused:#}"), reason);
    let elsewhere = std::fs::read_dir(root.join("elsewhere")).unwrap();
    assert_eq!(elsewhere.count(), 0);
}
