//! Directories whose list of files a hostile sender chose.

use super::super::content::{Download, TransferContent};
use super::*;

const MIB: usize = 1024 * 1024;
/// The longest list, of about a million files.
const LONGEST: usize = 32 * MIB;
const TOO_MANY: &str = "the directory has too many files, or too long names";

/// A list that names the empty file for as long as it goes.
fn list_of(bytes: usize) -> Vec<u8> {
    Hash::EMPTY.as_bytes().repeat(bytes / 32)
}

impl Node {
    async fn store_file(&self, content: impl Into<bytes::Bytes>) -> Hash {
        let _taking = self.taking().await;
        self.mgr.inner.store.add_bytes(content).await.unwrap().hash
    }

    async fn is_stored(&self, hash: Hash) -> bool {
        let status = self.mgr.inner.store.status(hash).await.unwrap();
        !matches!(status, BlobStatus::NotFound)
    }

    /// Offers a directory with the list that has this hash.
    async fn offer_list(&self, hash: Hash) -> TransferOffer {
        let (offer, _) = self.directory_offer(&[]).await;
        TransferOffer {
            hash: hash.to_hex(),
            ..offer
        }
    }
}

/// Nothing else limits it: the sender chooses the size that it offers.
#[tokio::test]
async fn a_list_that_is_too_long_is_refused_before_it_is_stored() {
    let (sender, receiver) = Node::spawn_pair_with_sender(Serving::AsTheLibrary).await;
    let list = sender.store_file(list_of(LONGEST + 32)).await;
    let mut offer = sender.offer_list(list).await;
    offer.size = 2 * LONGEST as u64;

    let answer = sender.offer(&receiver, offer).await;

    assert_eq!(answer.error.as_deref(), Some(TOO_MANY));
    assert!(!receiver.is_stored(list).await);
}

/// It may have come as a file before, which has no such limit.
#[rstest]
#[case::directory(SendBlobFormat::HashSeq)]
#[case::file_offered_as_a_directory(SendBlobFormat::Blob)]
#[tokio::test]
async fn a_list_that_is_too_long_is_not_read_if_it_is_here_already(#[case] format: SendBlobFormat) {
    let (sender, receiver) = Node::spawn_pair().await;
    let list = receiver.store_file(list_of(LONGEST + 32)).await;
    let mut offer = sender.offer_list(list).await;
    offer.format = format;

    let answer = sender.offer(&receiver, offer).await;

    assert_eq!(answer.error.as_deref(), Some(TOO_MANY));
    receiver.mgr.inner.content.delete_unused().await.unwrap();
}

/// Each empty name takes one byte here and 24 in memory.
#[tokio::test]
async fn names_that_are_too_many_are_not_read() {
    let (sender, receiver) = Node::spawn_pair().await;
    let count = 2 * MIB;
    let mut names = Collection::HEADER.to_vec();
    names.extend([0x80, 0x80, 0x80, 0x01]);
    names.resize(names.len() + count, 0);
    let names = sender.store_file(names).await;
    let list = [names, Hash::EMPTY].into_iter().collect::<HashSeq>();
    let list = sender.store_file(list).await;
    let mut offer = sender.offer_list(list).await;
    offer.size = 10 * MIB as u64;

    let answer = sender.offer(&receiver, offer).await;

    assert_eq!(answer.error.as_deref(), Some(TOO_MANY));
}

/// The library would read all of it to look up the files.
#[rstest]
#[case::file(false)]
#[case::document(true)]
#[tokio::test]
async fn a_member_cannot_ask_for_the_files_in_something_large(#[case] is_document: bool) {
    let (sender, receiver) = Node::spawn_pair().await;
    let documents = tempfile::tempdir().unwrap();
    let large = if is_document {
        let documents = FsStore::load(documents.path()).await.unwrap();
        let large = documents.add_bytes(list_of(LONGEST + 32)).await.unwrap();
        sender.mgr.serve_documents((*documents).clone());
        large.hash
    } else {
        sender.store_file(list_of(LONGEST + 32)).await
    };
    let peer = sender.router.endpoint().id();
    let pool = &receiver.mgr.inner.pool;
    let conn = pool.get_alpn(peer, iroh_blobs::ALPN).await.unwrap();
    let requester = iroh_blobs::store::mem::MemStore::new();

    let asked = requester
        .remote()
        .execute_get(conn, HashAndFormat::hash_seq(large).into())
        .complete();
    let asked = tokio::time::timeout(Duration::from_secs(20), asked).await;

    asked.expect("it is refused").unwrap_err();
    assert!(!requester.has(large).await.unwrap(), "it was answered");
}

const BUSY: &str = "another large directory of this sender is still arriving; try again later";

/// Someone whose transfers are accepted.
struct Peer {
    id: EndpointId,
    content: Arc<TransferContent>,
}

impl Peer {
    fn of(node: &Node) -> Self {
        Self {
            id: iroh::SecretKey::generate().public(),
            content: node.mgr.inner.content.clone(),
        }
    }

    /// Begins to bring something, with a list of `list_bytes` if it is a directory.
    async fn bring(&self, content: HashAndFormat, list_bytes: usize) -> Result<Download, String> {
        let download = self.content.download(self.id, content).await.unwrap();
        if content.format.is_hash_seq() {
            let list = self.content.take_list(self.id, content, list_bytes as u64);
            if let Err(error) = list {
                assert!(error.leaves_hope(), "what was here before is given up");
                return Err(error.to_string());
            }
        }
        Ok(download)
    }

    /// Whether what a download has brought stays, for another try.
    async fn keeps(&self, content: HashAndFormat) -> bool {
        self.content.delete_unused().await.unwrap();
        let mut tags = self.content.store().tags().list().await.unwrap();
        while let Some(tag) = tags.next().await {
            if tag.unwrap().hash_and_format() == content {
                return true;
            }
        }
        false
    }
}

fn directory_named(name: &str) -> HashAndFormat {
    HashAndFormat::hash_seq(Hash::new(name))
}

#[tokio::test]
async fn one_peer_takes_nothing_from_another() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let (alice, mallory) = (Peer::of(&node), Peer::of(&node));
    let photo = HashAndFormat::raw(Hash::new("photo"));
    let album = directory_named("album");
    for content in [photo, album] {
        drop(alice.bring(content, LONGEST).await.unwrap());
    }

    let mut brought = Vec::new();
    for name in ["1", "2", "3", "4"] {
        brought.push(mallory.bring(directory_named(name), LONGEST).await);
    }

    for content in [photo, album] {
        assert!(alice.keeps(content).await, "{content}");
    }
    let again = alice.bring(album, LONGEST).await;
    assert!(again.is_ok(), "{:?}", again.err());
    for number in 0..20 {
        let brought = Peer::of(&node).bring(album, LONGEST).await;
        assert!(brought.is_ok(), "peer {number}: {:?}", brought.err());
    }
}

#[tokio::test]
async fn a_peer_brings_one_large_directory_at_a_time() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let alice = Peer::of(&node);
    let [first, second, small] = ["first", "second", "small"].map(directory_named);

    let running = alice.bring(first, LONGEST).await.unwrap();
    assert_eq!(alice.bring(second, LONGEST).await.err(), Some(BUSY.into()));
    assert_eq!(alice.bring(first, LONGEST).await.err(), Some(BUSY.into()));
    let small_one = alice.bring(small, 1000 * 32).await;
    assert!(small_one.is_ok(), "{:?}", small_one.err());

    // What it has brought before stays, although the same was refused since.
    drop(running);
    assert!(alice.keeps(first).await);

    // Its own next one takes the place.
    let running = alice.bring(second, LONGEST).await.unwrap();
    assert!(!alice.keeps(first).await);
    drop(running);
    assert!(alice.keeps(second).await);
}

/// Directories take a place on the disk too, and one byte of a name can make one.
#[tokio::test]
async fn nested_directories_count_as_files() {
    let (sender, receiver) = Node::spawn_pair().await;
    let names = ["a", "b", "c"].map(|first| format!("{first}/{}file", "d/".repeat(400_000)));
    let names = names.each_ref().map(|name| (name.as_str(), ""));
    let (offer, _) = sender.directory_offer(&names).await;

    let answer = sender.offer(&receiver, offer).await;

    assert_eq!(answer.error.as_deref(), Some(TOO_MANY));
    assert_eq!(receiver.received(), []);
}

/// Its receiver would refuse it.
#[tokio::test]
async fn a_directory_with_too_long_names_is_not_offered() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let source = node.tmp.path().join("photo");
    std::fs::write(&source, "pixels").unwrap();
    let content = &node.mgr.inner.content;
    let mut files = Vec::new();
    for name in ["a", "b"] {
        let file = content.import(&source).await.unwrap();
        files.push((name.repeat(65 * MIB), file));
    }

    let imported = content.import_directory(files).await;

    let refused = imported.err().expect("it is refused");
    assert_eq!(refused.to_string(), TOO_MANY);
}
