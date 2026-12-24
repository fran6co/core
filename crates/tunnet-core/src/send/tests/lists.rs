//! Directories whose list of files a hostile sender chose.

use super::super::content::TransferContent;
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

/// A deletion follows all of them at once.
#[tokio::test]
async fn unfinished_directories_share_a_limit() {
    let node = Node::spawn(&MemoryLookup::new()).await;
    let content = &node.mgr.inner.content;
    let mut downloads = Vec::new();
    for name in ["1", "2", "3", "4"] {
        let directory = HashAndFormat::hash_seq(Hash::new(name));
        downloads.push(content.download(directory).await.unwrap());
    }
    let take = |index: usize, bytes: usize| {
        let directory = HashAndFormat::hash_seq(Hash::new((index + 1).to_string()));
        let taken = content.take_list(directory, bytes as u64);
        taken.map_err(|error| error.to_string())
    };

    assert_eq!(take(0, LONGEST), Ok(()));
    assert_eq!(take(1, LONGEST), Ok(()));
    let crowded = "too many files in directories that are arriving; try again later";
    assert_eq!(take(2, LONGEST), Err(crowded.into()));
    assert_eq!(take(3, 1000 * 32), Ok(()), "a small one always fits");

    // What a failed download has brought gives way.
    drop(downloads.remove(0));
    assert_eq!(take(2, LONGEST), Ok(()));
}

/// They were all accepted by an earlier run that had no limit, or crashed.
#[tokio::test]
async fn a_start_keeps_only_as_many_unfinished_directories_as_fit() {
    let dir = tempfile::tempdir().unwrap();
    let content = TransferContent::open(dir.path()).await.unwrap();
    let mut lists = Vec::new();
    for index in 1..=3 {
        // Of another length each. Only two of them fit.
        let list = list_of(24 * MIB + index * 32);
        let list = content.store().add_bytes(list).temp_tag().await.unwrap();
        lists.push(list.hash());
        let directory = HashAndFormat::hash_seq(list.hash());
        drop(content.download(directory).await.unwrap());
    }
    content.close().await;
    drop(content);

    let content = TransferContent::open(dir.path()).await.unwrap();
    content.delete_unused().await.unwrap();

    let left = content.store().list().hashes().await.unwrap();
    assert_eq!(left.len(), 2);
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
