//! What transfers leave on the disk.

use super::*;

const MIB: usize = 1024 * 1024;

/// The size of all files in `dir`.
fn bytes_in(dir: &Path) -> u64 {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => bytes_in(&entry.path()),
            Ok(meta) => meta.len(),
            // Deleted since it was listed.
            Err(_) => 0,
        })
        .sum()
}

impl Node {
    fn stored_bytes(&self) -> u64 {
        bytes_in(&self.tmp.path().join("blobs"))
    }

    async fn expect_at_most(&self, bytes: u64) {
        let shrinks = async {
            while self.stored_bytes() > bytes {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(20), shrinks)
            .await
            .is_err()
        {
            panic!("{} bytes are left, not {bytes}", self.stored_bytes());
        }
    }

    /// Writes a file of one MiB that no other name gives.
    fn large_file(&self, name: &str) -> PathBuf {
        let path = self.tmp.path().join(name);
        let line = format!("{name:>15}\n");
        std::fs::write(&path, line.repeat(MIB / line.len())).unwrap();
        path
    }

    /// Sends `path`, and returns how that ended on both sides.
    async fn send_to(&self, receiver: &Self, path: &Path) -> [TransferStatus; 2] {
        let sent = self.mgr.send_file(path, "receiver", None).await.unwrap();
        let id = &sent[0].transfer_id;
        let ends = [self.finished(id).await, receiver.finished(id).await];
        // The receiver closes the connection after each transfer.
        let peer = receiver.router.endpoint().id();
        self.mgr.inner.pool.drop_peer(peer).await;
        ends.map(|end| end.status)
    }

    fn answer_offers_with(&self, consent: SendConsentMode) {
        let change = SendConfigChange {
            consent: Some(consent),
            ..Default::default()
        };
        self.mgr.change_config(change).unwrap();
    }
}

#[tokio::test]
async fn transfers_that_have_ended_leave_nothing_in_the_store() {
    let (sender, receiver) = Node::spawn_pair().await;
    for node in [&sender, &receiver] {
        *node.mgr.inner.retention.lock() = Duration::ZERO;
    }
    let small = sender.tmp.path().join("small");
    std::fs::write(&small, "first").unwrap();
    let completed = [TransferStatus::Completed; 2];
    assert_eq!(sender.send_to(&receiver, &small).await, completed);
    let before = [&sender, &receiver].map(Node::stored_bytes);

    for index in 0..8 {
        let source = sender.large_file(&format!("accepted {index}"));
        assert_eq!(sender.send_to(&receiver, &source).await, completed);
    }
    let many = sender.tmp.path().join("many");
    std::fs::create_dir(&many).unwrap();
    for index in 0..500 {
        let text = format!("{index:>15}\n").repeat(640);
        std::fs::write(many.join(index.to_string()), text).unwrap();
    }
    assert_eq!(sender.send_to(&receiver, &many).await, completed);

    receiver.answer_offers_with(SendConsentMode::Deny);
    for index in 0..4 {
        let source = sender.large_file(&format!("refused {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Rejected; 2]);
    }

    receiver.answer_offers_with(SendConsentMode::AutoAccept);
    // All of it arrives, but it cannot be saved.
    let inbox = receiver.mgr.inbox_path();
    std::fs::rename(&inbox, inbox.with_file_name("moved")).unwrap();
    std::fs::write(&inbox, "in the way").unwrap();
    for index in 0..4 {
        let source = sender.large_file(&format!("failed {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Failed; 2]);
    }
    std::fs::remove_file(&inbox).unwrap();
    std::fs::write(&small, "last").unwrap();
    assert_eq!(sender.send_to(&receiver, &small).await, completed);

    for (node, before) in [&sender, &receiver].into_iter().zip(before) {
        node.expect_at_most(before + 2 * MIB as u64).await;
    }
}

/// The node may use what is in its store plus three MiB.
fn disk_of_three_mib(dir: &Path) -> std::io::Result<disk::DiskSpace> {
    let store = dir.ancestors().find(|dir| dir.join("blobs").is_dir());
    let used = bytes_in(&store.unwrap_or(dir).join("blobs/data"));
    Ok(disk::DiskSpace {
        available: (4 * MIB as u64).saturating_sub(used),
        total: 20 * MIB as u64,
    })
}

/// Each needs one MiB in the store and one in the inbox.
#[tokio::test]
async fn the_space_of_a_transfer_that_has_ended_can_be_used_again() {
    let (sender, receiver) = Node::spawn_pair().await;
    *receiver.mgr.inner.disk_space.lock() = disk_of_three_mib;

    for index in 0..4 {
        let source = sender.large_file(&format!("photo {index}"));
        let ends = sender.send_to(&receiver, &source).await;
        assert_eq!(ends, [TransferStatus::Completed; 2], "photo {index}");
        let data = receiver.tmp.path().join("blobs/data");
        tokio::time::timeout(Duration::from_secs(20), async {
            while bytes_in(&data) > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the store gives the space back");
    }
}
