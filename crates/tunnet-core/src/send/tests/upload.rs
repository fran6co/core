//! Sending through the Local API, over a real socket.

use tunnet_client::TunnetClient;

use super::*;
use crate::local_api::test_support::ApiFixture;
use crate::local_api::{AdminUsers, LocalApiServer, server};

/// A sending node with a Local API, and the node it sends to.
struct Mesh {
    sender: Node,
    receiver: Node,
    socket: PathBuf,
    _server: LocalApiServer,
    _api: ApiFixture,
}

impl Mesh {
    async fn spawn() -> Self {
        let (sender, receiver) = Node::spawn_pair().await;
        let mut api = ApiFixture::with_rights(ProcessRights::Ordinary).await;
        Arc::get_mut(&mut api.state).unwrap().send = sender.mgr.clone();
        let socket = sender.tmp.path().join("api.sock");
        let admins = AdminUsers::from_config_file(sender.tmp.path().join("tunnet.toml"));
        let server = server::spawn_at(socket.clone(), api.state.clone(), admins).unwrap();
        Self {
            sender,
            receiver,
            socket,
            _server: server,
            _api: api,
        }
    }

    fn client(&self) -> TunnetClient {
        TunnetClient::with_path(&self.socket)
    }
}

#[rstest]
#[case::plain(None)]
#[case::encrypted(Some("5a".repeat(32)))]
#[tokio::test]
async fn a_file_sent_by_a_client_arrives_intact(#[case] content_key: Option<String>) {
    let mesh = Mesh::spawn().await;
    mesh.sender.mgr.set_content_key(content_key.clone());
    mesh.receiver.mgr.set_content_key(content_key);
    let source = mesh.sender.tmp.path().join("été 2024.jpg");
    let content = "0123456789abcde\n".repeat(200_000);
    std::fs::write(&source, &content).unwrap();
    let link = mesh.sender.tmp.path().join("link.jpg");
    std::os::unix::fs::symlink(&source, &link).unwrap();

    for path in [&source, &link] {
        let sent = mesh
            .client()
            .transfers_send(path, "receiver", Some("look".into()))
            .await
            .unwrap();

        assert_eq!(sent.transfers.len(), 1);
        assert_eq!(sent.transfers[0].size, content.len() as u64);
        assert_eq!(sent.transfers[0].message.as_deref(), Some("look"));
        assert!(!sent.transfers[0].is_directory);
        let id = &sent.transfers[0].transfer_id;
        let received = mesh.receiver.finished(id).await;
        assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    }

    let expected = [
        file("inbox/link.jpg", &content),
        file("inbox/été 2024.jpg", &content),
    ];
    assert!(mesh.receiver.received() == expected);
}

#[rstest]
#[case::plain(None)]
#[case::encrypted(Some("5a".repeat(32)))]
#[tokio::test]
async fn a_directory_sent_by_a_client_arrives_intact(#[case] content_key: Option<String>) {
    let mesh = Mesh::spawn().await;
    mesh.sender.mgr.set_content_key(content_key.clone());
    mesh.receiver.mgr.set_content_key(content_key);
    let source = mesh.sender.tmp.path().join("photos");
    let large = "0123456789abcde\n".repeat(20_000);
    std::fs::create_dir_all(source.join("2024/été")).unwrap();
    std::fs::write(source.join("empty"), "").unwrap();
    std::fs::write(source.join("2024/large"), &large).unwrap();
    std::fs::write(source.join(r"2024/été/a\b: c.txt"), "nested").unwrap();
    std::os::unix::fs::symlink("empty", source.join("link")).unwrap();
    std::os::unix::fs::symlink("2024", source.join("2024/link")).unwrap();

    let sent = mesh
        .client()
        .transfers_send(&source, "receiver", None)
        .await
        .unwrap();

    assert_eq!(
        sent.transfers[0].size,
        (large.len() + "nested".len()) as u64
    );
    assert!(sent.transfers[0].is_directory);
    let received = mesh.receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
    let expected = [
        directory("inbox/photos"),
        directory("inbox/photos/2024"),
        file("inbox/photos/2024/large", &large),
        directory("inbox/photos/2024/été"),
        file(r"inbox/photos/2024/été/a\b: c.txt", "nested"),
        file("inbox/photos/empty", ""),
    ];
    assert!(mesh.receiver.received() == expected);
}

#[tokio::test]
async fn a_client_learns_that_the_target_is_unknown() {
    let mesh = Mesh::spawn().await;
    let source = mesh.sender.tmp.path().join("photo.jpg");
    std::fs::write(&source, "pixels").unwrap();

    let refused = mesh
        .client()
        .transfers_send(&source, "nobody", None)
        .await
        .unwrap_err();

    assert_eq!(refused.to_string(), "peer not found: nobody");
}
