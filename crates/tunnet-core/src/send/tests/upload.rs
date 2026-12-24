//! Sending through the Local API.

use std::convert::Infallible;

use bytes::Bytes;
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tunnet_client::TunnetClient;
use tunnet_common::upload::{
    MAX_UPLOAD_HEADER_BYTES, UPLOAD_CONTENT_TYPE, UploadEntry, encode_upload_header,
};

use super::super::disk::DiskSpace;
use super::super::upload::MAX_UPLOADS;
use super::*;
use crate::local_api::test_support::ApiFixture;
use crate::local_api::{AdminUsers, LocalApiServer, server};

/// A sending node with a Local API, and the node it sends to.
struct Mesh {
    sender: Node,
    receiver: Node,
    socket: PathBuf,
    _server: LocalApiServer,
    api: ApiFixture,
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
            api,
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
    let content = "0123456789abcde\n".repeat(40_000);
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
async fn a_client_learns_why_it_was_refused_while_it_still_sends() {
    let mesh = Mesh::spawn().await;
    let source = mesh.sender.tmp.path().join("photo.raw");
    let file = File::create(&source).unwrap();
    file.set_len(256 * 1024 * 1024).unwrap();

    for _ in 0..20 {
        let refused = mesh
            .client()
            .transfers_send(&source, "nobody", None)
            .await
            .unwrap_err();

        assert_eq!(refused.to_string(), "peer not found: nobody");
    }
}

#[tokio::test]
async fn a_client_that_goes_away_half_way_leaves_nothing() {
    let mesh = Mesh::spawn().await;
    let area = &mesh.api.state.uploads;
    let mut connection = tokio::net::UnixStream::connect(&mesh.socket).await.unwrap();
    let head = format!(
        "POST /v1/transfers/send HTTP/1.1\r\nhost: tunnetd\r\n\
         content-type: {UPLOAD_CONTENT_TYPE}\r\ntransfer-encoding: chunked\r\n\r\n"
    );
    let photos = directory_upload(&[("a.jpg", "pixels"), ("b.jpg", "more pixels")]);
    let half = &photos[..photos.len() - 20];
    let chunk = [format!("{:x}\r\n", half.len()).as_bytes(), half, b"\r\n"].concat();
    connection.write_all(head.as_bytes()).await.unwrap();
    connection.write_all(&chunk).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while staged_files(area).len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("both files arrive");

    drop(connection);

    expect_nothing_left(area, &mesh.sender, &mesh.receiver).await;
}

#[tokio::test]
async fn an_answer_reaches_a_client_that_writes_all_before_it_reads() {
    let mesh = Mesh::spawn().await;
    let mut connection = tokio::net::UnixStream::connect(&mesh.socket).await.unwrap();
    let body = r#"{"path":"/etc/shadow","target":"receiver"}"#;
    let request = format!(
        "POST /v1/transfers/send HTTP/1.1\r\nhost: tunnetd\r\nconnection: close\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    connection.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    connection.read_to_string(&mut answer).await.unwrap();

    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    assert!(answer.contains("update the client"), "{answer}");
}

/// Two nodes, and an upload area of the sending one.
struct Uploads {
    sender: Node,
    receiver: Node,
    area: UploadArea,
}

type Body = stream::BoxStream<'static, Result<Bytes, Infallible>>;

impl Uploads {
    async fn spawn() -> Self {
        Self::spawn_with(|paths| UploadArea::open(paths, ProcessRights::Ordinary)).await
    }

    async fn spawn_with(open: impl FnOnce(&StatePaths) -> UploadArea) -> Self {
        let (sender, receiver) = Node::spawn_pair().await;
        let state = sender.tmp.path().canonicalize().unwrap().join("state");
        std::fs::create_dir(&state).unwrap();
        set_mode(&state, 0o755);
        let area = open(&StatePaths::from_dir(state));
        Self {
            sender,
            receiver,
            area,
        }
    }

    async fn receive(&self, mut body: Body) -> Result<Vec<TransferRecord>, UploadError> {
        self.area.receive(&self.sender.mgr, &mut body).await
    }

    /// Why `body` is refused. Checks that it leaves nothing behind.
    async fn refusal(&self, body: Body) -> UploadError {
        let refused = tokio::time::timeout(Duration::from_secs(20), self.receive(body))
            .await
            .expect("an answer")
            .expect_err("a refusal");
        expect_nothing_left(&self.area, &self.sender, &self.receiver).await;
        refused
    }
}

fn staged_files(area: &UploadArea) -> Vec<PathBuf> {
    let list = |dir: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).into_iter().flatten();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    list(area.dir.path())
        .iter()
        .flat_map(|dir| list(dir))
        .collect()
}

/// Checks that no upload is stored or became a transfer, once all have ended.
async fn expect_nothing_left(area: &UploadArea, sender: &Node, receiver: &Node) {
    let all = area.slots.acquire_many(MAX_UPLOADS as u32);
    let _all = tokio::time::timeout(Duration::from_secs(20), all)
        .await
        .expect("every upload ends");
    if let Ok(mut left) = std::fs::read_dir(area.dir.path()) {
        assert!(left.next().is_none(), "{:?}", staged_files(area));
    }
    for node in [sender, receiver] {
        let transfers = [node.mgr.list_active(), node.mgr.list_history()].concat();
        assert!(transfers.is_empty(), "{transfers:?}");
    }
}

fn in_one_piece(bytes: impl Into<Bytes>) -> Body {
    stream::iter([Ok(bytes.into())]).boxed()
}

fn upload_of(name: &str, content: SendContent) -> Vec<u8> {
    let request = SendFileRequest {
        target: "receiver".into(),
        message: None,
        name: name.into(),
        content,
    };
    encode_upload_header(&request).unwrap().to_vec()
}

fn entry(name: &str, size: u64) -> Bytes {
    let name = name.into();
    encode_upload_header(&UploadEntry::File { name, size }).unwrap()
}

fn end() -> Bytes {
    encode_upload_header(&UploadEntry::End).unwrap()
}

fn directory_upload(files: &[(&str, &str)]) -> Vec<u8> {
    let size = files.iter().map(|(_, text)| text.len() as u64).sum();
    let mut upload = upload_of("photos", SendContent::Directory { size });
    for (name, text) in files {
        upload.extend(entry(name, text.len() as u64));
        upload.extend(text.as_bytes());
    }
    upload.extend(end());
    upload
}

fn file_upload(name: &str, text: &str) -> Vec<u8> {
    let size = text.len() as u64;
    let mut upload = upload_of(name, SendContent::File { size });
    upload.extend(text.as_bytes());
    upload.extend(end());
    upload
}

#[tokio::test]
async fn an_upload_may_arrive_in_pieces_of_any_size() {
    for upload in [
        file_upload("a.jpg", "pixels"),
        directory_upload(&[("a/b.jpg", "pixels"), ("empty", ""), ("c", "more")]),
    ] {
        for size in [1, 7, upload.len()] {
            let uploads = Uploads::spawn().await;
            let pieces: Vec<_> = upload.chunks(size).map(Bytes::copy_from_slice).collect();

            uploads
                .receive(stream::iter(pieces).map(Ok).boxed())
                .await
                .unwrap();

            let received = uploads.receiver.finished_transfer().await;
            assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
        }
    }
}

#[rstest]
#[case::file(file_upload("a.jpg", "pixels"))]
#[case::directory(directory_upload(&[("a/b.jpg", "pixels"), ("empty", "")]))]
#[tokio::test]
async fn an_upload_cut_off_anywhere_leaves_nothing(#[case] upload: Vec<u8>) {
    let uploads = Uploads::spawn().await;
    for len in 0..upload.len() {
        let cut = upload[..len].to_vec();

        let refused = uploads.refusal(in_one_piece(cut)).await;

        assert!(matches!(refused, UploadError::CutOff), "{len}: {refused}");
    }
}

#[rstest]
#[case::parent("../../x")]
#[case::absolute("/etc/cron.d/x")]
#[case::empty("")]
#[case::empty_component("a//b")]
#[case::nul("a\0b")]
#[tokio::test]
async fn an_unsafe_name_fails_the_upload(#[case] name: &str) {
    let uploads = Uploads::spawn().await;
    for upload in [
        file_upload(name, "bad"),
        directory_upload(&[("good.txt", "good"), (name, "bad")]),
    ] {
        let refused = uploads.refusal(in_one_piece(upload)).await;

        assert!(
            matches!(&refused, UploadError::UnsafeName { name: refused, .. } if refused == name),
            "{refused}"
        );
    }
}

#[rstest]
#[case::twice(&["a.txt", "b.txt"], "a.txt")]
#[case::file_then_directory(&["a", "a-b", "a.txt"], "a/b")]
#[case::directory_then_file(&["a-b", "a/b", "a/c"], "a")]
#[case::deep_directory_then_file(&["a/b/c/d", "a/b.txt"], "a/b")]
#[case::file_then_deep_directory(&["a/b", "a/b-c/d"], "a/b/c/d")]
#[tokio::test]
async fn names_that_cannot_exist_together_fail_the_upload_at_once(
    #[case] first: &[&str],
    #[case] conflicting: &str,
) {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.stall = Duration::from_millis(500);
    let mut upload = upload_of("photos", SendContent::Directory { size: 0 });
    for name in first {
        upload.extend(entry(name, 0));
    }
    upload.extend(entry(conflicting, 1));

    // The content of the last file never comes.
    let body = in_one_piece(upload).chain(stream::pending()).boxed();
    let refused = uploads.refusal(body).await;

    let reason = format!("{conflicting:?} is in the upload twice, or as a file and a directory");
    assert_eq!(refused.to_string(), reason);
}

#[rstest]
#[case::unsafe_name(&["../"], "unsafe file name \"../é")]
#[case::twice(&["", ""], "\"é")]
#[tokio::test]
async fn a_very_long_name_is_shortened_when_an_upload_is_refused(
    #[case] starts: &[&str],
    #[case] quoted: &str,
) {
    let uploads = Uploads::spawn().await;
    let names: Vec<_> = starts
        .iter()
        .map(|start| format!("{start}{}", "é".repeat(20_000)))
        .collect();
    let files: Vec<_> = names.iter().map(|name| (name.as_str(), "x")).collect();

    let refused = uploads
        .refusal(in_one_piece(directory_upload(&files)))
        .await
        .to_string();

    assert!(refused.starts_with(quoted), "{refused:.200}");
    names::assert_short(&refused);
}

#[tokio::test]
async fn similar_names_do_not_conflict() {
    let uploads = Uploads::spawn().await;
    let files = [
        "a.txt", "a/b", "a-b", "A", "a/b.txt", "a/b-c/d", "ab", "a0/b",
    ];
    let files = files.map(|name| (name, "x"));

    let upload = in_one_piece(directory_upload(&files));
    let sent = uploads.receive(upload).await.unwrap();

    assert_eq!(sent[0].size, files.len() as u64);
}

/// Goes on for ever with the pieces that `next` makes from their number.
fn endless(first: Vec<u8>, next: impl Fn(u64) -> Bytes + Send + 'static, pause: Duration) -> Body {
    let more = stream::unfold(0, move |number| {
        let piece = next(number);
        async move {
            tokio::time::sleep(pause).await;
            Some((Ok(piece), number + 1))
        }
    });
    in_one_piece(first).chain(more).boxed()
}

#[rstest]
#[case::silent(Duration::MAX)]
#[case::dripping(Duration::from_millis(1))]
#[tokio::test]
async fn an_upload_that_stalls_is_dropped(#[case] pause: Duration) {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.stall = Duration::from_millis(200);
    let start = upload_of("a.jpg", SendContent::File { size: 1 << 20 });

    // At a byte per millisecond, the next 16 KiB take far longer than the limit.
    let body = endless(start, |_| Bytes::from_static(b"x"), pause);
    let refused = uploads.refusal(body).await;

    assert!(matches!(refused, UploadError::Stalled), "{refused}");
}

#[rstest]
#[case::many(1)]
#[case::long(10_000)]
#[tokio::test]
async fn an_endless_list_of_names_is_dropped(#[case] len: usize) {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.names = 100_000;
    let start = upload_of("photos", SendContent::Directory { size: 0 });

    let numbered = move |number| entry(&format!("{}{number}", "x".repeat(len)), 0);
    let body = endless(start, numbered, Duration::ZERO);
    let refused = uploads.refusal(body).await;

    assert!(matches!(refused, UploadError::TooManyNames), "{refused}");
}

/// A disk on which uploads may use 500 bytes.
fn nearly_full_disk(_: &Path) -> std::io::Result<DiskSpace> {
    Ok(DiskSpace {
        available: 1000,
        total: 10_000,
    })
}

/// While it is imported, a file exists twice, and in a Direct network encrypted
/// too. Whatever a directory announces, its largest file must fit like that.
#[rstest]
#[case::file(None, SendContent::File { size: 250 }, &[250])]
#[case::encrypted_file(Some("5a".repeat(32)), SendContent::File { size: 166 }, &[166])]
#[case::directory(None, SendContent::Directory { size: 300 }, &[200, 50, 50])]
#[case::silent_directory(None, SendContent::Directory { size: 0 }, &[100, 200])]
#[tokio::test]
async fn an_upload_must_leave_the_spare_disk_space_free(
    #[case] content_key: Option<String>,
    #[case] content: SendContent,
    #[case] sizes: &[usize],
) {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.disk_space = nearly_full_disk;
    uploads.sender.mgr.set_content_key(content_key);
    let upload = |grown| {
        let mut content = content;
        if let SendContent::File { size } = &mut content {
            *size += grown;
        }
        let mut upload = upload_of("photos", content);
        for (index, size) in sizes.iter().enumerate() {
            let size = size + grown as usize;
            if let SendContent::Directory { .. } = content {
                upload.extend(entry(&index.to_string(), size as u64));
            }
            upload.extend(vec![b'x'; size]);
        }
        upload.extend(end());
        in_one_piece(upload)
    };

    uploads.receive(upload(0)).await.unwrap();
    let transfers = uploads.sender.mgr.inner.transfers.lock().len();
    let refused = uploads
        .receive(upload(if sizes.len() > 1 { 101 } else { 1 }))
        .await;

    assert!(matches!(refused, Err(UploadError::DiskFull)), "{refused:?}");
    assert_eq!(uploads.sender.mgr.inner.transfers.lock().len(), transfers);
}

#[tokio::test]
async fn a_directory_too_large_for_the_disk_is_refused_before_it_arrives() {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.disk_space = nearly_full_disk;
    uploads.area.limits.stall = Duration::from_millis(500);
    let announced = upload_of("photos", SendContent::Directory { size: 501 });

    let body = in_one_piece(announced).chain(stream::pending()).boxed();
    let refused = uploads.refusal(body).await;

    assert!(matches!(refused, UploadError::DiskFull), "{refused}");
}

#[tokio::test]
async fn uploads_that_run_together_share_the_free_disk_space() {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.disk_space = nearly_full_disk;
    let of_size = |size: usize| in_one_piece(file_upload("a.jpg", &"x".repeat(size)));
    let begun = upload_of("a.jpg", SendContent::File { size: 200 });
    {
        let unfinished = in_one_piece(begun).chain(stream::pending()).boxed();
        let mut unfinished = std::pin::pin!(uploads.receive(unfinished));
        while staged_files(&uploads.area).is_empty() {
            let pause = tokio::time::sleep(Duration::from_millis(1));
            tokio::select! {
                ended = &mut unfinished => panic!("{ended:?}"),
                () = pause => {}
            }
        }

        // The first still needs 400 bytes of the 500.
        let refused = uploads.receive(of_size(51)).await;
        assert!(matches!(refused, Err(UploadError::DiskFull)), "{refused:?}");
        uploads.receive(of_size(50)).await.unwrap();
    }

    uploads.receive(of_size(250)).await.unwrap();
}

#[tokio::test]
async fn only_so_many_uploads_run_at_once() {
    let mut uploads = Uploads::spawn().await;
    uploads.area.limits.stall = Duration::from_millis(50);
    let others = uploads.area.slots.clone();
    let others = others.acquire_many_owned(MAX_UPLOADS as u32).await.unwrap();

    let one_more = uploads.receive(in_one_piece(file_upload("a.jpg", "pixels")));
    let refused = tokio::time::timeout(Duration::from_secs(20), one_more)
        .await
        .expect("an answer")
        .unwrap_err();

    assert!(matches!(refused, UploadError::Busy), "{refused}");
    drop(others);
    uploads
        .receive(in_one_piece(file_upload("a.jpg", "pixels")))
        .await
        .unwrap();
}

#[rstest]
#[case::path(br#"{"target":"receiver","path":"/etc/shadow"}"#.to_vec())]
#[case::extra_path(
    br#"{"target":"receiver","name":"a","content":{"directory":{"size":0}},"path":"/etc/shadow"}"#.to_vec()
)]
#[case::not_json(b"pixels".to_vec())]
#[case::too_long(vec![b' '; MAX_UPLOAD_HEADER_BYTES + 1])]
#[tokio::test]
async fn a_malformed_header_fails_the_upload(#[case] header: Vec<u8>) {
    let uploads = Uploads::spawn().await;
    let mut upload = u32::try_from(header.len()).unwrap().to_be_bytes().to_vec();
    upload.extend(header);

    let refused = uploads.refusal(in_one_piece(upload)).await;

    assert!(matches!(refused, UploadError::Malformed(_)), "{refused}");
}

#[tokio::test]
async fn data_after_the_end_fails_the_upload() {
    let uploads = Uploads::spawn().await;
    let mut upload = directory_upload(&[("a", "one")]);
    upload.push(b'x');
    let two = in_one_piece(directory_upload(&[("a", "one")]))
        .chain(in_one_piece(end()))
        .boxed();

    for upload in [in_one_piece(upload), two] {
        let refused = uploads.refusal(upload).await;
        assert!(matches!(refused, UploadError::Malformed(_)), "{refused}");
    }
}

#[tokio::test]
async fn uploads_of_an_earlier_run_are_removed_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_dir(tmp.path().to_path_buf());
    let uuid = Uuid::new_v4();
    let left = paths.uploads_dir().join(uuid.to_string());
    std::fs::create_dir_all(&left).unwrap();
    std::fs::write(left.join("0"), "secret").unwrap();
    // None of these has a name that the daemon gives to an upload.
    let kept = ["notes".to_string(), uuid.simple().to_string()];
    for name in &kept {
        std::fs::create_dir(paths.uploads_dir().join(name)).unwrap();
    }
    let file = Uuid::new_v4().to_string();
    std::fs::write(paths.uploads_dir().join(&file), "mine").unwrap();

    UploadArea::open(&paths, ProcessRights::Ordinary);

    let mut left = names_in(&paths.uploads_dir());
    left.sort();
    let mut kept: Vec<_> = kept
        .into_iter()
        .chain([file])
        .map(std::ffi::OsString::from)
        .collect();
    kept.sort();
    assert_eq!(left, kept);
}

/// Shows the uploads directory as alice's, and all else as root's.
fn look_at_uploads_of_alice(path: &Path) -> std::io::Result<inbox::Entry> {
    let mut entry = inbox::look_as_root(path)?;
    if path.ends_with("uploads") {
        entry.owner = 1000;
    }
    Ok(entry)
}

fn photo() -> Body {
    in_one_piece(file_upload("photo.jpg", "pixels"))
}

#[tokio::test]
async fn a_privileged_daemon_takes_uploads_in_a_directory_only_it_can_open() {
    use std::os::unix::fs::PermissionsExt;

    let uploads = Uploads::spawn_with(|paths| {
        std::fs::create_dir(paths.uploads_dir()).unwrap();
        set_mode(&paths.uploads_dir(), 0o755);
        let left = paths.uploads_dir().join(Uuid::new_v4().to_string());
        std::fs::create_dir(&left).unwrap();
        std::fs::write(left.join("0"), "secret").unwrap();
        UploadArea::open_as_root(paths, inbox::look_as_root)
    })
    .await;

    // Nobody else can take the name before the first upload.
    let dir = std::fs::symlink_metadata(uploads.area.dir.path()).unwrap();
    assert_eq!(dir.permissions().mode() & 0o7777, 0o700);
    let left = std::fs::read_dir(uploads.area.dir.path()).unwrap();
    assert_eq!(left.count(), 0);
    uploads.receive(photo()).await.unwrap();
    let received = uploads.receiver.finished_transfer().await;
    assert_eq!(received.status, TransferStatus::Completed, "{received:?}");
}

#[tokio::test]
async fn a_privileged_daemon_refuses_uploads_into_a_directory_of_another_account() {
    let uploads = Uploads::spawn_with(|paths| {
        std::fs::create_dir(paths.uploads_dir()).unwrap();
        UploadArea::open_as_root(paths, look_at_uploads_of_alice)
    })
    .await;

    let refused = uploads.refusal(photo()).await;

    let reason = format!(
        "this daemon cannot take in files: {} is owned by uid 1000, not root",
        uploads.area.dir.path().display()
    );
    assert_eq!(refused.to_string(), reason);
}

#[tokio::test]
async fn a_privileged_daemon_refuses_uploads_where_others_can_replace_the_directory() {
    let uploads =
        Uploads::spawn_with(|paths| UploadArea::open_as_root(paths, inbox::look_as_root)).await;
    let state = uploads.area.dir.path().parent().unwrap();
    set_mode(state, 0o777);

    let refused = uploads.refusal(photo()).await;

    let reason = format!(
        "this daemon cannot take in files: {} is writable by group or others",
        state.display()
    );
    assert_eq!(refused.to_string(), reason);
}

/// The directory that the link leads to, with a file that must survive.
fn elsewhere(state: &Path) -> PathBuf {
    let elsewhere = state.with_file_name("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    set_mode(&elsewhere, 0o755);
    std::fs::write(elsewhere.join("mine.txt"), "mine").unwrap();
    elsewhere
}

fn names_in(dir: &Path) -> Vec<std::ffi::OsString> {
    let entries = std::fs::read_dir(dir).unwrap();
    entries.map(|entry| entry.unwrap().file_name()).collect()
}

#[rstest]
#[tokio::test]
async fn a_link_in_place_of_the_uploads_directory_is_not_followed(
    #[values(ProcessRights::Privileged, ProcessRights::Ordinary)] rights: ProcessRights,
    #[values(true, false)] planted_before_start: bool,
) {
    let plant = |dir: &Path| {
        std::fs::remove_dir(dir).ok();
        std::os::unix::fs::symlink(elsewhere(dir.parent().unwrap()), dir).unwrap();
    };
    let uploads = Uploads::spawn_with(|paths| {
        if planted_before_start {
            plant(&paths.uploads_dir());
        }
        match rights {
            ProcessRights::Privileged => UploadArea::open_as_root(paths, inbox::look_as_root),
            ProcessRights::Ordinary => UploadArea::open(paths, rights),
        }
    })
    .await;
    let dir = uploads.area.dir.path();
    if !planted_before_start {
        plant(dir);
    }

    let refused = uploads.receive(photo()).await.expect_err("a link");

    let elsewhere = dir.parent().unwrap().with_file_name("elsewhere");
    assert_eq!(names_in(&elsewhere), ["mine.txt"]);
    let refused = refused.to_string();
    let link = format!("this daemon cannot take in files: {} ", dir.display());
    assert!(refused.starts_with(&link), "{refused}");
}
