//! The process that the daemon starts for an SFTP session.
#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;

use russh_sftp::client::SftpSession;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Longer than anything below should take, so that only a hang ends it.
const PATIENCE: Duration = Duration::from_secs(60);

#[tokio::test]
async fn it_serves_files_until_its_client_is_done() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: these always succeed.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_tunnetd"))
        .arg("__ssh-session")
        .env_clear()
        .env("TUNNET_SSH_UID", uid.to_string())
        .env("TUNNET_SSH_GID", gid.to_string())
        .env("TUNNET_SSH_HOME", dir.path())
        .env("TUNNET_SSH_SFTP", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
    let content: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();

    let session = async {
        let client = SftpSession::new(stream).await.unwrap();
        let mut file = client.create("file").await.unwrap();
        file.write_all(&content).await.unwrap();
        file.shutdown().await.unwrap();
        let mut file = client.open("file").await.unwrap();
        let mut read = Vec::new();
        file.read_to_end(&mut read).await.unwrap();
        file.shutdown().await.unwrap();
        client.close().await.unwrap();
        (read, child.wait().await.unwrap())
    };
    let session = tokio::time::timeout(PATIENCE, session).await;
    let (read, status) = session.expect("it answers, and ends");

    assert!(read == content, "read {} bytes", read.len());
    assert!(std::fs::read(dir.path().join("file")).unwrap() == content);
    assert!(status.success(), "{status}");
}
