//! Client-side Local Management API transport: Unix sockets / Windows named pipes.

use std::io;
use std::path::{Path, PathBuf};

/// Resolve the fixed Local Management API endpoint: a socket or a pipe.
pub fn default_api_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("TUNNET_API_PATH") {
        return PathBuf::from(override_path);
    }
    #[cfg(unix)]
    {
        unix_api_candidates()
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("/tmp/tunnetd.sock"))
    }
    #[cfg(windows)]
    {
        PathBuf::from(tunnet_common::local_api::PIPE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("tunnetd.api")
    }
}

#[cfg(unix)]
fn unix_api_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut push = |p: PathBuf| {
        if !paths.iter().any(|x| x == &p) {
            paths.push(p);
        }
    };
    if let Ok(override_path) = std::env::var("TUNNET_API_PATH") {
        push(PathBuf::from(override_path));
    }
    if let Ok(dir) = std::env::var("TUNNET_RUNTIME_DIR") {
        push(PathBuf::from(dir).join("tunnetd.sock"));
    }
    push(PathBuf::from("/run/tunnet/tunnetd.sock"));
    push(PathBuf::from("/tmp/tunnetd.sock"));
    paths
}

/// Client-side connect to a running Local API endpoint.
pub async fn connect(path: &Path) -> io::Result<ClientStream> {
    #[cfg(unix)]
    {
        let mut last = None;
        let mut tried = std::collections::HashSet::new();
        for candidate in std::iter::once(path.to_path_buf()).chain(unix_api_candidates()) {
            if !tried.insert(candidate.clone()) {
                continue;
            }
            match tokio::net::UnixStream::connect(&candidate).await {
                Ok(stream) => return Ok(ClientStream::Unix(stream)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("unix socket connect failed")))
    }
    #[cfg(windows)]
    {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;

        let mut last = None;
        for _ in 0..40 {
            match ClientOptions::new().open(tunnet_common::local_api::pipe_of(path)) {
                Ok(pipe) => return Ok(ClientStream::Windows(pipe)),
                Err(e) => last = Some(e),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(last.unwrap_or_else(|| io::Error::other("named pipe connect failed")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Local API not supported on this platform",
        ))
    }
}

/// Returns true when a live Local API endpoint is reachable.
pub async fn endpoint_reachable(path: &Path) -> bool {
    connect(path).await.is_ok()
}

pub enum ClientStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Windows(tokio::net::windows::named_pipe::NamedPipeClient),
}
