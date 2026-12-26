//! Client-side Local Management API transport: Unix sockets / Windows named pipes.

use std::io;
use std::path::Path;

/// Connects to a socket or a pipe.
pub async fn connect(path: &Path) -> io::Result<ClientStream> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(path).await?;
        Ok(ClientStream::Unix(stream))
    }
    #[cfg(windows)]
    {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;

        let mut last = None;
        for _ in 0..40 {
            match ClientOptions::new().open(path) {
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

/// Whether someone listens there but takes no other client now.
pub fn is_busy(error: &io::Error) -> bool {
    #[cfg(windows)]
    let busy = Some(windows::Win32::Foundation::ERROR_PIPE_BUSY.0 as i32);
    #[cfg(not(windows))]
    let busy = None;
    busy.is_some() && error.raw_os_error() == busy
}

pub enum ClientStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Windows(tokio::net::windows::named_pipe::NamedPipeClient),
}
