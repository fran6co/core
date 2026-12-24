//! Cross-platform Local Management API transport: Unix domain sockets / Windows named pipes.

#[cfg(windows)]
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(windows)]
use tunnet_common::local_api::PIPE;

/// Process-wide override for the API endpoint, set programmatically.
///
/// Exists for embedders that cannot use the environment. Setting `TUNNET_API_PATH`
/// requires `std::env::set_var`, which is `unsafe` and genuinely unsound in a
/// process that is already multi-threaded: `setenv` races every concurrent
/// `getenv` in the process, including ones inside libc, not merely Tunnet's own
/// threads. Android hosts the agent inside an app whose JVM has many threads
/// running before any of our code executes, so the environment is not available
/// to us as a configuration channel.
static API_PATH_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

/// Pin the Local Management API endpoint for this process.
///
/// First call wins, so a late caller cannot move the endpoint out from under a
/// server that already bound it. Returns whether this call set the value.
pub fn set_api_path_override(path: impl Into<PathBuf>) -> bool {
    API_PATH_OVERRIDE.set(path.into()).is_ok()
}

/// The programmatic override, then the environment, then platform defaults.
fn api_path_override() -> Option<PathBuf> {
    if let Some(path) = API_PATH_OVERRIDE.get() {
        return Some(path.clone());
    }
    tunnet_common::local_api::named_api_path()
}

/// Sticky world-writable dirs already allow traversal; do not loosen them.
#[cfg(unix)]
fn should_chmod_api_parent(parent: &Path) -> bool {
    parent != Path::new("/") && parent != Path::new("/tmp") && parent != Path::new("/var/tmp")
}

/// Local users must reach the socket. Capability checks use SO_PEERCRED.
#[cfg(unix)]
fn apply_unix_api_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent()
        && should_chmod_api_parent(parent)
    {
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
    }
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
}

/// Path used when *binding* the listener (single socket).
#[cfg(unix)]
fn unix_bind_path() -> PathBuf {
    if let Some(override_path) = api_path_override() {
        return override_path;
    }
    if let Ok(dir) = std::env::var("TUNNET_RUNTIME_DIR") {
        return PathBuf::from(dir).join("tunnetd.sock");
    }
    let run_dir = Path::new("/run/tunnet");
    if run_dir.is_dir() {
        return run_dir.join("tunnetd.sock");
    }
    PathBuf::from("/tmp/tunnetd.sock")
}

/// Abstract listener accepting Local API connections.
pub struct ApiListener {
    #[cfg(unix)]
    unix: tokio::net::UnixListener,
    #[cfg(windows)]
    windows: WindowsListener,
    path: PathBuf,
}

#[cfg(windows)]
struct WindowsListener {
    pipe: String,
    /// Next server instance waiting for a client.
    pending: tokio::sync::Mutex<Option<tokio::net::windows::named_pipe::NamedPipeServer>>,
    /// The file that this listener wrote the name of its pipe to.
    marker: Option<PathBuf>,
}

/// Accepted duplex connection.
pub enum ApiStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Windows(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ApiListener {
    pub async fn bind() -> anyhow::Result<(Self, PathBuf)> {
        #[cfg(unix)]
        {
            let path = unix_bind_path();
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let unix = tokio::net::UnixListener::bind(&path)?;
            apply_unix_api_permissions(&path);
            tracing::info!(path = %path.display(), "Local API listening (unix)");
            Ok((
                Self {
                    unix,
                    path: path.clone(),
                },
                path,
            ))
        }
        #[cfg(windows)]
        {
            Self::bind_pipe(api_path_override())
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("Local API not supported on this platform");
        }
    }

    #[cfg(windows)]
    fn bind_pipe(marker: Option<PathBuf>) -> anyhow::Result<(Self, PathBuf)> {
        // Whoever chose a file for the name of the pipe reads it there.
        if let Some(marker) = &marker {
            if let Some(parent) = marker.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(marker, PIPE)?;
        }
        let first = create_server_pipe(PIPE, true)?;
        tracing::info!(pipe = PIPE, ?marker, "Local API listening (windows)");
        let path = marker.clone().unwrap_or_else(|| PIPE.into());
        Ok((
            Self {
                windows: WindowsListener {
                    pipe: PIPE.into(),
                    pending: tokio::sync::Mutex::new(Some(first)),
                    marker,
                },
                path: path.clone(),
            },
            path,
        ))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn bind_test(path: PathBuf) -> anyhow::Result<(Self, PathBuf)> {
        let unix = tokio::net::UnixListener::bind(&path)?;
        Ok((
            Self {
                unix,
                path: path.clone(),
            },
            path,
        ))
    }

    #[cfg(all(test, windows))]
    pub(crate) fn bind_test(path: PathBuf) -> anyhow::Result<(Self, PathBuf)> {
        let pipe = path.to_str().unwrap().to_owned();
        let first = create_server_pipe(&pipe, true)?;
        let windows = WindowsListener {
            pipe,
            pending: tokio::sync::Mutex::new(Some(first)),
            marker: None,
        };
        Ok((
            Self {
                windows,
                path: path.clone(),
            },
            path,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn accept(&self) -> anyhow::Result<ApiStream> {
        #[cfg(unix)]
        {
            let (stream, _) = self.unix.accept().await?;
            Ok(ApiStream::Unix(stream))
        }
        #[cfg(windows)]
        {
            let mut guard = self.windows.pending.lock().await;
            let server = guard.take().ok_or_else(|| {
                anyhow::anyhow!("Local API listener has no pending named pipe instance")
            })?;
            drop(guard);

            // Wait for the client on this instance first. Creating the next
            // instance before connect() races clients onto an unserved pipe.
            let connected = server.connect().await;

            // Without another instance, the name would be free for others to take.
            // So this one stays, and its client is accepted by the next call. It
            // must not be used for a second client: it may hold data of the first.
            let (next, accepted) = match create_server_pipe(&self.windows.pipe, false) {
                Ok(next) => (next, connected.map(|()| ApiStream::Windows(server))),
                Err(error) => (server, Err(error)),
            };
            *self.windows.pending.lock().await = Some(next);
            Ok(accepted?)
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("Local API not supported on this platform");
        }
    }
}

/// Create a named-pipe server instance that Authenticated Users can open.
///
/// Default SECURITY_ATTRIBUTES under Local System only allow SYSTEM, so a
/// normal user CLI (`tunnet status`) gets Access Denied even when the service
/// is healthy.
#[cfg(windows)]
fn create_server_pipe(
    name: &str,
    first_instance: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use tunnet_common::windows_security::SecurityDescriptor;

    // SYSTEM + Administrators + Authenticated Users: full access.
    // GRGW alone is not enough for CreateFile(GENERIC_READ|GENERIC_WRITE) on
    // named pipes under Local System - user CLIs get Access Denied.
    let security = SecurityDescriptor::parse("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)")?;
    let mut attributes = security.attributes();
    let mut options = ServerOptions::new();
    if first_instance {
        options.first_pipe_instance(true);
    }
    // SAFETY: the attributes are valid, and the descriptor outlives the call.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) }
}

impl Drop for ApiListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.path);
        }
        #[cfg(windows)]
        {
            if let Some(marker) = &self.windows.marker {
                let _ = std::fs::remove_file(marker);
            }
        }
    }
}

impl ApiStream {
    pub fn split(
        self,
    ) -> (
        Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    ) {
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => {
                let (r, w) = stream.into_split();
                (Box::new(r), Box::new(w))
            }
            #[cfg(windows)]
            Self::Windows(pipe) => {
                let (r, w) = tokio::io::split(pipe);
                (Box::new(r), Box::new(w))
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn tmp_parents_are_left_alone() {
        assert!(!should_chmod_api_parent(Path::new("/tmp")));
        assert!(!should_chmod_api_parent(Path::new("/var/tmp")));
        assert!(should_chmod_api_parent(Path::new("/run/tunnet")));
    }

    #[test]
    fn socket_and_runtime_dir_are_world_reachable() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("tunnetd.sock");
        std::fs::write(&sock, []).unwrap();
        apply_unix_api_permissions(&sock);
        let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        let dir_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o666);
        assert_eq!(dir_mode, 0o755);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

    use super::*;

    fn new_pipe() -> PathBuf {
        format!(r"\\.\pipe\tunnet-test-{}", uuid::Uuid::new_v4()).into()
    }

    fn listener() -> ApiListener {
        ApiListener::bind_test(new_pipe()).unwrap().0
    }

    fn connect_to(listener: &ApiListener) -> NamedPipeClient {
        let client = ClientOptions::new().open(&listener.windows.pipe);
        client.expect("the API has ended")
    }

    /// Any local account may do that as often as it likes.
    #[tokio::test]
    async fn a_client_that_leaves_at_once_does_not_end_the_api() {
        let listener = listener();

        for _ in 0..3 {
            drop(connect_to(&listener));
            listener.accept().await.ok();
        }

        let _client = connect_to(&listener);
        listener.accept().await.unwrap();
    }

    /// Its request would run with the rights of the other client, and the other one
    /// would get its answer.
    #[tokio::test]
    async fn a_client_that_has_no_pipe_after_it_is_not_mixed_up_with_the_next() {
        let mut listener = listener();
        let mut first = connect_to(&listener);
        first.write_all(b"first").await.unwrap();
        // Windows makes no pipe with this name, as if it had no handle left.
        let pipe = std::mem::replace(&mut listener.windows.pipe, "not a pipe".into());
        assert!(listener.accept().await.is_err());
        listener.windows.pipe = pipe;
        let second = async {
            loop {
                // All are busy until the first client is accepted.
                match ClientOptions::new().open(&listener.windows.pipe) {
                    Ok(client) => break client,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        };

        let both = async { tokio::join!(listener.accept(), second) };
        let both = tokio::time::timeout(Duration::from_secs(20), both).await;

        let (accepted, mut second) = both.expect("the API has ended");
        let ApiStream::Windows(mut to_first) = accepted.unwrap();
        let mut request = [0; 5];
        to_first.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"first");
        to_first.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        let answered = first.read_exact(&mut answer).await;
        answered.expect("the request of the first client came from the second one");
        assert_eq!(&answer, b"answer");

        second.write_all(b"second").await.unwrap();
        let ApiStream::Windows(mut to_second) = listener.accept().await.unwrap();
        let mut request = [0; 6];
        to_second.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"second");
    }

    #[tokio::test]
    async fn the_api_listens_at_the_pipe_that_was_named() {
        let pipe = new_pipe();

        let (listener, path) = ApiListener::bind_pipe(Some(pipe.clone())).unwrap();

        assert_eq!(path, pipe);
        let _client = ClientOptions::new().open(&pipe).unwrap();
        listener.accept().await.unwrap();
    }

    /// Clients would not look there, or it might not be on this machine.
    #[rstest::rstest]
    #[case::a_file(None)]
    #[case::elsewhere(Some(r"\\localhost\pipe\tunnet-test-nobody"))]
    #[case::without_its_usual_form(Some(r"\??\pipe\tunnet-test-nobody"))]
    #[tokio::test]
    async fn the_api_listens_at_nothing_but_a_pipe_of_this_machine(#[case] path: Option<&str>) {
        // Nothing can be made below a file.
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = path.map_or_else(|| file.path().join("pipe"), PathBuf::from);

        let bound = ApiListener::bind_pipe(Some(path));

        let refusal = bound.err().expect("it listens").to_string();
        assert!(refusal.contains("not a pipe of this machine"), "{refusal}");
    }
}
