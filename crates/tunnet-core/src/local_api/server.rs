//! Local Management API HTTP server over Unix socket / Windows named pipe.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Extension;
use axum::Router;
use futures_util::{Stream, StreamExt};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use tower::Service;

use tunnet_common::local_api::LocalEvent;

use super::auth::{AdminUsers, PeerIdentity};
use super::bootstrap_router::{self, BootstrapApiState};
use super::router;
use super::state::LocalApiState;
use super::transport::{ApiListener, ApiStream};

/// Spawn the Local Management API listener (full mesh runtime).
///
/// Binds before returning so callers can treat the API as ready.
pub async fn spawn(
    state: Arc<LocalApiState>,
    admin_users: AdminUsers,
) -> anyhow::Result<LocalApiServer> {
    spawn_listener(admin_users, move |peer| {
        router::app(state.clone()).layer(Extension(peer))
    })
    .await
}

/// Spawn a bootstrap-only API (idle agent waiting for create / enroll / join).
pub async fn spawn_bootstrap(
    state: BootstrapApiState,
    admin_users: AdminUsers,
) -> anyhow::Result<LocalApiServer> {
    let events = state.events.clone();
    let handle = spawn_listener(admin_users, move |peer| {
        bootstrap_router::bootstrap_app(state.clone()).layer(Extension(peer))
    })
    .await?;
    let _ = events.send(LocalEvent::DaemonReady);
    Ok(handle)
}

/// One listener that serves bootstrap routes until mesh state appears, then
/// the full router. The socket is never rebound.
pub async fn spawn_switching(
    idle: BootstrapApiState,
    mesh: tokio::sync::watch::Receiver<Option<Arc<LocalApiState>>>,
    admin_users: AdminUsers,
) -> anyhow::Result<LocalApiServer> {
    let events = idle.events.clone();
    let handle = spawn_listener(admin_users, switching_app(idle, mesh)).await?;
    let _ = events.send(LocalEvent::DaemonReady);
    Ok(handle)
}

/// Decides for each request as it arrives.
fn switching_app(
    idle: BootstrapApiState,
    mesh: tokio::sync::watch::Receiver<Option<Arc<LocalApiState>>>,
) -> impl Fn(PeerIdentity) -> Router + Send + Sync + 'static {
    move |peer| {
        let mut mesh = mesh.clone();
        let app = match mesh.borrow_and_update().clone() {
            Some(state) => router::app(state),
            None => bootstrap_router::bootstrap_app(idle.clone()),
        };
        app.layer(Extension(peer)).layer(Extension(Successor(mesh)))
    }
}

/// Tells a request when later ones get another API than it did.
#[derive(Clone)]
pub(super) struct Successor(tokio::sync::watch::Receiver<Option<Arc<LocalApiState>>>);

/// `events` until another API takes over. A client that connects again gets
/// the events of that one.
pub(super) fn until_replaced<S: Stream>(
    events: S,
    successor: Option<Extension<Successor>>,
) -> impl Stream<Item = S::Item> {
    events.take_until(async move {
        match successor {
            Some(Extension(Successor(mut mesh))) => {
                mesh.changed().await.ok();
            }
            None => std::future::pending().await,
        }
    })
}

pub struct LocalApiServer {
    cancel: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl LocalApiServer {
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

async fn spawn_listener<F>(admin_users: AdminUsers, make_app: F) -> anyhow::Result<LocalApiServer>
where
    F: Fn(PeerIdentity) -> Router + Send + Sync + 'static,
{
    let (listener, path) = ApiListener::bind()
        .await
        .context("bind Local Management API listener")?;
    Ok(spawn_bound_listener(listener, path, admin_users, make_app))
}

/// Serves the full API at `socket`.
#[cfg(all(test, unix))]
pub(crate) fn spawn_at(
    socket: std::path::PathBuf,
    state: Arc<LocalApiState>,
    admin_users: AdminUsers,
) -> anyhow::Result<LocalApiServer> {
    let (listener, path) = ApiListener::bind_test(socket)?;
    Ok(spawn_bound_listener(
        listener,
        path,
        admin_users,
        move |peer| router::app(state.clone()).layer(Extension(peer)),
    ))
}

fn spawn_bound_listener<F>(
    listener: ApiListener,
    path: std::path::PathBuf,
    admin_users: AdminUsers,
    make_app: F,
) -> LocalApiServer
where
    F: Fn(PeerIdentity) -> Router + Send + Sync + 'static,
{
    tracing::info!(path = %path.display(), "Local Management API ready");
    let make_app = Arc::new(make_app);
    let cancel = tokio_util::sync::CancellationToken::new();
    let run_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = run_cancel.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok(stream) => {
                    let make_app = make_app.clone();
                    let admin_users = admin_users.clone();
                    connections.spawn(async move {
                        if let Err(e) =
                            serve_connection(stream, &admin_users, make_app.as_ref()).await
                        {
                            tracing::debug!(?e, "Local API client session ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(?e, "Local API accept failed");
                }
            }
        }
        if tokio::time::timeout(Duration::from_secs(5), async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
    });
    LocalApiServer { cancel, task }
}

async fn serve_connection<F>(
    stream: ApiStream,
    admin_users: &AdminUsers,
    make_app: &F,
) -> anyhow::Result<()>
where
    F: Fn(PeerIdentity) -> Router,
{
    #[cfg(unix)]
    let peer = match &stream {
        ApiStream::Unix(s) => super::auth::peer_identity_from_unix(s, admin_users),
    };
    #[cfg(windows)]
    let peer = match &stream {
        ApiStream::Windows(p) => super::auth::peer_identity_from_windows(p, admin_users),
    };

    match stream {
        #[cfg(unix)]
        ApiStream::Unix(unix) => {
            let io = TokioIo::new(unix);
            HyperBuilder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    io,
                    hyper::service::service_fn(move |req: axum::http::Request<Incoming>| {
                        let mut svc = make_app(peer);
                        async move {
                            Ok::<_, InfallibleWrap>(
                                Service::call(&mut svc, req)
                                    .await
                                    .unwrap_or_else(|e| match e {}),
                            )
                        }
                    }),
                )
                .await
                .map_err(|e| anyhow::anyhow!("http serve: {e}"))?;
        }
        #[cfg(windows)]
        ApiStream::Windows(pipe) => {
            let io = TokioIo::new(pipe);
            HyperBuilder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    io,
                    hyper::service::service_fn(move |req: axum::http::Request<Incoming>| {
                        let mut svc = make_app(peer);
                        async move {
                            Ok::<_, InfallibleWrap>(
                                Service::call(&mut svc, req)
                                    .await
                                    .unwrap_or_else(|e| match e {}),
                            )
                        }
                    }),
                )
                .await
                .map_err(|e| anyhow::anyhow!("http serve: {e}"))?;
        }
    }
    Ok(())
}

/// hyper service errors must be Infallible for this wiring.
#[derive(Debug)]
struct InfallibleWrap;

impl std::fmt::Display for InfallibleWrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "infallible")
    }
}

impl std::error::Error for InfallibleWrap {}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_releases_listener_before_returning() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("api.pipe");
        let pipe = format!(r"\\.\pipe\tunnet-test-{}", uuid::Uuid::new_v4());
        let (listener, path) = ApiListener::bind_test(marker.clone(), &pipe).unwrap();
        let admins = AdminUsers::from_config_file(temp.path().join("tunnet.toml"));
        let first = spawn_bound_listener(listener, path, admins.clone(), |_| Router::new());
        first.shutdown().await;
        let (listener, path) = ApiListener::bind_test(marker, &pipe).unwrap();
        let second = spawn_bound_listener(listener, path, admins, |_| Router::new());
        second.shutdown().await;
    }
}

#[cfg(all(test, unix))]
mod shortage_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::handle_shortage::{Shortage, run_alone};

    #[test]
    fn the_local_api_waits_when_file_handles_run_out() {
        let test =
            "local_api::server::shortage_tests::the_local_api_waits_when_file_handles_run_out";
        run_alone(test, async {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("api.sock");
            let (listener, path) = ApiListener::bind_test(socket.clone()).unwrap();
            let client = std::os::unix::net::UnixStream::connect(socket).unwrap();
            client.set_nonblocking(true).unwrap();
            let mut client = tokio::net::UnixStream::from_std(client).unwrap();
            let shortage = Shortage::begin();
            let admins = AdminUsers::from_config_file(dir.path().join("tunnet.toml"));
            let server = spawn_bound_listener(listener, path, admins, |_| Router::new());

            shortage.expect_patience().await;

            drop(shortage);
            let request = b"GET / HTTP/1.1\r\nHost: tunnet\r\nConnection: close\r\n\r\n";
            client.write_all(request).await.unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
            drop(client);
            server.shutdown().await;
        });
    }
}

#[cfg(all(test, unix))]
mod switching_tests {
    use std::path::PathBuf;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tunnet_client::TunnetClient;
    use tunnet_common::local_api::{MetaInfo, NetworkJoinRequest};

    use super::*;
    use crate::local_api::test_support::ApiFixture;

    type Mesh = Option<Arc<LocalApiState>>;

    /// A daemon whose mesh, which is of version "test", can start and stop.
    struct Daemon {
        dir: tempfile::TempDir,
        idle: BootstrapApiState,
        running: Mesh,
        _api: ApiFixture,
    }

    impl Daemon {
        async fn new() -> Self {
            let api = ApiFixture::new().await;
            Self {
                dir: tempfile::tempdir().unwrap(),
                idle: BootstrapApiState {
                    bootstrap: api.state.bootstrap.clone(),
                    daemon_version: "idle".into(),
                    events: tokio::sync::broadcast::channel(16).0,
                },
                running: Some(api.state.clone()),
                _api: api,
            }
        }

        fn socket(&self) -> PathBuf {
            self.dir.path().join("api.sock")
        }

        fn serve(&self, mesh: Mesh) -> (LocalApiServer, tokio::sync::watch::Sender<Mesh>) {
            let (mesh, meshes) = tokio::sync::watch::channel(mesh);
            let admins = AdminUsers::from_config_file(self.dir.path().join("tunnet.toml"));
            let (listener, path) = ApiListener::bind_test(self.socket()).unwrap();
            let app = switching_app(self.idle.clone(), meshes);
            (spawn_bound_listener(listener, path, admins, app), mesh)
        }
    }

    /// The client would wait for events that only the other API gets.
    #[tokio::test]
    async fn an_event_stream_ends_when_another_api_takes_over() {
        let daemon = Daemon::new().await;
        let running = daemon.running.clone();
        for (before, after) in [(None, running.clone()), (running, None)] {
            let events = match &before {
                Some(state) => state.events.clone(),
                None => daemon.idle.events.clone(),
            };
            let (server, mesh) = daemon.serve(before);
            let socket = daemon.socket();
            let (seen, mut seen_events) = tokio::sync::mpsc::unbounded_channel();
            let stream = tokio::spawn(async move {
                let client = TunnetClient::with_path(&socket);
                client.events(|event| Ok(seen.send(event)?)).await
            });
            while seen_events.try_recv().is_err() {
                events.send(LocalEvent::DaemonReady).ok();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            mesh.send_replace(after);

            let ended = tokio::time::timeout(Duration::from_secs(10), stream).await;
            ended.expect("the stream goes on").unwrap().unwrap();
            server.shutdown().await;
        }
    }

    /// One HTTP connection.
    struct Connection(BufReader<UnixStream>);

    impl Connection {
        async fn send(&mut self, text: &str) {
            self.0.write_all(text.as_bytes()).await.unwrap();
        }

        /// The status line and the body of the next answer.
        async fn answer(&mut self) -> (String, String) {
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                let read = self.0.read_line(&mut line).await.unwrap();
                assert_ne!(read, 0, "the connection was closed: {lines:?}");
                if line == "\r\n" {
                    break;
                }
                lines.push(line.trim_end().to_lowercase());
            }
            let length = lines
                .iter()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |length| length.parse().unwrap());
            let mut body = vec![0; length];
            self.0.read_exact(&mut body).await.unwrap();
            (lines.swap_remove(0), String::from_utf8(body).unwrap())
        }

        async fn version(&mut self) -> String {
            self.send("GET /v1/meta HTTP/1.1\r\nHost: tunnet\r\n\r\n")
                .await;
            let (_, meta) = self.answer().await;
            let meta: MetaInfo = serde_json::from_str(&meta).unwrap();
            meta.daemon_version
        }
    }

    /// A request that is under way is still answered, as is the one that makes
    /// another API take over.
    #[tokio::test]
    async fn a_connection_that_is_kept_open_reaches_the_api_that_took_over() {
        let daemon = Daemon::new().await;
        let running = daemon.running.clone();
        for (before, after, versions) in [
            (None, running.clone(), ["idle", "test"]),
            (running, None, ["test", "idle"]),
        ] {
            let (server, mesh) = daemon.serve(before);
            let stream = UnixStream::connect(daemon.socket()).await.unwrap();
            let mut client = Connection(BufReader::new(stream));
            assert_eq!(client.version().await, versions[0]);
            let join = serde_json::to_string(&NetworkJoinRequest {
                invite_code: "invite".into(),
                hostname: None,
                auto_accept_firewall: false,
                no_encrypt_state: false,
            });
            let join = join.unwrap();
            let length = join.len();
            let head = format!(
                "POST /v1/networks/join HTTP/1.1\r\nHost: tunnet\r\n\
                 Content-Type: application/json\r\nContent-Length: {length}\r\n\
                 Expect: 100-continue\r\n\r\n"
            );
            client.send(&head).await;
            let (go_on, _) = client.answer().await;
            assert_eq!(go_on, "http/1.1 100 continue");

            mesh.send_replace(after);

            client.send(&join).await;
            let (status, answer) = client.answer().await;
            assert!(
                answer.contains("no daemon in this test"),
                "{status} {answer}"
            );
            assert_eq!(client.version().await, versions[1]);
            drop(client);
            server.shutdown().await;
        }
    }
}
