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

/// Decides for each connection as it is made.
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

/// Tells a connection when others get another API than it did.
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

    let app = make_app(peer);

    match stream {
        #[cfg(unix)]
        ApiStream::Unix(unix) => {
            let io = TokioIo::new(unix);
            HyperBuilder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    io,
                    hyper::service::service_fn(move |req: axum::http::Request<Incoming>| {
                        let mut svc = app.clone();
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
                        let mut svc = app.clone();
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
mod switching_tests {
    use tunnet_client::TunnetClient;

    use super::*;
    use crate::local_api::test_support::ApiFixture;

    /// The client would wait for events that only the other API gets.
    #[tokio::test]
    async fn an_event_stream_ends_when_another_api_takes_over() {
        let api = ApiFixture::new().await;
        let dir = tempfile::tempdir().unwrap();
        let idle = BootstrapApiState {
            bootstrap: api.state.bootstrap.clone(),
            daemon_version: "test".into(),
            events: tokio::sync::broadcast::channel(16).0,
        };
        let running = Some(api.state.clone());
        for (before, after) in [(None, running.clone()), (running, None)] {
            let events = match &before {
                Some(state) => state.events.clone(),
                None => idle.events.clone(),
            };
            let (mesh, meshes) = tokio::sync::watch::channel(before);
            let socket = dir.path().join("api.sock");
            let admins = AdminUsers::from_config_file(dir.path().join("tunnet.toml"));
            let (listener, path) = ApiListener::bind_test(socket.clone()).unwrap();
            let app = switching_app(idle.clone(), meshes);
            let server = spawn_bound_listener(listener, path, admins, app);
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
}
