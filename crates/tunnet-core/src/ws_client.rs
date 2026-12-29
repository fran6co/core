use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use jiff::Timestamp;
use parking_lot::Mutex;
use reqwest::StatusCode;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{Connector, connect_async_tls_with_config};
use tunnet_common::{
    HDR_ENDPOINT_ID, HDR_SIGNATURE, HDR_TIMESTAMP,
    local_api::LocalEvent,
    signing,
    ws::{ClientMsg, ServerMsg},
};

use crate::clock::{RunningTime, crypto_provider, may_be_certificate_date_error, response_date};
use crate::control::{ServiceAccess, ServiceHttp};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Wall-clock overrun past the requested sleep that indicates suspend/resume.
const RESUME_OVERSHOOT: Duration = Duration::from_secs(5);
/// Fast retry when the peer is not listening yet (common when co-located with CP).
const REFUSED_RETRY: Duration = Duration::from_secs(1);
/// Never let a stalled TLS/WebSocket handshake block reconnect state forever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How often to probe wall clock / send a WS ping while connected.
const KEEP_ALIVE_SECS: u64 = 5;
/// Wall-clock gap or step back while connected that forces a reconnect (VM
/// suspend/resume, clock set). Only a new connection shows whether the clock is
/// still right, which the relay needs too.
const CONNECTED_RESUME_GAP: Duration = Duration::from_secs(15);

/// Live WebSocket link to the control plane (Managed mode).
#[derive(Clone)]
pub struct ControlPlaneLink {
    inner: Arc<ControlPlaneLinkInner>,
}

struct ControlPlaneLinkInner {
    url: String,
    connected: AtomicBool,
    /// Unix ms when the current session started; 0 if disconnected.
    connected_since_ms: AtomicU64,
    /// Unix ms of last connect/disconnect/error.
    last_change_ms: AtomicU64,
    reconnects: AtomicU64,
    last_error: Mutex<Option<String>>,
    events: Mutex<Option<tokio::sync::broadcast::Sender<LocalEvent>>>,
}

/// Snapshot for IPC / CLI status.
#[derive(Debug, Clone)]
pub struct ControlPlaneLinkSnapshot {
    pub url: String,
    pub connected: bool,
    /// Seconds the current WS session has been up (None if disconnected).
    pub connected_for_secs: Option<u64>,
    /// Seconds since last connect/disconnect/error event.
    pub last_change_secs_ago: Option<u64>,
    pub reconnects: u64,
    pub last_error: Option<String>,
}

impl ControlPlaneLink {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(ControlPlaneLinkInner {
                url: url.into(),
                connected: AtomicBool::new(false),
                connected_since_ms: AtomicU64::new(0),
                last_change_ms: AtomicU64::new(0),
                reconnects: AtomicU64::new(0),
                last_error: Mutex::new(None),
                events: Mutex::new(None),
            }),
        }
    }

    pub fn set_events_tx(&self, tx: tokio::sync::broadcast::Sender<LocalEvent>) {
        *self.inner.events.lock() = Some(tx);
    }

    fn emit_event(&self, event: LocalEvent) {
        if let Some(tx) = self.inner.events.lock().as_ref() {
            let _ = tx.send(event);
        }
    }

    pub fn url(&self) -> &str {
        &self.inner.url
    }

    pub fn mark_connected(&self) {
        let now = u64::try_from(Timestamp::now().as_millisecond()).unwrap_or_default();
        let had_prior = self.inner.last_change_ms.swap(now, Ordering::SeqCst) != 0;
        self.inner.connected.store(true, Ordering::SeqCst);
        self.inner.connected_since_ms.store(now, Ordering::SeqCst);
        *self.inner.last_error.lock() = None;
        if had_prior {
            self.inner.reconnects.fetch_add(1, Ordering::SeqCst);
        }
        self.emit_event(LocalEvent::ControlConnected);
    }

    pub fn mark_disconnected(&self, error: Option<String>) {
        let now = u64::try_from(Timestamp::now().as_millisecond()).unwrap_or_default();
        let was_connected = self.inner.connected.load(Ordering::SeqCst);
        self.inner.connected.store(false, Ordering::SeqCst);
        self.inner.connected_since_ms.store(0, Ordering::SeqCst);
        self.inner.last_change_ms.store(now, Ordering::SeqCst);
        if let Some(e) = error {
            *self.inner.last_error.lock() = Some(e);
        }
        if was_connected {
            self.emit_event(LocalEvent::ControlDisconnected);
        }
    }

    pub fn snapshot(&self) -> ControlPlaneLinkSnapshot {
        let now = u64::try_from(Timestamp::now().as_millisecond()).unwrap_or_default();
        let connected = self.inner.connected.load(Ordering::SeqCst);
        let since = self.inner.connected_since_ms.load(Ordering::SeqCst);
        let change = self.inner.last_change_ms.load(Ordering::SeqCst);
        ControlPlaneLinkSnapshot {
            url: self.inner.url.clone(),
            connected,
            connected_for_secs: if connected && since > 0 && now >= since {
                Some((now - since) / 1000)
            } else {
                None
            },
            last_change_secs_ago: if change > 0 && now >= change {
                Some((now - change) / 1000)
            } else {
                None
            },
            reconnects: self.inner.reconnects.load(Ordering::SeqCst),
            last_error: self.inner.last_error.lock().clone(),
        }
    }
}

/// Kameo-free control transport.
///
/// Owns reconnect/auth/read/write and exposes bounded `ClientMsg` /
/// `ServerMsg` channels. Exposes an owned `run` future instead of secretly
/// detaching itself, so the agent `ControlPlaneActor` can own its lifecycle.
pub struct ControlTransport {
    pub control_url: String,
    pub endpoint_id: String,
    pub signing_key: SigningKey,
    pub link: ControlPlaneLink,
}

/// Unowned control transport + bounded channels, returned by
/// `CoreNode::bootstrap`. No task is spawned; the owner (agent
/// `ControlPlaneActor` or an explicit `ManagedControlDriver`) runs it.
pub struct PendingControl {
    pub transport: ControlTransport,
    pub server_tx: tokio::sync::mpsc::Sender<ServerMsg>,
    pub server_rx: tokio::sync::mpsc::Receiver<ServerMsg>,
    pub client_tx: tokio::sync::mpsc::Sender<ClientMsg>,
    pub client_rx: tokio::sync::mpsc::Receiver<ClientMsg>,
}

impl PendingControl {
    pub fn new(control_url: String, endpoint_id: String, signing_key: SigningKey) -> Self {
        let transport = ControlTransport::new(control_url, endpoint_id, signing_key);
        let (server_tx, server_rx) = tokio::sync::mpsc::channel::<ServerMsg>(128);
        let (client_tx, client_rx) = tokio::sync::mpsc::channel::<ClientMsg>(128);
        Self {
            transport,
            server_tx,
            server_rx,
            client_tx,
            client_rx,
        }
    }

    pub fn link(&self) -> ControlPlaneLink {
        self.transport.link()
    }
}

impl ControlTransport {
    pub fn new(control_url: String, endpoint_id: String, signing_key: SigningKey) -> Self {
        let link = ControlPlaneLink::new(control_url.clone());
        Self {
            control_url,
            endpoint_id,
            signing_key,
            link,
        }
    }

    pub fn link(&self) -> ControlPlaneLink {
        self.link.clone()
    }

    /// Run the reconnect loop until `client_rx` closes AND the task is
    /// cancelled via `cancel`. Normal disconnects reconnect with backoff;
    /// they are operational state, never actor failures.
    pub async fn run(
        self,
        server_tx: tokio::sync::mpsc::Sender<ServerMsg>,
        mut client_rx: tokio::sync::mpsc::Receiver<ClientMsg>,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        ensure_rustls_crypto_provider();
        let access = ServiceAccess::for_server(&self.control_url);
        run(
            access,
            self.control_url,
            self.endpoint_id,
            self.signing_key,
            server_tx,
            &mut client_rx,
            self.link,
            cancel,
        )
        .await;
    }
}

fn ensure_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return;
    }
    if let Err(err) = rustls::crypto::ring::default_provider().install_default() {
        tracing::warn!(
            ?err,
            "rustls CryptoProvider already installed by another thread"
        );
    }
}

fn is_connection_refused(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return true;
        }
        let msg = cause.to_string();
        if msg.to_ascii_lowercase().contains("connection refused") {
            return true;
        }
    }
    false
}

async fn handle_server_frame(
    res: Result<Message, tokio_tungstenite::tungstenite::Error>,
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    server_tx: &tokio::sync::mpsc::Sender<ServerMsg>,
) -> bool {
    match res {
        Ok(Message::Text(t)) => {
            match serde_json::from_str::<ServerMsg>(t.as_str()) {
                Ok(m) => {
                    let _ = server_tx.send(m).await;
                }
                Err(e) => tracing::warn!(?e, "ws server msg parse"),
            }
            true
        }
        Ok(Message::Ping(p)) => ws.send(Message::Pong(p)).await.is_ok(),
        Ok(Message::Close(_)) => false,
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(?e, "ws error");
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    access: ServiceAccess,
    control_url: String,
    endpoint_id: String,
    signing_key: SigningKey,
    server_tx: tokio::sync::mpsc::Sender<ServerMsg>,
    client_rx: &mut tokio::sync::mpsc::Receiver<ClientMsg>,
    link: ControlPlaneLink,
    cancel: tokio_util::sync::CancellationToken,
) {
    let mut backoff = MIN_BACKOFF;
    let mut outbound_closed = false;
    tracing::info!(url = %control_url, "ws reconnect loop starting");

    loop {
        if cancel.is_cancelled() {
            link.mark_disconnected(Some("control transport shutdown".into()));
            break;
        }
        let mut connection_refused = false;
        let connect_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                link.mark_disconnected(Some("control transport shutdown".into()));
                return;
            }
            res = connect(&access, &control_url, &endpoint_id, &signing_key) => res,
        };
        match connect_res {
            Ok(mut ws) => {
                backoff = MIN_BACKOFF;
                let mut last_wall = access.clock.system_now();
                link.mark_connected();
                tracing::info!(outbound_closed, "ws connected to control plane");
                let mut keep_alive = tokio::time::interval(Duration::from_secs(KEEP_ALIVE_SECS));
                keep_alive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                keep_alive.tick().await;

                let disconnect_reason = loop {
                    tokio::select! {
                        maybe_msg = ws.next() => {
                            let Some(res) = maybe_msg else {
                                tracing::warn!("ws stream ended");
                                break Some("stream ended".to_string());
                            };
                            if !handle_server_frame(res, &mut ws, &server_tx).await {
                                break Some("ws frame error or close".to_string());
                            }
                        }
                        maybe_out = async {
                            if outbound_closed {
                                std::future::pending::<Option<ClientMsg>>().await
                            } else {
                                client_rx.recv().await
                            }
                        } => {
                            match maybe_out {
                                None => {
                                    tracing::warn!(
                                        "ws client tx dropped; continuing in read-only mode"
                                    );
                                    outbound_closed = true;
                                }
                                Some(m) => {
                                    if let Ok(t) = serde_json::to_string(&m)
                                        && ws.send(Message::text(t)).await.is_err()
                                    {
                                        break Some("send failed".to_string());
                                    }
                                }
                            }
                        }
                        _ = keep_alive.tick() => {
                            let now = access.clock.system_now();
                            if now.duration_since(last_wall).unsigned_abs() > CONNECTED_RESUME_GAP {
                                tracing::warn!(
                                    "ws: wall clock jumped while connected (likely suspend/resume or clock set), reconnecting"
                                );
                                break Some("suspend/resume clock jump".to_string());
                            }
                            last_wall = now;
                            if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                                tracing::warn!("ws ping failed");
                                break Some("keepalive ping failed".to_string());
                            }
                        }
                        _ = cancel.cancelled() => {
                            break Some("control transport shutdown".to_string());
                        }
                    }
                };
                link.mark_disconnected(disconnect_reason);
            }
            Err(e) => {
                connection_refused = is_connection_refused(&e);
                let wait_hint = if connection_refused {
                    REFUSED_RETRY
                } else {
                    backoff
                };
                link.mark_disconnected(Some(e.to_string()));
                tracing::warn!(
                    ?e,
                    connection_refused,
                    wait_ms = wait_hint.as_millis(),
                    "ws connect failed"
                );
            }
        }

        let wait = if connection_refused {
            REFUSED_RETRY + Duration::from_millis(rand::random_range(0..200))
        } else {
            backoff + Duration::from_millis(rand::random_range(0..500))
        };

        let wall_before = Timestamp::now();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                link.mark_disconnected(Some("control transport shutdown".into()));
                return;
            }
            _ = tokio::time::sleep(wait) => {}
        }

        if std::time::Duration::try_from(Timestamp::now().duration_since(wall_before))
            .is_ok_and(|elapsed| elapsed > wait + RESUME_OVERSHOOT)
        {
            tracing::info!(
                waited_ms = wait.as_millis(),
                "ws reconnect: sleep overran (likely suspend/resume), resetting backoff"
            );
            backoff = MIN_BACKOFF;
            continue;
        }

        if connection_refused {
            backoff = MIN_BACKOFF;
        } else {
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }
}

type ControlSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect. If the server refuses because our clock is wrong, correct the clock
/// and try once more.
pub(crate) async fn connect(
    access: &ServiceAccess,
    control_url: &str,
    endpoint_id: &str,
    signing_key: &SigningKey,
) -> anyhow::Result<ControlSocket> {
    let used = access.clock.read();
    match connect_once(access, used, control_url, endpoint_id, signing_key).await {
        Err(err) if correct_clock(access, used, control_url, &err).await => {
            let time = access.clock.read();
            connect_once(access, time, control_url, endpoint_id, signing_key).await
        }
        res => res,
    }
}

/// Whether `err` came from `used` being wrong, and the clock is now corrected.
async fn correct_clock(
    access: &ServiceAccess,
    used: RunningTime,
    control_url: &str,
    err: &anyhow::Error,
) -> bool {
    if !control_url.starts_with("https://") {
        return false;
    }
    if let Some(Error::Http(resp)) = err.downcast_ref() {
        return resp.status() == StatusCode::UNAUTHORIZED
            && response_date(resp.headers()).is_some_and(|date| access.clock.correct(date, used));
    }
    if !may_be_certificate_date_error(err) {
        return false;
    }
    let (url, access) = (control_url.to_owned(), access.clone());
    // Resolves the host name, which blocks.
    match tokio::task::spawn_blocking(move || ServiceHttp::with_access(&url, access)).await {
        Ok(Ok(http)) => http.correct_after_error(err, used).await,
        Ok(Err(err)) => {
            tracing::warn!(?err, "could not ask the control server for the time");
            false
        }
        Err(_) => false,
    }
}

async fn connect_once(
    access: &ServiceAccess,
    time: RunningTime,
    control_url: &str,
    endpoint_id: &str,
    signing_key: &SigningKey,
) -> anyhow::Result<ControlSocket> {
    let ws_url = if let Some(rest) = control_url.strip_prefix("https://") {
        format!("wss://{rest}/v1/ws")
    } else if let Some(rest) = control_url.strip_prefix("http://") {
        format!("ws://{rest}/v1/ws")
    } else {
        anyhow::bail!("control url must start with http:// or https://");
    };

    let ts = time.time.as_second();
    let sig = signing::sign(signing_key, "GET", "/v1/ws", ts, &[]);

    let mut req = ws_url.into_client_request().context("build ws request")?;
    req.headers_mut()
        .insert(HDR_ENDPOINT_ID, endpoint_id.parse()?);
    req.headers_mut()
        .insert(HDR_TIMESTAMP, ts.to_string().parse()?);
    req.headers_mut().insert(HDR_SIGNATURE, sig.parse()?);

    let tls = access
        .clock
        .ca_tls_config(access.websocket_trust.clone())
        .client_config(crypto_provider())?;
    let (ws, _resp) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        connect_async_tls_with_config(req, None, false, Some(Connector::Rustls(Arc::new(tls)))),
    )
    .await
    .context("websocket connect timed out")??;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dead control plane is operational state, not failure: the transport
    /// must keep backing off (never return/terminate on its own) and must
    /// stop promptly on cancellation.
    #[tokio::test]
    async fn disconnect_is_operational_state_not_failure() {
        let key = SigningKey::generate(&mut rand::rng());
        let pending = PendingControl::new("http://127.0.0.1:9".into(), "aa".into(), key);
        let link = pending.link();
        let PendingControl {
            transport,
            server_tx,
            server_rx,
            client_rx,
            ..
        } = pending;
        let _ = server_rx;
        let cancel = tokio_util::sync::CancellationToken::new();
        let stop = cancel.clone();
        let handle = tokio::spawn(async move {
            transport.run(server_tx, client_rx, stop).await;
        });
        // Unreachable control plane (refused or connect timeout): the
        // transport records the error and backs off instead of terminating.
        tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                let snap = link.snapshot();
                if !snap.connected && snap.last_error.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("transport records connect failure");
        assert!(
            !handle.is_finished(),
            "transport must not terminate on connect failure"
        );
        // Cancellation stops the reconnect loop promptly.
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("transport stops on cancel")
            .expect("transport task");
    }
}
