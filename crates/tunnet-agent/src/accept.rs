//! Inbound ALPN demux via iroh [`Router`] + [`ProtocolHandler`].
//!
//! The Router owns `endpoint.accept()`. Keep the returned [`Router`] alive for the
//! mesh lifetime: dropping it aborts the accept loop (incoming JOIN/AUTH never
//! complete). Do not run a second accept loop on the same endpoint.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use tokio::sync::Semaphore;

const MAX_CONCURRENT_AUTH_HANDSHAKES: usize = 64;
const MAX_CONCURRENT_JOIN_HANDSHAKES: usize = 32;
const MAX_CONCURRENT_CONNECT_HANDSHAKES: usize = 32;
const PREAUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "ssh")]
use tunnet_common::RECORDING_ALPN;
use tunnet_common::local_api::LocalEvent;
#[cfg(feature = "ssh")]
use tunnet_common::ws::ClientMsg;
use tunnet_common::{SEND_ALPN, TUNNEL_ALPN};
use tunnet_core::Docs;
use tunnet_core::direct::{
    AUTH_ALPN, AuthCache, CLOSE_GRANT_REFUSED, CONNECT_ALPN, DOCS_ALPN, DirectAuthority,
    DocsMembership, FirewallEngine, GOSSIP_ALPN, JOIN_ALPN, SharedAuthServerContext, SpoofTracker,
    run_auth_server,
};
use tunnet_core::stream::{StreamHandler, StreamProtocolHandler, TUNNEL_STREAM_ALPN};
use tunnet_core::{AclEngine, ConnPool, RoutingTable, SendManager, StatePaths, TransportAuth};
use uuid::Uuid;

use crate::actors::dataplane::PublishedPlane;
use crate::ingress::IngressRegistry;
use crate::metrics::AgentMetrics;
#[cfg(feature = "ssh")]
use crate::recorder::{RecordingStore, serve_recording_connection};
use crate::tun_io::{InboundDeps, serve_tunnel_connection};

pub struct AcceptDeps {
    pub endpoint: iroh::Endpoint,
    pub routes: RoutingTable,
    pub acl: AclEngine,
    pub metrics: AgentMetrics,
    pub tun: PublishedPlane,
    pub stream_handler: StreamHandler,
    pub members: TransportAuth,
    #[cfg(feature = "ssh")]
    pub cp_tx: Option<tokio::sync::mpsc::Sender<ClientMsg>>,
    #[cfg(feature = "ssh")]
    pub recording_store: Option<Arc<RecordingStore>>,
    #[cfg(feature = "ssh")]
    pub signed: Option<crate::managed::ControlClient>,
    pub self_endpoint_id: String,
    #[cfg(feature = "ssh")]
    pub recorder_enabled: bool,
    pub send: SendManager,
    pub direct_auth: Option<AuthCache>,
    pub auth_server_ctx: Option<SharedAuthServerContext>,
    pub paths: StatePaths,
    pub join_authorities: HashMap<Uuid, (Arc<DirectAuthority>, DocsMembership)>,
    pub firewalls: HashMap<Uuid, FirewallEngine>,
    pub spoofs: HashMap<Uuid, SpoofTracker>,
    pub dgram_pool: ConnPool,
    pub agent_gossip: Option<iroh_gossip::net::Gossip>,
    pub shared_docs: Option<Docs>,
    pub ingress: IngressRegistry,
    pub events: tokio::sync::broadcast::Sender<LocalEvent>,
    #[cfg(feature = "ssh")]
    pub ssh_intercept: crate::ssh::SshIntercept,
}

/// Spawn the unified ALPN router. Keep the returned [`Router`] alive for the process lifetime.
pub fn spawn(deps: AcceptDeps) -> Router {
    let tunnel = TunnelHandler {
        tun: deps.tun,
        routes: deps.routes.clone(),
        acl: deps.acl.clone(),
        firewalls: deps.firewalls,
        spoofs: deps.spoofs,
        dgram_pool: deps.dgram_pool,
        metrics: deps.metrics,
        direct_auth: deps.direct_auth.clone(),
        ingress: deps.ingress,
        #[cfg(feature = "ssh")]
        ssh_intercept: deps.ssh_intercept,
    };
    let stream = StreamProtocolHandler::new(deps.stream_handler, deps.members);
    let auth_server_ctx = deps.auth_server_ctx.clone();
    let auth = AuthHandler {
        direct_auth: deps.direct_auth.clone(),
        auth_server_ctx: auth_server_ctx.clone(),
        self_endpoint_id: deps.self_endpoint_id.clone(),
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_AUTH_HANDSHAKES)),
    };
    let join = JoinHandler {
        authorities: deps.join_authorities,
        auth: deps.direct_auth.clone(),
        routes: deps.routes.clone(),
        acl: deps.acl.clone(),
        events: deps.events,
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_JOIN_HANDSHAKES)),
    };
    let connect = ConnectHandler {
        auth_server_ctx,
        paths: deps.paths.clone(),
        permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECT_HANDSHAKES)),
    };
    let docs = DocsHandler {
        shared_docs: deps.shared_docs,
    };
    let gossip = GossipHandler {
        agent_gossip: deps.agent_gossip,
    };
    #[cfg(feature = "ssh")]
    let recording = RecordingHandler {
        enabled: deps.recorder_enabled,
        store: deps.recording_store,
        cp_tx: deps.cp_tx.clone(),
        signed: deps.signed.clone(),
        self_endpoint_id: deps.self_endpoint_id.clone(),
    };
    let send = SendOfferHandler {
        send: deps.send.clone(),
    };
    // Direct mode still skips L3/L4 ACL on blobs so iroh-docs can sync content,
    // while DirectAuthHook gates transport admission via AuthCache.
    let blobs = BlobsHandler {
        send: deps.send,
        direct_bootstrap: deps.direct_auth.is_some(),
    };

    let mut builder = Router::builder(deps.endpoint);
    builder = builder.accept(TUNNEL_ALPN, tunnel);
    builder = builder.accept(TUNNEL_STREAM_ALPN, stream);
    builder = builder.accept(AUTH_ALPN, auth);
    builder = builder.accept(JOIN_ALPN, join);
    builder = builder.accept(CONNECT_ALPN, connect);
    builder = builder.accept(DOCS_ALPN, docs);
    builder = builder.accept(GOSSIP_ALPN, gossip);
    #[cfg(feature = "ssh")]
    {
        builder = builder.accept(RECORDING_ALPN, recording);
    }
    builder = builder.accept(SEND_ALPN, send);
    builder = builder.accept(iroh_blobs::ALPN, blobs);

    tracing::info!("unified ALPN accept router started");
    builder.spawn()
}

#[derive(Clone)]
struct TunnelHandler {
    tun: PublishedPlane,
    routes: RoutingTable,
    acl: AclEngine,
    firewalls: HashMap<Uuid, FirewallEngine>,
    spoofs: HashMap<Uuid, SpoofTracker>,
    dgram_pool: ConnPool,
    metrics: AgentMetrics,
    direct_auth: Option<AuthCache>,
    ingress: IngressRegistry,
    #[cfg(feature = "ssh")]
    ssh_intercept: crate::ssh::SshIntercept,
}

impl fmt::Debug for TunnelHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for TunnelHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if self.tun.load_full().is_none() {
            tracing::debug!("tunnel ALPN ignored (data plane down)");
            conn.close(1u32.into(), b"dataplane_down");
            return Ok(());
        }
        let peer = conn.remote_id();

        if !self.dgram_pool.adopt(peer, conn.clone()).await {
            tracing::debug!(%peer, "accept lost tie-break; closing");
            conn.close(0u32.into(), b"tie_break");
            return Ok(());
        }
        self.ingress.force_spawn(peer, {
            let conn = conn.clone();
            let tun = self.tun.clone();
            let routes = self.routes.clone();
            let acl = self.acl.clone();
            let firewalls = self.firewalls.clone();
            let spoofs = self.spoofs.clone();
            let dgram_pool = self.dgram_pool.clone();
            let metrics = self.metrics.clone();
            let direct_auth = self.direct_auth.clone();
            #[cfg(feature = "ssh")]
            let ssh_intercept = self.ssh_intercept.clone();
            async move {
                serve_tunnel_connection(InboundDeps {
                    conn,
                    tun,
                    routes,
                    acl,
                    firewalls,
                    spoofs,
                    pool: Some(dgram_pool),
                    metrics,
                    direct_auth,
                    #[cfg(feature = "ssh")]
                    ssh_intercept,
                })
                .await;
            }
        });
        Ok(())
    }
}

#[derive(Clone)]
struct AuthHandler {
    direct_auth: Option<AuthCache>,
    auth_server_ctx: Option<SharedAuthServerContext>,
    self_endpoint_id: String,
    permits: Arc<Semaphore>,
}

impl fmt::Debug for AuthHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for AuthHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let (Some(auth), Some(ctx)) = (self.direct_auth.clone(), self.auth_server_ctx.clone())
        else {
            tracing::debug!("AUTH_ALPN ignored (not in Direct mode)");
            conn.close(0u32.into(), b"not_direct");
            return Ok(());
        };
        let Ok(_permit) = self.permits.clone().try_acquire_owned() else {
            tracing::warn!(peer = %conn.remote_id(), "AUTH_ALPN rejected (concurrency limit)");
            conn.close(429u32.into(), b"rate_limited");
            return Ok(());
        };
        match tokio::time::timeout(
            PREAUTH_HANDSHAKE_TIMEOUT,
            run_auth_server(&conn, &ctx, &self.self_endpoint_id, &auth),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::debug!(?e, "direct auth handshake failed");
                conn.close(CLOSE_GRANT_REFUSED.into(), b"auth_failed");
            }
            Err(_) => {
                tracing::debug!(peer = %conn.remote_id(), "direct auth handshake timed out");
                conn.close(408u32.into(), b"auth_timeout");
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct JoinHandler {
    authorities: HashMap<Uuid, (Arc<DirectAuthority>, DocsMembership)>,
    auth: Option<AuthCache>,
    routes: RoutingTable,
    acl: AclEngine,
    events: tokio::sync::broadcast::Sender<LocalEvent>,
    permits: Arc<Semaphore>,
}

impl fmt::Debug for JoinHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for JoinHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        tracing::info!(peer = %conn.remote_id(), "JOIN_ALPN accepted");
        if self.authorities.is_empty() {
            conn.close(0u32.into(), b"not_coordinator");
            return Ok(());
        }
        let Ok(_permit) = self.permits.clone().try_acquire_owned() else {
            tracing::warn!(peer = %conn.remote_id(), "JOIN_ALPN rejected (concurrency limit)");
            conn.close(429u32.into(), b"rate_limited");
            return Ok(());
        };
        let nets: Vec<(DirectAuthority, DocsMembership)> = self
            .authorities
            .values()
            .map(|(a, d)| ((**a).clone(), d.clone()))
            .collect();
        match tunnet_core::direct::run_join_server_dispatch_with_pending(
            &conn,
            &nets,
            |network_id, peer_id| {
                let _ = self.events.send(LocalEvent::DirectJoinRequested {
                    network_id: network_id.to_string(),
                    peer_id: peer_id.to_string(),
                });
            },
        )
        .await
        {
            Ok(resp) => {
                if let (Some(auth), tunnet_core::direct::JoinStatus::Admitted, Some(adm)) =
                    (&self.auth, resp.status, resp.admission.as_ref())
                    && let Some((_, docs)) = self.authorities.get(&adm.genesis.network_id)
                {
                    let policy = (**self.acl.bundle.load()).clone();
                    docs.project_runtime(auth, &self.routes, &self.acl, &policy);
                }
                conn.close(0u32.into(), b"join_done");
            }
            Err(e) => {
                tracing::debug!(?e, "direct join failed");
                conn.close(401u32.into(), b"join_failed");
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct ConnectHandler {
    auth_server_ctx: Option<SharedAuthServerContext>,
    paths: StatePaths,
    permits: Arc<Semaphore>,
}

impl fmt::Debug for ConnectHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for ConnectHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Some(ctx) = &self.auth_server_ctx else {
            conn.close(0u32.into(), b"not_direct");
            return Ok(());
        };
        let Ok(_permit) = self.permits.clone().try_acquire_owned() else {
            tracing::warn!(peer = %conn.remote_id(), "CONNECT_ALPN rejected (concurrency limit)");
            conn.close(429u32.into(), b"rate_limited");
            return Ok(());
        };
        let remote_id = format!("{}", conn.remote_id());
        let (mut send, mut recv) =
            match tokio::time::timeout(PREAUTH_HANDSHAKE_TIMEOUT, conn.accept_bi()).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(?e, "connect accept_bi failed");
                    conn.close(1u32.into(), b"connect_failed");
                    return Ok(());
                }
                Err(_) => {
                    tracing::debug!(%remote_id, "connect accept_bi timed out");
                    conn.close(408u32.into(), b"connect_timeout");
                    return Ok(());
                }
            };
        let mut len_buf = [0u8; 4];
        if !matches!(
            tokio::time::timeout(PREAUTH_HANDSHAKE_TIMEOUT, recv.read_exact(&mut len_buf)).await,
            Ok(Ok(()))
        ) {
            conn.close(1u32.into(), b"bad_request");
            return Ok(());
        }
        let n = u32::from_be_bytes(len_buf) as usize;
        if n > 64 * 1024 {
            conn.close(1u32.into(), b"too_large");
            return Ok(());
        }
        let mut body = vec![0u8; n];
        if !matches!(
            tokio::time::timeout(PREAUTH_HANDSHAKE_TIMEOUT, recv.read_exact(&mut body)).await,
            Ok(Ok(()))
        ) {
            conn.close(1u32.into(), b"bad_request");
            return Ok(());
        }
        let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let grant: tunnet_core::direct::NetworkGrant = match serde_json::from_value(
            req.get("grant").cloned().unwrap_or(serde_json::Value::Null),
        ) {
            Ok(g) => g,
            Err(_) => {
                conn.close(401u32.into(), b"missing_grant");
                return Ok(());
            }
        };
        if grant.endpoint_id != remote_id || (ctx.is_revoked)(grant.network_id, &grant.endpoint_id)
        {
            conn.close(401u32.into(), b"grant_denied");
            return Ok(());
        }
        let Some(vk) = (ctx.resolve_coord_vk)(grant.network_id) else {
            conn.close(401u32.into(), b"unknown_network");
            return Ok(());
        };
        let min_epoch = (ctx.resolve_min_epoch)(grant.network_id);
        if tunnet_core::direct::verify_grant(&vk, &grant, min_epoch).is_err() {
            conn.close(401u32.into(), b"grant_denied");
            return Ok(());
        }
        let allowlist = tunnet_core::agent_config::load_connect_allowlist(&self.paths);
        let (hostname, self_ipv4) = {
            match tunnet_core::PersistedState::try_load(&self.paths)
                .ok()
                .flatten()
                .as_ref()
                .and_then(|s| s.direct_by_id(grant.network_id))
            {
                Some(d) => (d.hostname.clone(), d.self_record.ipv4),
                None => {
                    conn.close(401u32.into(), b"unknown_network");
                    return Ok(());
                }
            }
        };
        let msg_type = req.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if msg_type == "connect_accepted" {
            conn.close(0u32.into(), b"ok");
            return Ok(());
        }
        match tunnet_core::direct::connect::handle_inbound_connect(
            &self.paths,
            &remote_id,
            &body,
            &allowlist,
            &hostname,
            self_ipv4,
        )
        .await
        {
            Ok((_, resp_bytes)) => {
                let _ = send
                    .write_all(&(resp_bytes.len() as u32).to_be_bytes())
                    .await;
                let _ = send.write_all(&resp_bytes).await;
                let _ = send.finish();
                conn.close(0u32.into(), b"ok");
            }
            Err(e) => {
                tracing::debug!(?e, "connect handle failed");
                conn.close(1u32.into(), b"connect_failed");
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct DocsHandler {
    shared_docs: Option<Docs>,
}

impl fmt::Debug for DocsHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocsHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for DocsHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = format!("{}", conn.remote_id());
        // DirectAuthHook gates transport admission via AuthCache; records are also signed.
        if let Some(docs) = &self.shared_docs {
            if let Err(e) = docs.accept(conn).await {
                tracing::debug!(%peer, ?e, "docs accept ended");
            }
            return Ok(());
        }
        tracing::debug!(%peer, "DOCS_ALPN skipped (no shared Docs)");
        Ok(())
    }
}

#[derive(Clone)]
struct GossipHandler {
    agent_gossip: Option<iroh_gossip::net::Gossip>,
}

impl fmt::Debug for GossipHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GossipHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for GossipHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let peer = format!("{}", conn.remote_id());
        // Gossip carries docs live updates + presence; gated by DirectAuthHook.
        if let Some(g) = &self.agent_gossip {
            if let Err(e) = g.handle_connection(conn).await {
                tracing::debug!(%peer, ?e, "gossip accept ended");
            }
            return Ok(());
        }
        tracing::debug!(%peer, "GOSSIP_ALPN skipped (no shared Gossip)");
        Ok(())
    }
}

#[derive(Clone)]
#[cfg(feature = "ssh")]
struct RecordingHandler {
    enabled: bool,
    store: Option<Arc<RecordingStore>>,
    cp_tx: Option<tokio::sync::mpsc::Sender<ClientMsg>>,
    signed: Option<crate::managed::ControlClient>,
    self_endpoint_id: String,
}

#[cfg(feature = "ssh")]
impl fmt::Debug for RecordingHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingHandler")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "ssh")]
impl ProtocolHandler for RecordingHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if !self.enabled {
            tracing::debug!("ignoring recording ALPN (recorder not enabled)");
            return Ok(());
        }
        if let Some(store) = &self.store {
            serve_recording_connection(
                conn,
                store.clone(),
                self.cp_tx.clone(),
                self.signed.clone(),
                self.self_endpoint_id.clone(),
            )
            .await;
        } else {
            tracing::warn!("recording ALPN accepted but store is missing");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct SendOfferHandler {
    pub(crate) send: SendManager,
}

impl fmt::Debug for SendOfferHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendOfferHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for SendOfferHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.send.handle_offer_connection(conn).await;
        Ok(())
    }
}

#[derive(Clone)]
struct BlobsHandler {
    send: SendManager,
    /// When true, skip L3/L4 ACL so iroh-docs can sync content (DirectAuthHook still gates transport).
    direct_bootstrap: bool,
}

impl fmt::Debug for BlobsHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobsHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for BlobsHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if self.direct_bootstrap {
            self.send.handle_blobs_connection_bootstrap(conn).await;
        } else {
            self.send.handle_blobs_connection(conn).await;
        }
        Ok(())
    }
}
