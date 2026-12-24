//! Grant transport authentication for Direct mode.
//!
//! Existing members authenticate over [`AUTH_ALPN`] with a signed [`NetworkGrant`].
//! Join and connect use dedicated ALPNs; this protocol is not an RPC channel.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context;
use ed25519_dalek::VerifyingKey;
use iroh::EndpointAddr;
use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, ConnectionError, EndpointHooks,
    RecvStream, SendStream, Side,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{CONNECT_ALPN, JOIN_ALPN};
use crate::direct::grants::{NetworkGrant, verify_grant, verifying_key_from_hex};

/// Wire version: grant-only transport auth.
pub const AUTH_ALPN: &[u8] = b"tunnet/direct-auth/4";

/// ALPNs that must work before Grant AUTH so peers can join, connect, or present a grant.
/// Membership sync (`DOCS_ALPN`, `GOSSIP_ALPN`, `iroh_blobs::ALPN`) requires `AuthCache`.
fn is_bootstrap_alpn(alpn: &[u8]) -> bool {
    alpn == AUTH_ALPN || alpn == JOIN_ALPN || alpn == CONNECT_ALPN
}

/// Membership sync: entries, their live updates, and their content.
fn is_sync_alpn(alpn: &[u8]) -> bool {
    alpn == super::DOCS_ALPN || alpn == super::GOSSIP_ALPN || alpn == iroh_blobs::ALPN
}

#[derive(Default)]
struct Access {
    /// endpoint_hex → set of network_ids
    authenticated: HashMap<String, HashSet<Uuid>>,
    /// See [`AuthCache::allow_sync`].
    may_sync: HashMap<Uuid, HashSet<String>>,
}

/// Peers that completed auth, keyed per network.
#[derive(Clone, Default)]
pub struct AuthCache {
    inner: Arc<Mutex<Access>>,
    /// Bumped on every insert/remove so connection state can retry on change, not on timers.
    version: Arc<AtomicU64>,
}

impl AuthCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, endpoint_hex: impl Into<String>, network_id: Uuid) {
        let mut g = self.inner.lock();
        let networks = g.authenticated.entry(endpoint_hex.into()).or_default();
        let changed = networks.insert(network_id);
        drop(g);
        if changed {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lets these peers sync the membership of a network, and nothing else,
    /// without having authenticated. Replaces those it was called with before.
    pub fn allow_sync(&self, network_id: Uuid, peers: HashSet<String>) {
        self.inner.lock().may_sync.insert(network_id, peers);
    }

    /// Whether a connection for `alpn` may be made with this peer.
    fn admits(&self, endpoint_hex: &str, alpn: &[u8]) -> bool {
        let may_sync = || {
            let g = self.inner.lock();
            g.may_sync
                .values()
                .any(|peers| peers.contains(endpoint_hex))
        };
        self.contains(endpoint_hex) || (is_sync_alpn(alpn) && may_sync())
    }

    /// Authenticated for any joined network.
    pub fn contains(&self, endpoint_hex: &str) -> bool {
        self.inner
            .lock()
            .authenticated
            .get(endpoint_hex)
            .is_some_and(|s| !s.is_empty())
    }

    pub fn contains_network(&self, endpoint_hex: &str, network_id: Uuid) -> bool {
        self.inner
            .lock()
            .authenticated
            .get(endpoint_hex)
            .is_some_and(|s| s.contains(&network_id))
    }

    pub fn networks_for(&self, endpoint_hex: &str) -> Vec<Uuid> {
        self.inner
            .lock()
            .authenticated
            .get(endpoint_hex)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn remove(&self, endpoint_hex: &str) {
        if self
            .inner
            .lock()
            .authenticated
            .remove(endpoint_hex)
            .is_some()
        {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn remove_network(&self, endpoint_hex: &str, network_id: Uuid) {
        let mut g = self.inner.lock();
        let mut changed = false;
        if let Some(set) = g.authenticated.get_mut(endpoint_hex) {
            changed = set.remove(&network_id);
            if set.is_empty() {
                g.authenticated.remove(endpoint_hex);
            }
        }
        drop(g);
        if changed {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Takes a network away from everyone.
    pub fn forget_network(&self, network_id: Uuid) {
        let mut changed = false;
        let mut g = self.inner.lock();
        g.authenticated.retain(|_, networks| {
            changed |= networks.remove(&network_id);
            !networks.is_empty()
        });
        g.may_sync.remove(&network_id);
        drop(g);
        if changed {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }
}

/// Direct transport gate: Grant AUTH membership only, never L3/L4 policy.
/// Only Join / Auth / Connect bypass `AuthCache` so peers can onboard or present a grant.
#[derive(Clone)]
pub struct DirectAuthHook {
    auth: AuthCache,
}

impl DirectAuthHook {
    pub fn new(auth: AuthCache) -> Self {
        Self { auth }
    }
}

impl std::fmt::Debug for DirectAuthHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectAuthHook").finish_non_exhaustive()
    }
}

impl EndpointHooks for DirectAuthHook {
    async fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        let peer_hex = format!("{}", remote_addr.id);
        if is_bootstrap_alpn(alpn) {
            return BeforeConnectOutcome::Accept;
        }
        if self.auth.admits(&peer_hex, alpn) {
            BeforeConnectOutcome::Accept
        } else {
            tracing::debug!(%peer_hex, "outbound connect blocked (not authenticated)");
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if conn.side() != Side::Server {
            return AfterHandshakeOutcome::Accept;
        }
        let peer_hex = format!("{}", conn.remote_id());
        let alpn = conn.alpn();
        if is_bootstrap_alpn(alpn) {
            return AfterHandshakeOutcome::Accept;
        }
        if self.auth.admits(&peer_hex, alpn) {
            AfterHandshakeOutcome::Accept
        } else {
            tracing::warn!(
                %peer_hex,
                alpn = %String::from_utf8_lossy(alpn),
                "inbound connection blocked (not authenticated)"
            );
            AfterHandshakeOutcome::Reject {
                error_code: crate::transport_auth::CLOSE_AUTH_REQUIRED.into(),
                reason: crate::transport_auth::CLOSE_AUTH_REQUIRED_REASON.to_vec(),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthClientHello {
    pub grant: NetworkGrant,
}

type ResolveCoordVkFn = dyn Fn(Uuid) -> Option<VerifyingKey> + Send + Sync;
type ResolveMinEpochFn = dyn Fn(Uuid) -> u64 + Send + Sync;
type IsRevokedFn = dyn Fn(Uuid, &str) -> bool + Send + Sync;

pub struct AuthServerContext {
    pub resolve_coord_vk: Arc<ResolveCoordVkFn>,
    pub resolve_min_epoch: Arc<ResolveMinEpochFn>,
    pub is_revoked: Arc<IsRevokedFn>,
}

pub type SharedAuthServerContext = Arc<AuthServerContext>;

async fn write_frame(send: &mut SendStream, data: &[u8]) -> anyhow::Result<()> {
    let len = (data.len() as u32).to_be_bytes();
    send.write_all(&len).await?;
    send.write_all(data).await?;
    Ok(())
}

async fn read_frame(recv: &mut RecvStream, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        anyhow::bail!("auth frame too large: {len}");
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        recv.read_exact(&mut buf).await?;
    }
    Ok(buf)
}

async fn write_response(send: &mut SendStream, ok: bool) -> anyhow::Result<()> {
    write_frame(send, if ok { b"ok" } else { b"no" }).await
}

/// Closes a connection on [`AUTH_ALPN`] whose grant was refused. It may
/// overtake the answer.
pub const CLOSE_GRANT_REFUSED: u32 = 401;

#[derive(Debug, thiserror::Error)]
pub enum AuthClientError {
    /// The peer answered. It does not say whether the grant is out of date or
    /// this node was removed.
    #[error("the peer refused the grant")]
    Refused,
    #[error("no answer to the grant: {0:#}")]
    NoAnswer(anyhow::Error),
}

/// Client side: authenticate with a network grant, then close.
pub async fn run_auth_client(
    conn: &Connection,
    grant: NetworkGrant,
    _local_endpoint_hex: &str,
) -> Result<(), AuthClientError> {
    match present_grant(conn, grant).await {
        Ok(answer) if answer == b"ok" => Ok(()),
        Ok(_) => Err(AuthClientError::Refused),
        Err(error) => Err(match conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close))
                if close.error_code == CLOSE_GRANT_REFUSED.into() =>
            {
                AuthClientError::Refused
            }
            _ => AuthClientError::NoAnswer(error),
        }),
    }
}

async fn present_grant(conn: &Connection, grant: NetworkGrant) -> anyhow::Result<Vec<u8>> {
    let (mut send, mut recv) = conn.open_bi().await.context("open auth stream")?;
    let payload = serde_json::to_vec(&AuthClientHello { grant })?;
    write_frame(&mut send, &payload).await?;
    send.finish()?;
    read_frame(&mut recv, 64).await
}

/// Server handshake: verify signed grant for claimed network, then close.
pub async fn run_auth_server(
    conn: &Connection,
    ctx: &AuthServerContext,
    _self_endpoint_hex: &str,
    auth: &AuthCache,
) -> anyhow::Result<(String, Uuid)> {
    let (mut send, mut recv) = conn.accept_bi().await.context("accept auth stream")?;
    let remote_hex = format!("{}", conn.remote_id());
    let frame = read_frame(&mut recv, 64 * 1024).await?;
    let hello: AuthClientHello = serde_json::from_slice(&frame).context("auth hello json")?;
    let grant = hello.grant;
    let network_id = grant.network_id;

    let ok = if grant.endpoint_id != remote_hex || (ctx.is_revoked)(network_id, &grant.endpoint_id)
    {
        false
    } else if let Some(vk) = (ctx.resolve_coord_vk)(network_id) {
        let min_epoch = (ctx.resolve_min_epoch)(network_id);
        verify_grant(&vk, &grant, min_epoch).is_ok()
    } else {
        false
    };

    if !ok {
        write_response(&mut send, false).await.ok();
        anyhow::bail!("auth verification failed");
    }

    write_response(&mut send, true).await?;
    send.finish()?;
    let _ = send.stopped().await;
    auth.insert(remote_hex.clone(), network_id);
    // In this order, so that a removal during the handshake wins.
    if (ctx.is_revoked)(network_id, &remote_hex) {
        auth.remove_network(&remote_hex, network_id);
        anyhow::bail!("peer was removed while it authenticated");
    }
    Ok((remote_hex, network_id))
}

/// Build server auth context from live docs membership.
pub fn build_auth_server_context(
    docs: &std::collections::HashMap<Uuid, crate::direct::membership::DocsMembership>,
) -> SharedAuthServerContext {
    let docs = Arc::new(docs.clone());
    Arc::new(AuthServerContext {
        resolve_coord_vk: Arc::new({
            let docs = docs.clone();
            move |nid| {
                docs.get(&nid)
                    .and_then(|d| verifying_key_from_hex(d.coordinator_verifying_key()).ok())
            }
        }),
        resolve_min_epoch: Arc::new({
            let docs = docs.clone();
            move |nid| docs.get(&nid).map(|d| d.network_epoch()).unwrap_or(0)
        }),
        is_revoked: Arc::new({
            let docs = docs.clone();
            move |nid, eid| {
                docs.get(&nid)
                    .map(|d| d.revoked_snapshot().contains(eid))
                    .unwrap_or(false)
            }
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::grants::{
        MemberRole, generate_coordinator_keypair, grant_expiry, sign_grant,
    };
    use crate::direct::{DOCS_ALPN, GOSSIP_ALPN};

    #[test]
    fn only_auth_join_connect_bypass_auth_cache() {
        assert!(is_bootstrap_alpn(AUTH_ALPN));
        assert!(is_bootstrap_alpn(JOIN_ALPN));
        assert!(is_bootstrap_alpn(CONNECT_ALPN));

        assert!(!is_bootstrap_alpn(DOCS_ALPN));
        assert!(!is_bootstrap_alpn(GOSSIP_ALPN));
        assert!(!is_bootstrap_alpn(iroh_blobs::ALPN));
        assert!(!is_bootstrap_alpn(b"tunnet/tunnel/1"));
    }

    #[test]
    fn whoever_may_only_sync_gets_no_other_connection() {
        let auth = AuthCache::new();
        let network = Uuid::new_v4();
        auth.allow_sync(network, HashSet::from(["alice".into()]));
        let admitted = |alpn| auth.admits("alice", alpn);
        assert!(
            [DOCS_ALPN, GOSSIP_ALPN, iroh_blobs::ALPN]
                .into_iter()
                .all(admitted)
        );
        assert!(!admitted(b"tunnet/tunnel/1"));
        assert!(!auth.admits("bob", DOCS_ALPN));

        auth.allow_sync(network, HashSet::new());
        assert!(!auth.admits("alice", DOCS_ALPN));
        auth.insert("alice", network);
        assert!(auth.admits("alice", b"tunnet/tunnel/1"));
    }

    async fn bind() -> iroh::Endpoint {
        iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![AUTH_ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_peer_removed_while_it_authenticates_is_not_let_in() {
        let (sk, vk) = generate_coordinator_keypair();
        let (server, client) = (bind().await, bind().await);
        let now = jiff::Timestamp::now();
        let grant = NetworkGrant {
            network_id: Uuid::new_v4(),
            endpoint_id: client.id().to_string(),
            role: MemberRole::Member,
            network_epoch: 0,
            issued_at: now,
            expires_at: grant_expiry(now).unwrap(),
            content_key: String::new(),
            sig: String::new(),
        };
        let grant = sign_grant(&sk, grant).unwrap();
        // Removed once the server has checked, before it is done.
        let checked = std::sync::atomic::AtomicBool::new(false);
        let ctx = AuthServerContext {
            resolve_coord_vk: Arc::new(move |_| Some(vk)),
            resolve_min_epoch: Arc::new(|_| 0),
            is_revoked: Arc::new(move |_, _| checked.swap(true, Ordering::SeqCst)),
        };
        let auth = AuthCache::new();
        let network_id = grant.network_id;
        let present = async {
            let conn = client.connect(server.addr(), AUTH_ALPN).await.unwrap();
            let answer = run_auth_client(&conn, grant.clone(), "").await;
            conn.closed().await;
            answer
        };
        let serve = async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let served = run_auth_server(&conn, &ctx, "", &auth).await;
            conn.close(0u32.into(), b"done");
            served
        };

        let (_, served) = tokio::join!(present, serve);

        assert!(!auth.contains_network(&client.id().to_string(), network_id));
        assert!(served.is_err());
    }
}
