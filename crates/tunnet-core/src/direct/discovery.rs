//! Peer discovery for Direct mode.
//!
//! Topic = blake3(network_name || secret). Peers are primarily discovered via
//! invite coordinator dial + membership gossip. Seed peers are tracked locally;
//! endpoint address lookup uses iroh connectivity (DHT / mDNS / relay).

use std::collections::HashSet;
use std::sync::Arc;

use iroh::Endpoint;
use parking_lot::Mutex;
use tokio::sync::watch;

use super::auth::{AUTH_ALPN, AuthCache, run_auth_client};
use super::membership::DocsMembership;

/// Compute topic hash hex from network name + secret hex.
pub fn topic_from_name_secret(network_name: &str, secret_hex: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(network_name.as_bytes());
    h.update(b"|");
    h.update(secret_hex.as_bytes());
    hex::encode(h.finalize().as_bytes())
}

#[derive(Clone)]
pub struct DiscoveryHandle {
    peers: Arc<Mutex<HashSet<String>>>,
    shutdown: watch::Sender<bool>,
}

impl DiscoveryHandle {
    pub fn known_peers(&self) -> Vec<String> {
        self.peers.lock().iter().cloned().collect()
    }

    pub fn add_peer(&self, endpoint_hex: impl Into<String>) {
        self.peers.lock().insert(endpoint_hex.into());
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

impl Drop for DiscoveryHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Seed known peers for invite/membership follow-up. No background DHT task.
pub fn spawn_discovery(
    _topic_hash_hex: String,
    self_endpoint_hex: String,
    seed_peers: Vec<String>,
) -> DiscoveryHandle {
    let peers = Arc::new(Mutex::new(HashSet::new()));
    for p in seed_peers {
        if p != self_endpoint_hex {
            peers.lock().insert(p);
        }
    }
    let (shutdown_tx, _shutdown_rx) = watch::channel(false);

    DiscoveryHandle {
        peers,
        shutdown: shutdown_tx,
    }
}

/// Presents this node's current grant to every peer, and again to those that
/// have not accepted it yet.
pub fn spawn_seed_auth(endpoint: Endpoint, auth: AuthCache, docs: &DocsMembership) {
    let network_id = docs.network_id();
    let mut grant_rx = docs.subscribe_grant();
    let stopping = docs.stopping();
    let self_id = docs.self_record().endpoint_id;
    // Weak, so that this task does not keep the membership alive.
    let docs = docs.downgrade();
    let present_grants = async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Track peers we have actively presented our current NetworkGrant to over AUTH_ALPN,
        // decoupled from local AuthCache (which may already contain peers learned from
        // genesis or membership sync before the remote side has authenticated us).
        let mut presented: HashSet<String> = HashSet::new();
        let mut presented_sig: Option<String> = None;
        // Dial immediately, then retry on the interval or as soon as a new grant is adopted.
        loop {
            let current_grant = grant_rx.borrow_and_update().clone();
            if let Some(grant) = current_grant {
                if presented_sig.as_deref() != Some(grant.sig.as_str()) {
                    presented.clear();
                    presented_sig = Some(grant.sig.clone());
                }
                let Some(seeds) = docs.upgrade().map(|docs| docs.peers()) else {
                    break;
                };
                presented.retain(|p| seeds.contains(p));
                for seed in &seeds {
                    if presented.contains(seed) {
                        continue;
                    }
                    let Ok(peer) = seed.parse::<iroh::EndpointId>() else {
                        tracing::warn!(%seed, "invalid seed endpoint id");
                        continue;
                    };
                    match endpoint.connect(peer, AUTH_ALPN).await {
                        Ok(conn) => match run_auth_client(&conn, grant.clone(), &self_id).await {
                            Ok(()) => {
                                auth.insert(seed.clone(), network_id);
                                presented.insert(seed.clone());
                                tracing::info!(%seed, "seed AUTH ok");
                                conn.close(0u32.into(), b"auth_ok");
                            }
                            Err(e) => {
                                tracing::debug!(?e, %seed, "seed AUTH handshake failed");
                                conn.close(401u32.into(), b"auth_failed");
                            }
                        },
                        Err(e) => tracing::debug!(?e, %seed, "seed AUTH dial failed"),
                    }
                }
            } else {
                tracing::debug!(%network_id, "seed AUTH waiting for network_grant");
            }
            tokio::select! {
                _ = tick.tick() => {}
                changed = grant_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
        }
    };
    tokio::spawn(async move {
        tokio::select! {
            () = stopping.cancelled() => {}
            () = present_grants => {}
        }
    });
}
