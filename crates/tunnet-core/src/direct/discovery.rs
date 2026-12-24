//! Peer discovery for Direct mode.
//!
//! Topic = blake3(network_name || secret). Peers are primarily discovered via
//! invite coordinator dial + membership gossip. Seed peers are tracked locally;
//! endpoint address lookup uses iroh connectivity (DHT / mDNS / relay).

use std::collections::{HashMap, HashSet};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use iroh::{Endpoint, EndpointId};
use parking_lot::Mutex;
use tokio::sync::watch;
use uuid::Uuid;

use super::auth::{AUTH_ALPN, AuthCache, AuthClientError, CLOSE_GRANT_REFUSED, run_auth_client};
use super::grants::NetworkGrant;
use super::membership::{DocsMembership, WeakDocsMembership};
use super::missing_content::fetch_missing_content;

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

const RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// For peers that authenticate but do not complete a sync.
const MAX_SYNC_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// So that a peer that accepts a connection and stays silent cannot hold up
/// the others.
const AUTHENTICATION_LIMIT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_DIALS: usize = 16;

/// Presents this node's current grant to every peer. A coordinator also syncs
/// the membership document with each of them, when it starts and after each
/// removal. Peers that cannot be reached are tried again until they can.
///
/// Every node also asks the peers it has synced with for the membership content
/// it still lacks.
pub fn spawn_seed_auth(endpoint: Endpoint, auth: AuthCache, docs: &DocsMembership) {
    let mut grant_rx = docs.subscribe_grant();
    let mut published_rx = docs.subscribe_published();
    let stopping = docs.stopping();
    let keep_content_complete = fetch_missing_content(endpoint.clone(), docs.downgrade());
    let mut peers = PeerAuthentication {
        endpoint,
        auth,
        network_id: docs.network_id(),
        self_id: docs.self_record().endpoint_id,
        // Weak, so that this task does not keep the membership alive.
        docs: docs.downgrade(),
        presented: HashSet::new(),
        presented_sig: None,
        sync_attempts: HashMap::new(),
    };
    let keep_authenticated = async move {
        loop {
            let grant = grant_rx.borrow_and_update().clone();
            let attempt = async {
                if let Some(grant) = grant {
                    peers.reach(&grant).await;
                }
                tokio::time::sleep(RETRY_INTERVAL).await;
            };
            let changed = tokio::select! {
                () = attempt => Ok(()),
                changed = grant_rx.changed() => changed,
                changed = published_rx.changed() => {
                    peers.sync_attempts.clear();
                    changed
                }
            };
            if changed.is_err() {
                break;
            }
        }
    };
    tokio::spawn(async move {
        tokio::select! {
            () = stopping.cancelled() => {}
            () = keep_authenticated => {}
            () = keep_content_complete => {}
        }
    });
}

struct SyncAttempt {
    next: Instant,
    wait: Duration,
}

struct PeerAuthentication {
    endpoint: Endpoint,
    auth: AuthCache,
    network_id: Uuid,
    self_id: String,
    docs: WeakDocsMembership,
    /// Peers that accepted the current grant. Not the same as [`AuthCache`],
    /// which also holds members that have not authenticated this node.
    presented: HashSet<String>,
    presented_sig: Option<String>,
    sync_attempts: HashMap<String, SyncAttempt>,
}

impl PeerAuthentication {
    /// Tries once every peer that has not accepted `grant` or lacks a sync.
    /// Authenticating first tells whether a peer can be reached at all, and
    /// makes it accept the sync.
    async fn reach(&mut self, grant: &NetworkGrant) {
        if self.presented_sig.as_ref() != Some(&grant.sig) {
            self.presented.clear();
            self.presented_sig = Some(grant.sig.clone());
        }
        let Some(docs) = self.docs.upgrade() else {
            return;
        };
        let peers = docs.peers();
        self.presented.retain(|peer| peers.contains(peer));
        self.sync_attempts.retain(|peer, _| peers.contains(peer));
        let now = Instant::now();
        let due: Vec<String> = peers
            .into_iter()
            .filter(|peer| !self.presented.contains(peer) || self.sync_is_due(&docs, peer, now))
            .collect();
        drop(docs);

        let endpoint = self.endpoint.clone();
        let self_id = self.self_id.clone();
        let mut reached = pin!(
            futures_util::stream::iter(due)
                .map(|peer| authenticate(&endpoint, peer, grant, &self_id))
                .buffer_unordered(MAX_CONCURRENT_DIALS)
                .ready_chunks(MAX_CONCURRENT_DIALS)
        );
        while let Some(batch) = reached.next().await {
            let Some(docs) = self.docs.upgrade() else {
                return;
            };
            let batch: Vec<EndpointId> = batch
                .into_iter()
                .flatten()
                .filter(|(peer, answer)| self.note_answer(&docs, grant, peer, *answer))
                .map(|(peer, _)| peer)
                .collect();
            if !batch.is_empty()
                && let Err(error) = docs.sync_with(batch).await
            {
                tracing::debug!(?error, "sync the membership document");
            }
        }
    }

    fn sync_is_due(&self, docs: &DocsMembership, peer: &str, now: Instant) -> bool {
        docs.awaits_sync(peer)
            && self
                .sync_attempts
                .get(peer)
                .is_none_or(|attempt| attempt.next <= now)
    }

    /// Records what `peer` answered, and returns whether to sync the document
    /// with it.
    ///
    /// A refusal does not stop that: this node's grant may be out of date
    /// because it was restored from a backup, and only a sync brings the new
    /// one. It lets nobody in: `peer` is still a member here, and each side
    /// takes the connection only from those in its own [`AuthCache`].
    fn note_answer(
        &mut self,
        docs: &DocsMembership,
        grant: &NetworkGrant,
        peer: &EndpointId,
        answer: Answer,
    ) -> bool {
        let id = peer.to_string();
        if answer == Answer::Accepted && !docs.is_left_behind(&id) {
            self.auth.insert(id.clone(), self.network_id);
        }
        // In this order, so that a removal in the meantime wins.
        if docs.revoked_snapshot().contains(&id) {
            self.auth.remove_network(&id, self.network_id);
            return false;
        }
        if answer == Answer::Accepted {
            docs.note_accepted(&id, grant);
            self.presented.insert(id.clone());
        }
        if !self.sync_is_due(docs, &id, Instant::now()) {
            return false;
        }
        let now = Instant::now();
        self.sync_attempts
            .entry(id)
            .and_modify(|attempt| {
                attempt.wait = (attempt.wait * 2).min(MAX_SYNC_RETRY_INTERVAL);
                attempt.next = now + attempt.wait;
            })
            .or_insert(SyncAttempt {
                next: now + RETRY_INTERVAL,
                wait: RETRY_INTERVAL,
            });
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Accepted,
    Refused,
}

/// The peer and what it answered to `grant`, if it did.
async fn authenticate(
    endpoint: &Endpoint,
    peer: String,
    grant: &NetworkGrant,
    self_id: &str,
) -> Option<(EndpointId, Answer)> {
    let Ok(id) = peer.parse::<EndpointId>() else {
        tracing::warn!(%peer, "invalid peer endpoint id");
        return None;
    };
    let handshake = async {
        let conn = endpoint.connect(id, AUTH_ALPN).await?;
        match run_auth_client(&conn, grant.clone(), self_id).await {
            Ok(()) => {
                conn.close(0u32.into(), b"auth_ok");
                Ok(Answer::Accepted)
            }
            Err(error) => {
                conn.close(CLOSE_GRANT_REFUSED.into(), b"auth_failed");
                match error {
                    AuthClientError::Refused => Ok(Answer::Refused),
                    AuthClientError::NoAnswer(error) => Err(error),
                }
            }
        }
    };
    match tokio::time::timeout(AUTHENTICATION_LIMIT, handshake).await {
        Ok(Ok(answer)) => {
            match answer {
                Answer::Accepted => tracing::info!(%peer, "peer AUTH ok"),
                Answer::Refused => tracing::debug!(%peer, "peer AUTH refused"),
            }
            Some((id, answer))
        }
        Ok(Err(error)) => {
            tracing::debug!(?error, %peer, "peer AUTH failed");
            None
        }
        Err(_) => {
            tracing::debug!(%peer, "peer AUTH timed out");
            None
        }
    }
}
