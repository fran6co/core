//! Fetches membership content that iroh-docs does not ask for again.
//!
//! iroh-docs downloads the content of an entry once, as the entry arrives, from
//! whoever sent it. A removed member can therefore pass on the entries of their
//! own removal and withhold the content: a later sync with the coordinator finds
//! the entries already there and downloads nothing. So after every sync, this
//! node asks that peer for the content it still lacks, and keeps asking until
//! the peer has answered for all of it.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::Context;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointId};
use iroh_blobs::Hash;
use iroh_blobs::get::fsm::{self, ConnectedNext};
use iroh_blobs::protocol::GetRequest;
use iroh_blobs::store::fs::FsStore;
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use tokio::sync::Notify;

use super::document_reader::MAX_CONTENT_LEN;
use super::membership::WeakDocsMembership;

/// Leaves what a sync has just brought to iroh-docs, which downloads it too.
const GRACE: Duration = Duration::from_secs(2);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(60);
const CONNECT_LIMIT: Duration = Duration::from_secs(30);
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(15);
/// For all that one peer is asked at a time.
const PEER_LIMIT: Duration = Duration::from_secs(60);
const MAX_PEERS_AT_ONCE: usize = 4;
const MAX_DOWNLOADS_PER_PEER: usize = 8;

struct Request {
    at: Instant,
    retry_after: Duration,
}

/// The peers to ask, and when.
#[derive(Default)]
pub(super) struct ContentRequests {
    waiting: Mutex<HashMap<EndpointId, Request>>,
    changed: Notify,
    fetched: Notify,
}

impl ContentRequests {
    /// Asks `peer` soon, because it may have what this node lacks.
    pub(super) fn ask(&self, peer: EndpointId) {
        let soon = Instant::now() + GRACE;
        let mut waiting = self.waiting.lock();
        let request = waiting.entry(peer).or_insert(Request {
            at: soon,
            retry_after: RETRY_INTERVAL,
        });
        request.at = request.at.min(soon);
        drop(waiting);
        self.changed.notify_one();
    }

    /// Waits until some content was fetched since the last call.
    pub(super) async fn fetched(&self) {
        self.fetched.notified().await;
    }

    /// Puts back a request that `peer` did not answer, unless there is a newer one.
    fn retry(&self, peer: EndpointId, retry_after: Duration) {
        self.waiting.lock().entry(peer).or_insert(Request {
            at: Instant::now() + retry_after,
            retry_after: (retry_after * 2).min(MAX_RETRY_INTERVAL),
        });
    }

    /// Takes the requests due at `now` that may start next to those `under_way`.
    /// The coordinator always may, so that no other peer can hold it up.
    fn take_due(
        &self,
        now: Instant,
        under_way: &HashSet<EndpointId>,
        coordinator: Option<EndpointId>,
    ) -> Vec<(EndpointId, Request)> {
        let mut free = MAX_PEERS_AT_ONCE.saturating_sub(under_way.len());
        self.waiting
            .lock()
            .extract_if(|peer, request| {
                if request.at > now || under_way.contains(peer) {
                    return false;
                }
                if Some(*peer) == coordinator {
                    return true;
                }
                let starts = free > 0;
                free = free.saturating_sub(1);
                starts
            })
            .collect()
    }

    /// When the first request that is not due at `now` will be.
    fn next_due(&self, now: Instant) -> Option<Instant> {
        let waiting = self.waiting.lock();
        waiting
            .values()
            .map(|request| request.at)
            .filter(|at| *at > now)
            .min()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The peer gave everything it was asked for, or let it be known that it
    /// will not. A failure from the coordinator is no such answer.
    Complete,
    Interrupted,
}

/// Serves the content requests of `docs` until the membership is gone.
pub(super) async fn fetch_missing_content(endpoint: Endpoint, docs: WeakDocsMembership) {
    let Some((requests, coordinator)) = docs
        .upgrade()
        .map(|docs| (docs.content_requests(), docs.coordinator()))
    else {
        return;
    };
    // Whatever was missing when this node last stopped.
    if let Some(coordinator) = coordinator
        && coordinator != endpoint.id()
    {
        requests.ask(coordinator);
    }
    let mut under_way = HashSet::new();
    let mut asking = FuturesUnordered::new();
    loop {
        // One reading for both, so that no request falls between them.
        let now = Instant::now();
        for (peer, request) in requests.take_due(now, &under_way, coordinator) {
            under_way.insert(peer);
            let from_coordinator = Some(peer) == coordinator;
            let answer = ask_peer(&endpoint, &docs, peer, from_coordinator, &requests.fetched);
            asking.push(answer.map(move |answer| (peer, request.retry_after, answer)));
        }
        let next_due = async {
            match requests.next_due(now) {
                Some(at) => tokio::time::sleep_until(at.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = requests.changed.notified() => {}
            () = next_due => {}
            Some((peer, retry_after, answer)) = asking.next() => {
                under_way.remove(&peer);
                match answer {
                    Ok(Answer::Complete) => {}
                    Ok(Answer::Interrupted) => requests.retry(peer, retry_after),
                    Err(error) => {
                        tracing::debug!(?error, %peer, "look for missing membership content");
                        requests.retry(peer, retry_after);
                    }
                }
            }
        }
        if docs.upgrade().is_none() {
            return;
        }
    }
}

async fn ask_peer(
    endpoint: &Endpoint,
    docs: &WeakDocsMembership,
    peer: EndpointId,
    from_coordinator: bool,
    fetched: &Notify,
) -> anyhow::Result<Answer> {
    let Some(docs) = docs.upgrade() else {
        return Ok(Answer::Complete);
    };
    if !docs.peers().contains(&peer.to_string()) {
        return Ok(Answer::Complete);
    }
    let mut missing = docs.missing_content().await?;
    let blobs = docs.blobs();
    drop(docs);
    if missing.is_empty() {
        return Ok(Answer::Complete);
    }
    // Any member can file entries whose content nobody has. If there are too
    // many to ask for at once, a genuine one still gets its turn.
    missing.shuffle(&mut rand::rng());

    let connecting = tokio::time::timeout(CONNECT_LIMIT, endpoint.connect(peer, iroh_blobs::ALPN));
    let Ok(Ok(conn)) = connecting.await else {
        return Ok(Answer::Interrupted);
    };
    let ask_for_all = async {
        let mut answers = std::pin::pin!(
            futures_util::stream::iter(missing)
                .map(|hash| ask_for(&conn, hash, from_coordinator, &blobs, fetched))
                .buffer_unordered(MAX_DOWNLOADS_PER_PEER)
        );
        let mut all = Answer::Complete;
        while let Some(answer) = answers.next().await {
            if answer? == Answer::Interrupted {
                all = Answer::Interrupted;
            }
            if conn.close_reason().is_some() {
                return Ok(Answer::Interrupted);
            }
        }
        Ok(all)
    };
    let answer = tokio::time::timeout(PEER_LIMIT, ask_for_all).await;
    conn.close(0u32.into(), b"done");
    answer.unwrap_or(Ok(Answer::Interrupted))
}

async fn ask_for(
    conn: &Connection,
    hash: Hash,
    from_coordinator: bool,
    blobs: &FsStore,
    fetched: &Notify,
) -> anyhow::Result<Answer> {
    let content = match tokio::time::timeout(DOWNLOAD_LIMIT, download(conn, hash)).await {
        Ok(Ok(Some(content))) => content,
        // Too large to be genuine, so nobody is asked for it again.
        Ok(Ok(None)) => return Ok(Answer::Complete),
        Ok(Err(error)) => {
            tracing::debug!(%hash, %error, peer = %conn.remote_id(), "membership content not given");
            // iroh-blobs fails a request in the same way when it is busy as
            // when it lacks the content, and the coordinator should have it.
            return Ok(if from_coordinator || conn.close_reason().is_some() {
                Answer::Interrupted
            } else {
                Answer::Complete
            });
        }
        Err(_) => return Ok(Answer::Interrupted),
    };
    let stored = blobs.add_bytes(content).temp_tag().await;
    // No tag is kept: nothing is deleted from this store while it is in use.
    drop(stored.context("store membership content")?);
    tracing::debug!(%hash, peer = %conn.remote_id(), "fetched missing membership content");
    fetched.notify_one();
    Ok(Answer::Complete)
}

/// Downloads content, unless it is above [`MAX_CONTENT_LEN`]. The peer states the
/// size first, and what follows is checked against the hash for that size, so
/// it cannot send more.
async fn download(conn: &Connection, hash: Hash) -> anyhow::Result<Option<Vec<u8>>> {
    let request = fsm::start(conn.clone(), GetRequest::blob(hash), Default::default());
    let ConnectedNext::StartRoot(start) = request.next().await?.next().await? else {
        anyhow::bail!("the request covers no content");
    };
    let (content, size) = start.next().next().await?;
    if size > MAX_CONTENT_LEN {
        return Ok(None);
    }
    let (_, content) = content.concatenate_into_vec().await?;
    Ok(Some(content))
}

#[cfg(test)]
mod tests {
    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::protocol::Router;
    use iroh_blobs::BlobsProtocol;

    use super::*;

    async fn bind(lookup: &MemoryLookup) -> Endpoint {
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .address_lookup(lookup.clone())
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        endpoint
    }

    #[tokio::test]
    async fn content_is_downloaded_up_to_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = FsStore::load(dir.path()).await.unwrap();
        let lookup = MemoryLookup::new();
        let router = Router::builder(bind(&lookup).await)
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&blobs, None))
            .spawn();
        let limit = usize::try_from(MAX_CONTENT_LEN).unwrap();
        let largest = blobs.add_bytes(vec![1; limit]).await.unwrap().hash;
        let larger = blobs.add_bytes(vec![1; limit + 1]).await.unwrap().hash;
        let endpoint = bind(&lookup).await;
        let conn = endpoint
            .connect(router.endpoint().id(), iroh_blobs::ALPN)
            .await
            .unwrap();

        assert_eq!(
            download(&conn, largest).await.unwrap(),
            Some(vec![1; limit])
        );
        assert_eq!(download(&conn, larger).await.unwrap(), None);
        assert!(download(&conn, Hash::new("nobody has it")).await.is_err());
        assert!(conn.close_reason().is_none());
        router.shutdown().await.unwrap();
    }

    #[test]
    fn other_peers_cannot_hold_up_the_coordinator() {
        let peer = || iroh::SecretKey::generate().public();
        let coordinator = peer();
        let requests = ContentRequests::default();
        let others: Vec<EndpointId> = (0..=MAX_PEERS_AT_ONCE).map(|_| peer()).collect();
        for peer in &others {
            requests.ask(*peer);
        }
        assert!(
            requests
                .take_due(Instant::now(), &HashSet::new(), None)
                .is_empty(),
            "grace"
        );
        let due_now = || {
            for request in requests.waiting.lock().values_mut() {
                request.at = Instant::now();
            }
        };
        due_now();
        let under_way: HashSet<EndpointId> = requests
            .take_due(Instant::now(), &HashSet::new(), Some(coordinator))
            .into_iter()
            .map(|(peer, _)| peer)
            .collect();
        assert_eq!(under_way.len(), MAX_PEERS_AT_ONCE);

        requests.ask(coordinator);
        due_now();
        let due = requests.take_due(Instant::now(), &under_way, Some(coordinator));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, coordinator);
    }

    #[test]
    fn a_request_is_either_due_or_waited_for() {
        let peer = iroh::SecretKey::generate().public();
        let requests = ContentRequests::default();
        requests.ask(peer);
        let at = requests.waiting.lock()[&peer].at;
        let just_before = at - Duration::from_nanos(1);
        let none = HashSet::new();
        assert!(requests.take_due(just_before, &none, None).is_empty());
        assert_eq!(requests.next_due(just_before), Some(at));
        assert_eq!(requests.next_due(at), None);
        assert_eq!(requests.take_due(at, &none, None).len(), 1);
    }

    #[test]
    fn a_request_without_an_answer_is_put_back_ever_later() {
        let peer = iroh::SecretKey::generate().public();
        let requests = ContentRequests::default();
        let mut wait = RETRY_INTERVAL;
        for _ in 0..6 {
            requests.retry(peer, wait);
            wait = requests.waiting.lock().remove(&peer).unwrap().retry_after;
        }
        assert_eq!(wait, MAX_RETRY_INTERVAL);

        // A new sync does not wait for the retry.
        requests.retry(peer, wait);
        requests.ask(peer);
        assert!(requests.next_due(Instant::now()).unwrap() <= Instant::now() + GRACE);
    }
}
