//! Coordinator-authoritative Direct join state.
//!
//! One [`DirectAuthority`] per coordinator network owns invites, pending joins,
//! admission reservations, and claim records. Membership documents, AuthCache,
//! routes, ACL, and seed peers are derived projections updated after admission.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use jiff::{Span, Timestamp};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tunnet_common::local_api::JoinDoubt;
use uuid::Uuid;

use super::addrplan::{AddressPlan, AddressPlanError, allocate_peer_ip};
use super::effective_membership::may_have_been_removed;
use super::grants::Genesis;
use super::invite::{InviteAdmission, InviteCode, invite_secret_hash};
use super::membership::MembershipEntry;
use crate::state::StatePaths;

/// Finds a pending peer by endpoint id, or by hostname when exactly one pending
/// peer has it: hostnames are chosen by the joining device and need not be
/// unique. One can even be the endpoint id of someone else.
fn pending_index(pending: &[PendingJoin], key: &str) -> anyhow::Result<usize> {
    if let Some(idx) = pending.iter().position(|p| p.endpoint_id == key) {
        return Ok(idx);
    }
    let is_id = key.parse::<iroh::EndpointId>().is_ok();
    anyhow::ensure!(!is_id, "pending peer not found");
    let mut named = pending
        .iter()
        .enumerate()
        .filter(|(_, p)| p.hostname == key);
    let (idx, _) = named.next().context("pending peer not found")?;
    anyhow::ensure!(
        named.next().is_none(),
        "several pending peers are named {key}; use the endpoint id"
    );
    Ok(idx)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingJoin {
    pub endpoint_id: String,
    pub hostname: String,
    pub invite_hash: String,
    /// As of when they last asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doubt: Option<JoinDoubt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InviteRecord {
    secret_hash: String,
    reusable: bool,
    #[serde(default)]
    admission: InviteAdmission,
    expires_at: Timestamp,
    revoked: bool,
    /// One-time: first presenter is bound so retries recover and other endpoints fail.
    bound_endpoint: Option<String>,
    claimed: bool,
    created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorityDisk {
    network_id: Uuid,
    invites: HashMap<String, InviteRecord>,
    pending: Vec<PendingJoin>,
    approved: HashSet<String>,
    /// Invite hash → endpoint ids denied on that invite. Blocks reconnect re-pending.
    #[serde(default)]
    rejected: HashMap<String, HashSet<String>>,
    /// The address of each endpoint that was let in, from before its member
    /// record is published until it is removed. Asking to join reserves none.
    #[serde(default)]
    reservations: HashMap<String, Ipv4Addr>,
    /// When the coordinator last started on a backup, as far as it knows. Nobody
    /// can tell which older invites were used or revoked since that backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catching_up: Option<CatchingUpSince>,
}

/// Where the coordinator stood before it began to catch up, across restarts
/// until it has. Its own entries from between the two times were written before
/// that and are not from its backup, so finding one proves a restore.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct CatchingUpSince {
    /// When the newest of its own entries was written, in microseconds.
    newest_entry: u64,
    started: Timestamp,
}

impl CatchingUpSince {
    fn covers(&self, written: u64) -> bool {
        let started = u64::try_from(self.started.as_microsecond()).unwrap_or_default();
        self.newest_entry < written && written < started
    }
}

impl AuthorityDisk {
    fn note_restore(&mut self, restored_at: Timestamp) {
        self.restored_at = self.restored_at.max(Some(restored_at));
        self.catching_up = None;
    }

    /// Reserves an address that no other member holds and that is reserved for
    /// nobody else: the one `endpoint_id` already has, if it still is.
    fn reserve_address(
        &mut self,
        genesis: &Genesis,
        endpoint_id: &str,
        snapshot: &JoinSnapshot,
    ) -> Result<Ipv4Addr, AddressPlanError> {
        self.reservations
            .retain(|id, _| !snapshot.revoked.contains(id));
        let reserved = self.reservations.iter().map(|(id, ip)| (id.as_str(), *ip));
        let taken: HashSet<Ipv4Addr> = snapshot
            .holders()
            .chain(reserved)
            .filter(|(id, _)| *id != endpoint_id)
            .map(|(_, ip)| ip)
            .collect();
        let held = || snapshot.holders().find(|(id, _)| *id == endpoint_id);
        let own = self
            .reservations
            .get(endpoint_id)
            .copied()
            .or_else(|| held().map(|(_, ip)| ip));
        let ip = match own.filter(|ip| !taken.contains(ip)) {
            Some(ip) => ip,
            None => allocate_peer_ip(
                &genesis.address_plan,
                &genesis.network_id,
                endpoint_id,
                &taken,
            )?,
        };
        self.reservations.insert(endpoint_id.to_string(), ip);
        Ok(ip)
    }
}

struct Inner {
    disk: AuthorityDisk,
    path: PathBuf,
    waiters: HashMap<String, tokio::sync::watch::Sender<u64>>,
}

/// Exclusive mutator of join/invite/admission state for one coordinator network.
#[derive(Clone)]
pub struct DirectAuthority {
    inner: Arc<Mutex<Inner>>,
    pub network_id: Uuid,
    genesis: Genesis,
    topic_hash: String,
}

/// What the coordinator knows of the membership as it decides on a join.
#[derive(Debug, Clone, Default)]
pub struct JoinSnapshot {
    pub members: Vec<MembershipEntry>,
    /// The addresses of others who are admitted, and the coordinator's own.
    pub also_held: Vec<(String, Ipv4Addr)>,
    /// Everyone the coordinator removed, even if it cannot read by which
    /// revocation.
    pub revoked: HashSet<String>,
    /// The rest may be out of date, so nobody is let in on it.
    pub catching_up: bool,
}

impl JoinSnapshot {
    fn holders(&self) -> impl Iterator<Item = (&str, Ipv4Addr)> {
        let members = self
            .members
            .iter()
            .map(|m| (m.endpoint_id.as_str(), m.ipv4));
        members.chain(self.also_held.iter().map(|(id, ip)| (id.as_str(), *ip)))
    }

    /// Why a person has to decide on `endpoint_id` whatever the invite: it
    /// cannot be told from someone removed.
    pub(crate) fn doubt(&self, endpoint_id: &str) -> Option<JoinDoubt> {
        may_have_been_removed(&self.revoked, endpoint_id).then_some(JoinDoubt::MayHaveBeenRemoved)
    }

    /// Whether an admission decided on earlier may still be published.
    pub(super) fn check_still_valid(
        &self,
        entry: &MembershipEntry,
    ) -> Result<(), OutdatedDecision> {
        if self.revoked.contains(&entry.endpoint_id) {
            return Err(OutdatedDecision::Removed(entry.endpoint_id.clone()));
        }
        let is_own =
            |m: &MembershipEntry| m.endpoint_id == entry.endpoint_id && m.ipv4 == entry.ipv4;
        if !self.members.iter().any(is_own)
            && self
                .holders()
                .any(|(id, ip)| ip == entry.ipv4 && id != entry.endpoint_id)
        {
            return Err(OutdatedDecision::AddressTaken(entry.ipv4));
        }
        Ok(())
    }
}

/// Why an admission is not published: the membership has changed since it was
/// decided on, so it has to be decided on again.
#[derive(Debug, thiserror::Error)]
pub enum OutdatedDecision {
    #[error("{0} was removed from the network")]
    Removed(String),
    #[error("another member holds {0}")]
    AddressTaken(Ipv4Addr),
}

#[derive(Debug, Clone)]
pub enum JoinDecision {
    Denied {
        reason: &'static str,
    },
    /// A person has to decide.
    Pending,
    /// See [`JoinSnapshot::catching_up`].
    CatchingUp,
    Admit {
        entry: MembershipEntry,
        /// Membership record already exists; republish artifacts only.
        recover: bool,
    },
}

impl DirectAuthority {
    pub fn load(
        paths: &StatePaths,
        network_id: Uuid,
        genesis: Genesis,
        topic_hash: String,
    ) -> anyhow::Result<Self> {
        paths.ensure_network_dirs(network_id)?;
        let path = paths.authority_file(network_id);
        let disk = if path.exists() {
            let mut disk: AuthorityDisk =
                serde_json::from_slice(&std::fs::read(&path)?).context("authority state")?;
            disk.network_id = network_id;
            disk
        } else {
            AuthorityDisk {
                network_id,
                invites: HashMap::new(),
                pending: Vec::new(),
                approved: HashSet::new(),
                rejected: HashMap::new(),
                reservations: HashMap::new(),
                restored_at: None,
                catching_up: None,
            }
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                disk,
                path,
                waiters: HashMap::new(),
            })),
            network_id,
            genesis,
            topic_hash,
        })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    pub fn topic_hash(&self) -> &str {
        &self.topic_hash
    }

    pub fn address_plan(&self) -> AddressPlan {
        self.genesis.address_plan
    }

    pub async fn pending(&self) -> Vec<PendingJoin> {
        self.inner.lock().await.disk.pending.clone()
    }

    pub async fn issue_invite(
        &self,
        _coordinator_endpoint_id: &str,
        reusable: bool,
        require_approval: bool,
        expires: Span,
    ) -> anyhow::Result<InviteCode> {
        if reusable && !require_approval {
            anyhow::bail!("reusable invites always require approval");
        }
        if !expires.is_positive() {
            anyhow::bail!("invite expiry must be positive");
        }
        let expires_at = Timestamp::now()
            .checked_add(expires)
            .context("invite expiry is outside the representable timestamp range")?;
        let admission = if reusable || require_approval {
            InviteAdmission::ApprovalRequired
        } else {
            InviteAdmission::Immediate
        };
        let secret = hex::encode(rand::random::<[u8; 32]>());
        let secret_hash = invite_secret_hash(&secret);
        let rec = InviteRecord {
            secret_hash: secret_hash.clone(),
            reusable,
            admission,
            expires_at,
            revoked: false,
            bound_endpoint: None,
            claimed: false,
            created_at: Timestamp::now(),
        };
        {
            let mut g = self.inner.lock().await;
            g.disk.invites.insert(secret_hash, rec);
            persist(&g)?;
        }
        Ok(InviteCode {
            genesis: self.genesis.clone(),
            invite_secret: secret,
            expires_at,
            coordinator_addr: None,
            admission,
            relay_config: None,
        })
    }

    pub async fn subscribe_admission(
        &self,
        endpoint_id: &str,
    ) -> tokio::sync::watch::Receiver<u64> {
        let mut g = self.inner.lock().await;
        let tx = g
            .waiters
            .entry(endpoint_id.to_string())
            .or_insert_with(|| tokio::sync::watch::channel(0).0);
        tx.subscribe()
    }

    /// Call before the first sync, with the times at which the coordinator's own
    /// entries were written. Returns whether they prove that it was restored.
    ///
    /// If that cannot be saved, it still holds until the coordinator stops, and
    /// is saved with the next change.
    pub(super) async fn start_catching_up(&self, written: &[u64], started: Timestamp) -> bool {
        let mut g = self.inner.lock().await;
        let since = *g.disk.catching_up.get_or_insert(CatchingUpSince {
            newest_entry: written.iter().copied().max().unwrap_or_default(),
            started,
        });
        let is_restored = written.is_empty() || written.iter().any(|at| since.covers(*at));
        if is_restored {
            g.disk.note_restore(started);
        }
        if let Err(error) = persist(&g) {
            tracing::warn!(?error, network_id = %self.network_id, is_restored, "save join state");
        }
        is_restored
    }

    pub(super) async fn finish_catching_up(&self) -> anyhow::Result<()> {
        let mut g = self.inner.lock().await;
        if g.disk.catching_up.take().is_some() {
            persist(&g)?;
        }
        Ok(())
    }

    /// From now on, joins with an invite issued before `restored_at` need approval.
    pub(super) async fn distrust_invites_before(
        &self,
        restored_at: Timestamp,
    ) -> anyhow::Result<()> {
        let mut g = self.inner.lock().await;
        g.disk.note_restore(restored_at);
        persist(&g)
    }

    pub async fn revoke_invite_secret(&self, invite_secret: &str) -> anyhow::Result<()> {
        let hash = invite_secret_hash(invite_secret);
        let mut g = self.inner.lock().await;
        let Some(rec) = g.disk.invites.get_mut(&hash) else {
            anyhow::bail!("unknown invite");
        };
        rec.revoked = true;
        let pending_ids: Vec<String> = g
            .disk
            .pending
            .iter()
            .filter(|p| p.invite_hash == hash)
            .map(|p| p.endpoint_id.clone())
            .collect();
        g.disk.pending.retain(|p| p.invite_hash != hash);
        persist(&g)?;
        for id in pending_ids {
            notify(&g, &id);
        }
        Ok(())
    }

    /// The endpoint id of whoever waits under `key`, their id or hostname.
    #[cfg(feature = "local_api")]
    pub(crate) async fn pending_id(&self, key: &str) -> anyhow::Result<String> {
        let pending = &self.inner.lock().await.disk.pending;
        Ok(pending[pending_index(pending, key)?].endpoint_id.clone())
    }

    pub async fn approve(&self, endpoint_id: &str) -> anyhow::Result<PendingJoin> {
        let mut g = self.inner.lock().await;
        let idx = pending_index(&g.disk.pending, endpoint_id)?;
        let pending = g.disk.pending.remove(idx);
        g.disk.approved.insert(pending.endpoint_id.clone());
        persist(&g)?;
        notify(&g, &pending.endpoint_id);
        Ok(pending)
    }

    pub async fn deny(&self, endpoint_id: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().await;
        let idx = pending_index(&g.disk.pending, endpoint_id)?;
        let pending = g.disk.pending.remove(idx);
        g.disk
            .rejected
            .entry(pending.invite_hash.clone())
            .or_default()
            .insert(pending.endpoint_id.clone());
        if let Some(rec) = g.disk.invites.get_mut(&pending.invite_hash)
            && !rec.reusable
            && rec.bound_endpoint.as_deref() == Some(pending.endpoint_id.as_str())
            && !rec.claimed
        {
            rec.bound_endpoint = None;
        }
        persist(&g)?;
        notify(&g, &pending.endpoint_id);
        Ok(())
    }

    pub async fn has_invite_secret(&self, invite_secret: &str) -> bool {
        let hash = invite_secret_hash(invite_secret);
        self.inner.lock().await.disk.invites.contains_key(&hash)
    }

    /// Persist invite bind / address reservation. Caller publishes membership, then [`Self::confirm`].
    pub async fn decide(
        &self,
        endpoint_id: &str,
        hostname: String,
        invite_secret: &str,
        snapshot: &JoinSnapshot,
    ) -> JoinDecision {
        let mut g = self.inner.lock().await;
        match decide_locked(
            &mut g,
            &self.genesis,
            endpoint_id,
            hostname,
            invite_secret,
            snapshot,
        ) {
            Ok(d) => d,
            Err(reason) => JoinDecision::Denied { reason },
        }
    }

    pub async fn confirm(&self, endpoint_id: &str) -> anyhow::Result<()> {
        let mut g = self.inner.lock().await;
        g.disk.approved.remove(endpoint_id);
        g.disk.pending.retain(|p| p.endpoint_id != endpoint_id);
        for rec in g.disk.invites.values_mut() {
            if rec.bound_endpoint.as_deref() == Some(endpoint_id) {
                rec.claimed = true;
            }
        }
        persist(&g)
    }
}

fn persist(inner: &Inner) -> anyhow::Result<()> {
    if let Some(parent) = inner.path.parent() {
        tunnet_common::persistence::create_private_dir_all(parent)?;
    }
    tunnet_common::persistence::atomic_write(&inner.path, serde_json::to_vec_pretty(&inner.disk)?)?;
    Ok(())
}

fn notify(inner: &Inner, endpoint_id: &str) {
    if let Some(tx) = inner.waiters.get(endpoint_id) {
        tx.send_modify(|n| *n = n.wrapping_add(1));
    }
}

fn decide_locked(
    inner: &mut Inner,
    genesis: &Genesis,
    endpoint_id: &str,
    hostname: String,
    invite_secret: &str,
    snapshot: &JoinSnapshot,
) -> Result<JoinDecision, &'static str> {
    let hash = invite_secret_hash(invite_secret);
    let now = Timestamp::now();

    let restored_at = inner.disk.restored_at;
    let (reusable, admission, expired, revoked_invite, from_before_restore) = {
        let rec = inner
            .disk
            .invites
            .get(&hash)
            .ok_or("invalid_or_used_invite")?;
        (
            rec.reusable,
            rec.admission,
            rec.expires_at < now,
            rec.revoked,
            restored_at.is_some_and(|restored_at| rec.created_at < restored_at),
        )
    };
    if revoked_invite {
        return Err("invite_revoked");
    }
    if expired {
        inner.disk.pending.retain(|p| p.invite_hash != hash);
        persist(inner).map_err(|_| "persist_failed")?;
        return Err("invite_expired");
    }
    if snapshot.revoked.contains(endpoint_id) {
        let pending = inner.disk.pending.len();
        inner.disk.pending.retain(|p| p.endpoint_id != endpoint_id);
        if inner.disk.pending.len() < pending {
            persist(inner).map_err(|_| "persist_failed")?;
        }
        return Err("revoked");
    }
    if inner
        .disk
        .rejected
        .get(&hash)
        .is_some_and(|s| s.contains(endpoint_id))
    {
        return Err("rejected");
    }

    {
        let rec = inner
            .disk
            .invites
            .get_mut(&hash)
            .ok_or("invalid_or_used_invite")?;
        if !reusable {
            let is_new = rec.bound_endpoint.as_deref() != Some(endpoint_id);
            // Someone removed may have taken it before the coordinator knew.
            if let Some(bound) = rec.bound_endpoint.as_deref()
                && is_new
                && (rec.claimed || !snapshot.revoked.contains(bound))
            {
                return Err("invite_claimed");
            }
            rec.bound_endpoint = Some(endpoint_id.to_string());
            if is_new && snapshot.catching_up {
                persist(inner).map_err(|_| "persist_failed")?;
            }
        }
    }

    if let Some(existing) = snapshot
        .members
        .iter()
        .find(|m| m.endpoint_id == endpoint_id && m.status != "kicked")
    {
        if snapshot.catching_up {
            return Ok(JoinDecision::CatchingUp);
        }
        if let Some(rec) = inner.disk.invites.get_mut(&hash) {
            rec.claimed = true;
        }
        persist(inner).map_err(|_| "persist_failed")?;
        let mut entry = existing.clone();
        entry.hostname = hostname;
        return Ok(JoinDecision::Admit {
            entry,
            recover: true,
        });
    }

    let approved = inner.disk.approved.contains(endpoint_id);
    let doubt = snapshot
        .doubt(endpoint_id)
        .or(from_before_restore.then_some(JoinDoubt::InviteFromBeforeRestore));
    if let Some(reason) = doubt
        && !approved
    {
        if !inner
            .disk
            .pending
            .iter()
            .any(|p| p.endpoint_id == endpoint_id)
        {
            tracing::warn!(
                peer = endpoint_id,
                %reason,
                "join needs approval whatever the invite"
            );
        }
        return wait_for_approval(inner, endpoint_id, hostname, hash, doubt);
    }

    // Bound to this endpoint, which needs no second approval to retry.
    let redeemed = !reusable && inner.disk.invites.get(&hash).is_some_and(|rec| rec.claimed);
    if admission == InviteAdmission::ApprovalRequired && !approved && !redeemed {
        return wait_for_approval(inner, endpoint_id, hostname, hash, doubt);
    }
    if snapshot.catching_up {
        return Ok(JoinDecision::CatchingUp);
    }

    let ipv4 = inner
        .disk
        .reserve_address(genesis, endpoint_id, snapshot)
        .map_err(|_| "pool_exhausted")?;
    if !reusable && let Some(rec) = inner.disk.invites.get_mut(&hash) {
        rec.claimed = true;
    }
    persist(inner).map_err(|_| "persist_failed")?;

    Ok(JoinDecision::Admit {
        entry: MembershipEntry {
            endpoint_id: endpoint_id.to_string(),
            hostname,
            ipv4,
            tags: vec![],
            joined_at: Timestamp::now(),
            coordinator: false,
            status: "active".into(),
            ssh_host_key: None,
        },
        recover: false,
    })
}

fn wait_for_approval(
    inner: &mut Inner,
    endpoint_id: &str,
    hostname: String,
    invite_hash: String,
    doubt: Option<JoinDoubt>,
) -> Result<JoinDecision, &'static str> {
    inner.disk.pending.retain(|p| p.endpoint_id != endpoint_id);
    inner.disk.pending.push(PendingJoin {
        endpoint_id: endpoint_id.to_string(),
        hostname,
        invite_hash,
        doubt,
    });
    persist(inner).map_err(|_| "persist_failed")?;
    Ok(JoinDecision::Pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::addrplan::select_peer_cidr;
    use crate::direct::grants::{
        GENESIS_SCHEMA_VERSION, generate_coordinator_keypair, sign_genesis,
    };

    fn genesis() -> Genesis {
        genesis_of(Uuid::new_v4(), select_peer_cidr(&[], &[]).unwrap())
    }

    fn genesis_of(network_id: Uuid, cidr: AddressPlan) -> Genesis {
        let (sk, vk) = generate_coordinator_keypair();
        sign_genesis(
            &sk,
            Genesis {
                schema_version: GENESIS_SCHEMA_VERSION,
                network_id,
                network_name: "t".into(),
                coordinator_endpoint_id: "aa".repeat(32),
                coordinator_verifying_key: hex::encode(vk.to_bytes()),
                address_plan: cidr,
                created_at: Timestamp::now(),
                sig: String::new(),
            },
        )
        .unwrap()
    }

    fn tmp_auth() -> (tempfile::TempDir, DirectAuthority, Genesis) {
        tmp_auth_of(genesis())
    }

    fn tmp_auth_of(g: Genesis) -> (tempfile::TempDir, DirectAuthority, Genesis) {
        let dir = tempfile::tempdir().unwrap();
        let auth = load(&dir, &g);
        (dir, auth, g)
    }

    /// What a coordinator does as it starts.
    fn load(dir: &tempfile::TempDir, g: &Genesis) -> DirectAuthority {
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        DirectAuthority::load(&paths, g.network_id, g.clone(), "tt".into()).unwrap()
    }

    fn empty_snap() -> JoinSnapshot {
        JoinSnapshot::default()
    }

    async fn issue_now(
        auth: &DirectAuthority,
        reusable: bool,
        require_approval: bool,
    ) -> InviteCode {
        auth.issue_invite("c", reusable, require_approval, Span::new().hours(24))
            .await
            .unwrap()
    }

    fn members(members: &[&MembershipEntry]) -> JoinSnapshot {
        JoinSnapshot {
            members: members.iter().copied().cloned().collect(),
            ..empty_snap()
        }
    }

    /// Decides on a join, with the approval of a person if it needs one.
    async fn admit(
        auth: &DirectAuthority,
        endpoint_id: &str,
        invite: &InviteCode,
        snapshot: &JoinSnapshot,
    ) -> MembershipEntry {
        let ask = || auth.decide(endpoint_id, "h".into(), &invite.invite_secret, snapshot);
        let mut decision = ask().await;
        if matches!(decision, JoinDecision::Pending) {
            auth.approve(endpoint_id).await.unwrap();
            decision = ask().await;
        }
        let JoinDecision::Admit { entry, .. } = decision else {
            panic!("{endpoint_id}: {decision:?}");
        };
        entry
    }

    /// Two endpoints that an empty network would give the same address.
    fn colliding_endpoints(g: &Genesis) -> [String; 2] {
        let mut preferred = HashMap::new();
        for i in 0.. {
            let endpoint_id = format!("endpoint-{i}");
            let ip = allocate_peer_ip(
                &g.address_plan,
                &g.network_id,
                &endpoint_id,
                &HashSet::new(),
            );
            if let Some(other) = preferred.insert(ip.unwrap(), endpoint_id.clone()) {
                return [other, endpoint_id];
            }
        }
        unreachable!()
    }

    #[tokio::test]
    async fn everyone_on_a_reusable_invite_gets_another_address() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        let alice = admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
        auth.confirm("endpoint-a").await.unwrap();

        let bob = admit(&auth, "endpoint-b", &inv, &members(&[&alice])).await;

        assert_ne!(bob.ipv4, alice.ipv4);
    }

    #[tokio::test]
    async fn a_member_who_presents_a_reusable_invite_does_not_affect_the_next_address() {
        let (_d, auth, _) = tmp_auth();
        let own_invite = issue_now(&auth, false, false).await;
        let alice = admit(&auth, "endpoint-a", &own_invite, &empty_snap()).await;
        auth.confirm("endpoint-a").await.unwrap();
        let inv = issue_now(&auth, true, true).await;
        let again = admit(&auth, "endpoint-a", &inv, &members(&[&alice])).await;
        assert_eq!(again.ipv4, alice.ipv4);

        let bob = admit(&auth, "endpoint-b", &inv, &members(&[&alice])).await;

        assert_ne!(bob.ipv4, alice.ipv4);
    }

    #[tokio::test]
    async fn overlapping_joins_get_different_addresses() {
        let (dir, auth, g) = tmp_auth();
        let [first, second] = colliding_endpoints(&g);
        let third = colliding_with(&g, &first, &second);
        let mut invites = Vec::new();
        for _ in 0..3 {
            invites.push(issue_now(&auth, false, false).await);
        }

        // Neither is a member by the time the next one is decided on.
        let first = admit(&auth, &first, &invites[0], &empty_snap()).await;
        let second = admit(&auth, &second, &invites[1], &empty_snap()).await;
        assert_ne!(first.ipv4, second.ipv4);

        let restarted = load(&dir, &g);
        let third = admit(&restarted, &third, &invites[2], &empty_snap()).await;
        assert!(![first.ipv4, second.ipv4].contains(&third.ipv4));
    }

    /// Someone else whom an empty network would give the address of `first`.
    fn colliding_with(g: &Genesis, first: &str, second: &str) -> String {
        let preferred = |endpoint_id: &str| {
            let free = HashSet::new();
            allocate_peer_ip(&g.address_plan, &g.network_id, endpoint_id, &free).unwrap()
        };
        (0..)
            .map(|i| format!("other-{i}"))
            .find(|id| preferred(id) == preferred(first) && id != second)
            .unwrap()
    }

    #[tokio::test]
    async fn a_retry_gets_the_same_address_before_and_after_a_restart() {
        for reusable in [false, true] {
            let (dir, auth, g) = tmp_auth();
            let inv = issue_now(&auth, reusable, reusable).await;
            // It is never published: the coordinator stops before that.
            let first = admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
            let retry = admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
            assert_eq!(retry.ipv4, first.ipv4);

            let restarted = load(&dir, &g);
            let retry = admit(&restarted, "endpoint-a", &inv, &empty_snap()).await;
            assert_eq!(retry.ipv4, first.ipv4);
        }
    }

    #[tokio::test]
    async fn a_reserved_address_that_another_member_holds_is_not_given_out() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let reserved = admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
        let mut other = reserved.clone();
        other.endpoint_id = "endpoint-b".into();

        let retry = admit(&auth, "endpoint-a", &inv, &members(&[&other])).await;

        assert_ne!(retry.ipv4, other.ipv4);
        let again = admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
        assert_eq!(again.ipv4, retry.ipv4, "the new address was not reserved");
    }

    /// The smallest network has 14 addresses.
    #[tokio::test]
    async fn only_those_let_in_and_not_removed_use_up_addresses() {
        let smallest = AddressPlan {
            peer_cidr: "10.31.0.0/28".parse().unwrap(),
        };
        let (_d, auth, _) = tmp_auth_of(genesis_of(Uuid::new_v4(), smallest));
        let inv = issue_now(&auth, true, true).await;
        let secret = &inv.invite_secret;
        for i in 0..50 {
            let asked = auth
                .decide(&format!("stranger-{i}"), "h".into(), secret, &empty_snap())
                .await;
            assert!(matches!(asked, JoinDecision::Pending));
        }

        let mut given = HashSet::new();
        for i in 0..14 {
            let id = format!("endpoint-{i}");
            given.insert(admit(&auth, &id, &inv, &empty_snap()).await.ipv4);
        }
        assert_eq!(given.len(), 14);

        let full = auth.decide("late", "h".into(), secret, &empty_snap()).await;
        assert!(matches!(full, JoinDecision::Pending));
        auth.approve("late").await.unwrap();
        let full = auth.decide("late", "h".into(), secret, &empty_snap()).await;
        let expected = "pool_exhausted";
        assert!(
            matches!(full, JoinDecision::Denied { reason } if reason == expected),
            "{full:?}"
        );

        let removed = JoinSnapshot {
            revoked: HashSet::from(["endpoint-3".into()]),
            ..empty_snap()
        };
        assert!(given.contains(&admit(&auth, "late", &inv, &removed).await.ipv4));
    }

    /// Written by v0.10.5 itself, with a reusable invite that let alice in and
    /// remembers her address, dave let in by a one-time invite, bob approved
    /// and not back yet, carol waiting, and mallory denied.
    const SAVED_BY_V0_10_5: &str = include_str!("fixtures/authority-v0.10.5.json");

    #[tokio::test]
    async fn state_saved_by_v0_10_5_loads_and_gives_the_next_person_a_free_address() {
        const REUSABLE: &str = "b81b039fd772526416eb1842f5fee8ae827681d105dee5710f4d4adf01fa36b9";
        const ALICE: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
        const BOB: &str = "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1";
        const CAROL: &str = "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c";
        const DAVE: &str = "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1";
        const MALLORY: &str = "8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17";
        let network_id = "0f67356f-c91e-4c02-ba3d-10c8a23879b9".parse().unwrap();
        let plan = AddressPlan {
            peer_cidr: "10.31.0.0/24".parse().unwrap(),
        };
        let g = genesis_of(network_id, plan);
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        paths.ensure_network_dirs(network_id).unwrap();
        std::fs::write(paths.authority_file(network_id), SAVED_BY_V0_10_5).unwrap();
        let member = |endpoint_id: &str, ipv4: [u8; 4]| MembershipEntry {
            endpoint_id: endpoint_id.into(),
            hostname: "h".into(),
            ipv4: ipv4.into(),
            tags: vec![],
            joined_at: Timestamp::now(),
            coordinator: false,
            status: "active".into(),
            ssh_host_key: None,
        };
        let alice = member(ALICE, [10, 31, 0, 98]);
        let dave = member(DAVE, [10, 31, 0, 188]);
        let snapshot = members(&[&alice, &dave]);

        let auth = load(&dir, &g);

        let pending: Vec<String> = auth
            .pending()
            .await
            .into_iter()
            .map(|p| p.endpoint_id)
            .collect();
        assert_eq!(pending, [CAROL]);
        let denied = auth.decide(MALLORY, "h".into(), REUSABLE, &snapshot).await;
        assert!(matches!(
            denied,
            JoinDecision::Denied { reason: "rejected" }
        ));
        // Approved before the upgrade.
        let bob = auth.decide(BOB, "bob".into(), REUSABLE, &snapshot).await;
        let JoinDecision::Admit { entry: bob, .. } = bob else {
            panic!("{bob:?}");
        };
        assert!(![alice.ipv4, dave.ipv4].contains(&bob.ipv4));
    }

    #[tokio::test]
    async fn one_time_invite_auto_admits() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        assert_eq!(inv.admission, InviteAdmission::Immediate);
        let d = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d, JoinDecision::Admit { recover: false, .. }));
        assert!(auth.pending().await.is_empty());
    }

    #[tokio::test]
    async fn a_join_waits_while_the_coordinator_catches_up_and_keeps_its_invite() {
        let (dir, auth, g) = tmp_auth();
        let catching_up = JoinSnapshot {
            catching_up: true,
            ..empty_snap()
        };
        let ask = async |auth: &DirectAuthority, id: &str, invite: &InviteCode, snap| {
            auth.decide(id, "h".into(), &invite.invite_secret, snap)
                .await
        };
        let one_time = issue_now(&auth, false, false).await;
        let waits = ask(&auth, "endpoint-a", &one_time, &catching_up).await;
        assert!(matches!(waits, JoinDecision::CatchingUp), "{waits:?}");
        assert!(auth.pending().await.is_empty(), "nobody has to decide");
        assert!(auth.inner.lock().await.disk.reservations.is_empty());

        // Someone who needs a person is listed at once, and waits all the same.
        let reusable = issue_now(&auth, true, true).await;
        let listed = ask(&auth, "endpoint-b", &reusable, &catching_up).await;
        assert!(matches!(listed, JoinDecision::Pending));
        auth.approve("endpoint-b").await.unwrap();
        let waits = ask(&auth, "endpoint-b", &reusable, &catching_up).await;
        assert!(matches!(waits, JoinDecision::CatchingUp));

        // As does a member: its new record could replace a newer one.
        let member = MembershipEntry {
            endpoint_id: "endpoint-c".into(),
            ..admit(&auth, "endpoint-d", &reusable, &empty_snap()).await
        };
        let rejoins = JoinSnapshot {
            catching_up: true,
            ..members(&[&member])
        };
        let own_invite = issue_now(&auth, false, false).await;
        let waits = ask(&auth, "endpoint-c", &own_invite, &rejoins).await;
        assert!(matches!(waits, JoinDecision::CatchingUp));

        let (auth, caught_up) = (load(&dir, &g), empty_snap());
        let other = ask(&auth, "endpoint-e", &one_time, &caught_up).await;
        let expected = "invite_claimed";
        assert!(matches!(other, JoinDecision::Denied { reason } if reason == expected));
        for (id, invite) in [("endpoint-a", &one_time), ("endpoint-b", &reusable)] {
            let joined = ask(&auth, id, invite, &caught_up).await;
            assert!(matches!(joined, JoinDecision::Admit { .. }), "{joined:?}");
        }
    }

    #[tokio::test]
    async fn someone_removed_does_not_use_up_an_invite_while_the_coordinator_catches_up() {
        let (_d, auth, _) = tmp_auth();
        let invite = issue_now(&auth, false, false).await;
        let secret = &invite.invite_secret;
        let catching_up = JoinSnapshot {
            catching_up: true,
            ..empty_snap()
        };
        auth.decide("endpoint-a", "a".into(), secret, &catching_up)
            .await;
        let caught_up = JoinSnapshot {
            revoked: HashSet::from(["endpoint-a".into()]),
            ..empty_snap()
        };

        let joined = auth
            .decide("endpoint-b", "b".into(), secret, &caught_up)
            .await;

        assert!(matches!(joined, JoinDecision::Admit { .. }), "{joined:?}");
    }

    #[tokio::test]
    async fn only_invites_from_before_a_restore_need_approval() {
        let (dir, auth, g) = tmp_auth();
        let before = issue_now(&auth, false, false).await;
        auth.distrust_invites_before(Timestamp::now())
            .await
            .unwrap();
        let after = issue_now(&auth, false, false).await;

        let auth = load(&dir, &g);
        let asked = auth
            .decide(
                "endpoint-a",
                "a".into(),
                &before.invite_secret,
                &empty_snap(),
            )
            .await;
        assert!(matches!(asked, JoinDecision::Pending), "{asked:?}");
        let doubt = auth.pending().await[0].doubt;
        assert_eq!(doubt, Some(JoinDoubt::InviteFromBeforeRestore));
        auth.approve("endpoint-a").await.unwrap();
        for (id, invite) in [("endpoint-a", &before), ("endpoint-b", &after)] {
            let joined = auth
                .decide(id, "h".into(), &invite.invite_secret, &empty_snap())
                .await;
            assert!(matches!(joined, JoinDecision::Admit { .. }), "{joined:?}");
        }
    }

    #[tokio::test]
    async fn one_time_retry_same_endpoint_reuses_ip() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let d1 = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        let JoinDecision::Admit { entry, recover } = d1 else {
            panic!("{d1:?}");
        };
        assert!(!recover);
        auth.confirm("endpoint-a").await.unwrap();

        let snap = members(&[&entry]);
        let d2 = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &snap)
            .await;
        let JoinDecision::Admit {
            entry: e2,
            recover: r2,
        } = d2
        else {
            panic!("{d2:?}");
        };
        assert!(r2);
        assert_eq!(e2.ipv4, entry.ipv4);
    }

    #[tokio::test]
    async fn one_time_replay_other_endpoint_denied() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        admit(&auth, "endpoint-a", &inv, &empty_snap()).await;
        auth.confirm("endpoint-a").await.unwrap();
        let d = auth
            .decide("endpoint-b", "b".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(
            d,
            JoinDecision::Denied {
                reason: "invite_claimed"
            }
        ));
    }

    #[tokio::test]
    async fn concurrent_one_time_redemption_admits_once() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let snap = empty_snap();
        let a = auth.decide("endpoint-a", "a".into(), &inv.invite_secret, &snap);
        let b = auth.decide("endpoint-b", "b".into(), &inv.invite_secret, &snap);
        let (da, db) = tokio::join!(a, b);
        let admits = [&da, &db]
            .iter()
            .filter(|d| matches!(d, JoinDecision::Admit { .. }))
            .count();
        let claimed = [&da, &db]
            .iter()
            .filter(|d| {
                matches!(
                    d,
                    JoinDecision::Denied {
                        reason: "invite_claimed"
                    }
                )
            })
            .count();
        assert_eq!(admits, 1);
        assert_eq!(claimed, 1);
    }

    #[tokio::test]
    async fn lost_response_before_confirm_reuses_reserved_ip() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let JoinDecision::Admit { entry: e1, .. } = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await
        else {
            panic!("admit");
        };
        let d2 = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        let JoinDecision::Admit { entry: e2, .. } = d2 else {
            panic!("{d2:?}");
        };
        assert_eq!(e1.ipv4, e2.ipv4);
    }

    #[tokio::test]
    async fn approval_required_creates_pending() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, true).await;
        assert_eq!(inv.admission, InviteAdmission::ApprovalRequired);
        let d1 = auth
            .decide(
                "endpoint-a",
                "host".into(),
                &inv.invite_secret,
                &empty_snap(),
            )
            .await;
        assert!(matches!(d1, JoinDecision::Pending));
        let pending = auth.pending().await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].endpoint_id, "endpoint-a");
        auth.approve("endpoint-a").await.unwrap();
        let d2 = auth
            .decide(
                "endpoint-a",
                "host".into(),
                &inv.invite_secret,
                &empty_snap(),
            )
            .await;
        assert!(matches!(d2, JoinDecision::Admit { recover: false, .. }));
    }

    #[tokio::test]
    async fn accept_twice_fails() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, true).await;
        let _ = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        auth.approve("endpoint-a").await.unwrap();
        assert!(auth.approve("endpoint-a").await.is_err());
    }

    #[tokio::test]
    async fn pending_binds_one_time_invite() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, true).await;
        let _ = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        let d = auth
            .decide("endpoint-b", "b".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(
            d,
            JoinDecision::Denied {
                reason: "invite_claimed"
            }
        ));
    }

    #[tokio::test]
    async fn reusable_always_creates_pending() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        let d = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d, JoinDecision::Pending));
        let d2 = auth
            .decide("endpoint-b", "b".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d2, JoinDecision::Pending));
        assert_eq!(auth.pending().await.len(), 2);
    }

    #[tokio::test]
    async fn reusable_auto_admit_cannot_be_requested() {
        let (_d, auth, _) = tmp_auth();
        let err = auth
            .issue_invite("c", true, false, Span::new().hours(24))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("reusable invites always require approval")
        );
    }

    #[tokio::test]
    async fn reject_propagates_and_unbinds_one_time() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, true).await;
        let _ = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        auth.deny("endpoint-a").await.unwrap();
        let d = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d, JoinDecision::Denied { reason: "rejected" }));
        let d2 = auth
            .decide("endpoint-b", "b".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d2, JoinDecision::Pending));
    }

    #[tokio::test]
    async fn expired_and_revoked() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        {
            let mut g = auth.inner.lock().await;
            let hash = crate::direct::invite::invite_secret_hash(&inv.invite_secret);
            g.disk.invites.get_mut(&hash).unwrap().expires_at =
                Timestamp::now() - jiff::SignedDuration::from_hours(1);
            persist(&g).unwrap();
        }
        let d = auth
            .decide("e", "h".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(
            d,
            JoinDecision::Denied {
                reason: "invite_expired"
            }
        ));

        let inv2 = issue_now(&auth, true, true).await;
        auth.revoke_invite_secret(&inv2.invite_secret)
            .await
            .unwrap();
        let d = auth
            .decide("e", "h".into(), &inv2.invite_secret, &empty_snap())
            .await;
        assert!(matches!(
            d,
            JoinDecision::Denied {
                reason: "invite_revoked"
            }
        ));
    }

    #[tokio::test]
    async fn revoked_peer_cannot_rejoin() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let snap = JoinSnapshot {
            revoked: HashSet::from(["kicked-peer".into()]),
            ..empty_snap()
        };
        let d = auth
            .decide("kicked-peer", "h".into(), &inv.invite_secret, &snap)
            .await;
        assert!(matches!(d, JoinDecision::Denied { reason: "revoked" }));
    }

    /// Up to v0.10.5 a removal by part of an id deleted the revocations of
    /// those whose id it starts, and nothing else says that they were removed.
    #[tokio::test]
    async fn someone_who_may_have_been_removed_needs_approval_whatever_the_invite() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, false).await;
        let secret = &inv.invite_secret;
        let joined = auth
            .decide("endpoint-a", "a".into(), secret, &empty_snap())
            .await;
        let JoinDecision::Admit { entry, .. } = joined else {
            panic!("expected admit");
        };
        auth.confirm("endpoint-a").await.unwrap();
        let snap = JoinSnapshot {
            revoked: HashSet::from(["endpoint".into()]),
            ..empty_snap()
        };

        // An address is still reserved for them, and the invite is theirs.
        for _ in 0..2 {
            let again = auth.decide("endpoint-a", "a".into(), secret, &snap).await;
            assert!(matches!(again, JoinDecision::Pending), "{again:?}");
        }
        assert_eq!(auth.pending().await.len(), 1);
        let newcomer_invite = issue_now(&auth, false, false).await;
        let secret_b = &newcomer_invite.invite_secret;
        let newcomer = auth.decide("endpoint-b", "b".into(), secret_b, &snap).await;
        assert!(matches!(newcomer, JoinDecision::Pending), "{newcomer:?}");

        for (endpoint_id, secret) in [("endpoint-a", secret), ("endpoint-b", secret_b)] {
            auth.approve(endpoint_id).await.unwrap();
            let approved = auth.decide(endpoint_id, "h".into(), secret, &snap).await;
            assert!(matches!(approved, JoinDecision::Admit { .. }));
        }

        // Someone who is a member was not removed.
        let member = JoinSnapshot {
            members: vec![entry],
            ..snap.clone()
        };
        auth.confirm("endpoint-a").await.unwrap();
        let retry = auth.decide("endpoint-a", "a".into(), secret, &member).await;
        assert!(matches!(retry, JoinDecision::Admit { recover: true, .. }));
    }

    /// The network may not run by the time someone looks at the list.
    #[tokio::test]
    async fn someone_who_may_have_been_removed_stays_marked_after_a_restart() {
        let (dir, auth, g) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        let snap = JoinSnapshot {
            revoked: HashSet::from(["endpoint".into()]),
            ..empty_snap()
        };
        for id in ["endpoint-a", "newcomer"] {
            auth.decide(id, "h".into(), &inv.invite_secret, &snap).await;
        }

        let pending = load(&dir, &g).pending().await;

        let doubts: Vec<_> = pending.iter().map(|p| p.doubt).collect();
        assert_eq!(doubts, [Some(JoinDoubt::MayHaveBeenRemoved), None]);
    }

    /// Whoever waits chooses the hostname.
    #[tokio::test]
    async fn approve_takes_an_endpoint_id_for_nobodys_hostname() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        let alice = iroh::SecretKey::generate().public().to_string();
        auth.decide("mallory", alice.clone(), &inv.invite_secret, &empty_snap())
            .await;

        assert!(auth.approve(&alice).await.is_err());
        assert!(auth.approve("mallory").await.is_ok());
    }

    #[tokio::test]
    async fn approve_refuses_a_hostname_two_pending_peers_share() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, true, true).await;
        for endpoint in ["endpoint-a", "endpoint-b"] {
            let _ = auth
                .decide(endpoint, "build".into(), &inv.invite_secret, &empty_snap())
                .await;
        }
        assert!(auth.approve("build").await.is_err());
        assert!(auth.deny("build").await.is_err());
        assert_eq!(
            auth.approve("endpoint-b").await.unwrap().endpoint_id,
            "endpoint-b"
        );
        assert_eq!(
            auth.approve("build").await.unwrap().endpoint_id,
            "endpoint-a"
        );
    }

    #[tokio::test]
    async fn pending_waiter_completes_on_approve() {
        let (_d, auth, _) = tmp_auth();
        let inv = issue_now(&auth, false, true).await;
        let mut rx = auth.subscribe_admission("endpoint-a").await;
        let _ = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        auth.approve("endpoint-a").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), rx.changed())
            .await
            .expect("waiter notified")
            .unwrap();
        let d = auth
            .decide("endpoint-a", "a".into(), &inv.invite_secret, &empty_snap())
            .await;
        assert!(matches!(d, JoinDecision::Admit { .. }));
    }
}
