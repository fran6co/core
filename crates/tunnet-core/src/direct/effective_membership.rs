//! Effective membership of a Direct network, derived from its document.
//!
//! Every member can write any key, so an entry counts only if the coordinator
//! signed it for the endpoint named in its key. Anything else is rejected on
//! its own and never affects the other entries.

use std::cmp::Ordering;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

use ed25519_dalek::VerifyingKey;
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::grants::{
    EpochRecord, Genesis, Revocation, SignedMemberMetadata, SignedMemberRecord,
    validate_member_against_genesis, verify_epoch, verify_member_metadata, verify_member_record_at,
    verify_revocation,
};

pub(super) const EPOCH_KEY: &str = "meta/epoch";
pub(super) const REVOCATIONS_PREFIX: &str = "revocations/";
pub(super) const PEERS_PREFIX: &str = "peers/";

/// Document keys that membership is derived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryKey<'a> {
    Epoch,
    Revocation(&'a str),
    Record(&'a str),
    Metadata(&'a str),
}

impl<'a> EntryKey<'a> {
    pub(super) fn parse(key: &'a [u8]) -> Result<Self, EntryRejection> {
        let key = std::str::from_utf8(key).map_err(|_| EntryRejection::UnrecognizedKey)?;
        if key == EPOCH_KEY {
            return Ok(Self::Epoch);
        }
        if let Some(endpoint_id) = key.strip_prefix(REVOCATIONS_PREFIX) {
            return Ok(Self::Revocation(endpoint_id));
        }
        match key
            .strip_prefix(PEERS_PREFIX)
            .and_then(|rest| rest.split_once('/'))
        {
            Some((endpoint_id, "record")) => Ok(Self::Record(endpoint_id)),
            Some((endpoint_id, "metadata")) => Ok(Self::Metadata(endpoint_id)),
            _ => Err(EntryRejection::UnrecognizedKey),
        }
    }
}

/// Why one document entry was ignored. Never carries text from the entry.
#[derive(Debug, thiserror::Error)]
pub(super) enum EntryRejection {
    #[error("content has not arrived yet")]
    NotArrived,
    #[error("stored content cannot be read")]
    Unreadable,
    #[error("unrecognized key")]
    UnrecognizedKey,
    #[error("content is above the size limit")]
    Oversized,
    #[error("content does not parse")]
    Malformed,
    #[error("names another endpoint than its key")]
    NamesAnotherEndpoint,
    #[error("signed for another network")]
    AnotherNetwork,
    #[error("{0}")]
    Unverified(anyhow::Error),
    #[error("member is not active")]
    NotActive,
}

pub(super) fn parse_content<T: DeserializeOwned>(content: &[u8]) -> Result<T, EntryRejection> {
    serde_json::from_slice(content).map_err(|_| EntryRejection::Malformed)
}

/// What the node knew before this derivation. The records are signed, so they
/// face the same checks as one that was just read.
#[derive(Debug, Default)]
pub(super) struct HeldMembership {
    pub epoch: u64,
    pub revoked: HashSet<String>,
    pub records: HashMap<String, SignedMemberRecord>,
}

/// Folds document entries, in any order, into an [`EffectiveMembership`].
///
/// Holds only what the coordinator signed, so junk in the document does not
/// accumulate in memory.
pub(super) struct MembershipDerivation<'a> {
    genesis: &'a Genesis,
    coordinator: &'a VerifyingKey,
    now: Timestamp,
    held: HeldMembership,
    epoch: u64,
    /// The epoch that the document proves.
    published_epoch: u64,
    /// Above the network epoch only if a removal stopped half-way.
    highest_signed_epoch: u64,
    revoked: HashSet<String>,
    /// Highest sequence per endpoint and grant epoch. The network epoch, which
    /// decides which of them count, is known only once every entry is in.
    records: HashMap<String, BTreeMap<u64, SignedMemberRecord>>,
    /// Held records whose entry has no readable content. They count only for endpoints
    /// without a readable record that does.
    kept: HashMap<String, SignedMemberRecord>,
}

#[derive(Debug)]
pub(super) struct EffectiveMembership {
    pub epoch: u64,
    pub revoked: HashSet<String>,
    /// The members, each on its own address.
    pub records: HashMap<String, SignedMemberRecord>,
    pub left_out: HashMap<String, LeftOutMember>,
    /// The newest record of those genuinely admitted whom a removal left
    /// without one at the network epoch.
    pub left_behind: HashMap<String, SignedMemberRecord>,
    /// Endpoints with a genuine record that is below the network epoch.
    pub outdated: Vec<String>,
}

/// What the coordinator has yet to sign for its last removal to be complete.
#[derive(Debug)]
pub(super) struct UnfinishedRemoval {
    pub epoch: u64,
    pub epoch_is_published: bool,
    /// The newest record of everyone genuinely admitted who has none at `epoch`.
    pub left_behind: Vec<SignedMemberRecord>,
    /// Those who would be among them, but whose id starts with a revoked one.
    pub doubtful: Vec<String>,
}

/// Genuinely admitted, but on an address that another member keeps.
#[derive(Debug, Clone)]
pub(super) struct LeftOutMember {
    pub record: SignedMemberRecord,
    pub address_kept_by: String,
}

/// Whether an endpoint's id starts with a revoked one, without being revoked.
///
/// Up to v0.10.5 a removal by part of an id was signed as it was typed, and
/// filing it deleted the revocations of all whose id it starts.
pub(super) fn may_have_been_removed(revoked: &HashSet<String>, endpoint_id: &str) -> bool {
    !revoked.contains(endpoint_id) && revoked.iter().any(|id| endpoint_id.starts_with(id))
}

/// Orders members on one address: the first keeps it. Compares only what the
/// coordinator signed, so that every node keeps the same one.
fn address_precedence(a: &SignedMemberRecord, b: &SignedMemberRecord) -> Ordering {
    b.coordinator
        .cmp(&a.coordinator)
        .then_with(|| a.joined_at.cmp(&b.joined_at))
        .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
}

impl<'a> MembershipDerivation<'a> {
    pub(super) fn new(
        genesis: &'a Genesis,
        coordinator: &'a VerifyingKey,
        now: Timestamp,
        held: HeldMembership,
    ) -> Self {
        Self {
            genesis,
            coordinator,
            now,
            held,
            epoch: 0,
            published_epoch: 0,
            highest_signed_epoch: 0,
            revoked: HashSet::new(),
            records: HashMap::new(),
            kept: HashMap::new(),
        }
    }

    pub(super) fn add(
        &mut self,
        key: &[u8],
        content: Result<&[u8], EntryRejection>,
    ) -> Result<(), EntryRejection> {
        let key = EntryKey::parse(key)?;
        let content = match content {
            Ok(content) => content,
            Err(rejection) => {
                if matches!(
                    rejection,
                    EntryRejection::Unreadable | EntryRejection::NotArrived
                ) {
                    self.keep_held(key);
                }
                return Err(rejection);
            }
        };
        match key {
            EntryKey::Epoch => self.add_epoch(content),
            EntryKey::Revocation(endpoint_id) => self.add_revocation(endpoint_id, content),
            EntryKey::Record(endpoint_id) => self.add_record(endpoint_id, content),
            // Endpoint-signed, so it cannot affect who is a member.
            EntryKey::Metadata(_) => Ok(()),
        }
    }

    /// An entry without readable content may be genuine, so it must not undo
    /// what an earlier read established. It may also be junk, so it adds
    /// nothing else.
    fn keep_held(&mut self, key: EntryKey) {
        match key {
            EntryKey::Epoch => self.epoch = self.epoch.max(self.held.epoch),
            EntryKey::Revocation(endpoint_id) => {
                if let Some(revoked) = self.held.revoked.take(endpoint_id) {
                    self.revoked.insert(revoked);
                }
            }
            EntryKey::Record(endpoint_id) => {
                if !self.held.revoked.contains(endpoint_id)
                    && !self.revoked.contains(endpoint_id)
                    && let Some(record) = self.held.records.remove(endpoint_id)
                    && self.check_record(&record).is_ok()
                {
                    self.kept.insert(record.endpoint_id.clone(), record);
                }
            }
            EntryKey::Metadata(_) => {}
        }
    }

    fn add_epoch(&mut self, content: &[u8]) -> Result<(), EntryRejection> {
        let epoch: EpochRecord = parse_content(content)?;
        verify_epoch(self.coordinator, &epoch).map_err(EntryRejection::Unverified)?;
        self.epoch = self.epoch.max(epoch.network_epoch);
        self.published_epoch = self.published_epoch.max(epoch.network_epoch);
        Ok(())
    }

    fn add_revocation(&mut self, endpoint_id: &str, content: &[u8]) -> Result<(), EntryRejection> {
        let revocation: Revocation = parse_content(content)?;
        if revocation.endpoint_id != endpoint_id {
            return Err(EntryRejection::NamesAnotherEndpoint);
        }
        verify_revocation(self.coordinator, &revocation).map_err(EntryRejection::Unverified)?;
        self.highest_signed_epoch = self.highest_signed_epoch.max(revocation.network_epoch);
        self.revoked.insert(revocation.endpoint_id);
        Ok(())
    }

    /// Counts these as revoked without a revocation to read. For the coordinator,
    /// about the ones it filed itself: anyone else can be lied to about them.
    pub(super) fn add_filed_revocations(&mut self, endpoint_ids: HashSet<String>) {
        self.revoked.extend(endpoint_ids);
    }

    fn add_record(&mut self, endpoint_id: &str, content: &[u8]) -> Result<(), EntryRejection> {
        let record: SignedMemberRecord = parse_content(content)?;
        if record.endpoint_id != endpoint_id {
            return Err(EntryRejection::NamesAnotherEndpoint);
        }
        self.check_record(&record)?;
        let by_epoch = self.records.entry(record.endpoint_id.clone()).or_default();
        let epoch = record.grant.network_epoch;
        self.highest_signed_epoch = self.highest_signed_epoch.max(epoch);
        if by_epoch
            .get(&epoch)
            .is_none_or(|current| record.sequence > current.sequence)
        {
            by_epoch.insert(epoch, record);
        }
        Ok(())
    }

    /// Every check but the epoch, which waits for [`Self::finish`].
    fn check_record(&self, record: &SignedMemberRecord) -> Result<(), EntryRejection> {
        verify_member_record_at(self.coordinator, record, 0, self.now)
            .map_err(EntryRejection::Unverified)?;
        validate_member_against_genesis(self.genesis, record)
            .map_err(EntryRejection::Unverified)?;
        if record.status == "kicked" {
            return Err(EntryRejection::NotActive);
        }
        Ok(())
    }

    /// Call once every entry is in. A revocation wins whatever its epoch, and
    /// expects no record at the new one.
    pub(super) fn unfinished_removal(&self) -> UnfinishedRemoval {
        let epoch = self.epoch.max(self.highest_signed_epoch);
        let mut left_behind = Vec::new();
        let mut doubtful = Vec::new();
        for (endpoint_id, by_epoch) in &self.records {
            let Some((&newest, record)) = by_epoch.last_key_value() else {
                continue;
            };
            if newest >= epoch || self.revoked.contains(endpoint_id) {
                continue;
            }
            if may_have_been_removed(&self.revoked, endpoint_id) {
                doubtful.push(endpoint_id.clone());
            } else {
                left_behind.push(record.clone());
            }
        }
        UnfinishedRemoval {
            epoch,
            epoch_is_published: self.published_epoch == epoch,
            left_behind,
            doubtful,
        }
    }

    pub(super) fn finish(self) -> EffectiveMembership {
        let mut records = HashMap::new();
        let mut left_behind = HashMap::new();
        let mut outdated = Vec::new();
        for (endpoint_id, mut by_epoch) in self.records {
            if self.revoked.contains(&endpoint_id) {
                continue;
            }
            let current = by_epoch.split_off(&self.epoch);
            if !by_epoch.is_empty() {
                outdated.push(endpoint_id.clone());
            }
            let newest = current
                .into_values()
                .max_by_key(|record| (record.sequence, record.grant.network_epoch));
            if let Some(record) = newest {
                records.insert(endpoint_id, record);
            } else if let Some((_, record)) = by_epoch.pop_last() {
                left_behind.insert(endpoint_id, record);
            }
        }
        for (endpoint_id, record) in self.kept {
            if self.revoked.contains(&endpoint_id) {
                continue;
            }
            if record.grant.network_epoch >= self.epoch {
                left_behind.remove(&endpoint_id);
                records.entry(endpoint_id).or_insert(record);
            } else if !records.contains_key(&endpoint_id) {
                left_behind.entry(endpoint_id).or_insert(record);
            }
        }
        // Only now: a held record keeps its address as if it had been read,
        // and one that no longer counts keeps none.
        let (records, left_out) = resolve_address_clashes(records);
        EffectiveMembership {
            epoch: self.epoch,
            revoked: self.revoked,
            records,
            left_out,
            left_behind,
            outdated,
        }
    }
}

fn resolve_address_clashes(
    records: HashMap<String, SignedMemberRecord>,
) -> (
    HashMap<String, SignedMemberRecord>,
    HashMap<String, LeftOutMember>,
) {
    let mut by_precedence: Vec<SignedMemberRecord> = records.into_values().collect();
    by_precedence.sort_unstable_by(address_precedence);
    let mut holders: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut members = HashMap::new();
    let mut left_out = HashMap::new();
    for record in by_precedence {
        let endpoint_id = record.endpoint_id.clone();
        match holders.entry(record.ipv4) {
            Entry::Vacant(address) => {
                address.insert(endpoint_id.clone());
                members.insert(endpoint_id, record);
            }
            Entry::Occupied(holder) => {
                let address_kept_by = holder.get().clone();
                left_out.insert(
                    endpoint_id,
                    LeftOutMember {
                        record,
                        address_kept_by,
                    },
                );
            }
        }
    }
    (members, left_out)
}

/// Endpoint-signed metadata filed under `endpoint_id`.
pub(super) fn verify_metadata_entry(
    network_id: Uuid,
    endpoint_id: &str,
    content: &[u8],
) -> Result<SignedMemberMetadata, EntryRejection> {
    let metadata: SignedMemberMetadata = parse_content(content)?;
    if metadata.network_id != network_id {
        return Err(EntryRejection::AnotherNetwork);
    }
    if metadata.endpoint_id != endpoint_id {
        return Err(EntryRejection::NamesAnotherEndpoint);
    }
    verify_member_metadata(&metadata).map_err(EntryRejection::Unverified)?;
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    use super::*;
    use crate::direct::addrplan::AddressPlan;
    use crate::direct::grants::{
        GENESIS_SCHEMA_VERSION, MEMBER_METADATA_SCHEMA_VERSION, MEMBER_SCHEMA_VERSION, MemberRole,
        NetworkGrant, generate_coordinator_keypair, sign_epoch, sign_genesis, sign_grant,
        sign_member_metadata, sign_member_record, sign_revocation,
    };

    const COORDINATOR: &str = "coordinator";
    const ALICE: &str = "alice";
    const BOB: &str = "bob";
    const REMOVED: &str = "removed";
    const OUTSIDER: &str = "outsider";
    const EPOCH: u64 = 1;

    type Entry = (Vec<u8>, Vec<u8>);
    type ReadEntry<'a> = (&'a Vec<u8>, Result<&'a [u8], EntryRejection>);

    struct Network {
        sk: SigningKey,
        vk: VerifyingKey,
        genesis: Genesis,
        now: Timestamp,
    }

    /// The signed fields a hostile entry may get wrong.
    struct RecordSpec {
        endpoint_id: &'static str,
        grant_endpoint_id: &'static str,
        network_id: Uuid,
        ipv4: Ipv4Addr,
        epoch: u64,
        sequence: u64,
        joined_at: Timestamp,
        expires_at: Timestamp,
        status: &'static str,
    }

    impl Network {
        fn new() -> Self {
            let (sk, vk) = generate_coordinator_keypair();
            let now = Timestamp::now();
            let genesis = sign_genesis(
                &sk,
                Genesis {
                    schema_version: GENESIS_SCHEMA_VERSION,
                    network_id: Uuid::new_v4(),
                    network_name: "home".into(),
                    coordinator_endpoint_id: COORDINATOR.into(),
                    coordinator_verifying_key: hex::encode(vk.to_bytes()),
                    address_plan: AddressPlan {
                        peer_cidr: "10.31.0.0/24".parse().unwrap(),
                    },
                    created_at: now,
                    sig: String::new(),
                },
            )
            .unwrap();
            Self {
                sk,
                vk,
                genesis,
                now,
            }
        }

        fn spec(&self, endpoint_id: &'static str, host: u8) -> RecordSpec {
            RecordSpec {
                endpoint_id,
                grant_endpoint_id: endpoint_id,
                network_id: self.genesis.network_id,
                ipv4: Ipv4Addr::new(10, 31, 0, host),
                epoch: EPOCH,
                sequence: 5,
                joined_at: self.now,
                expires_at: self.now + SignedDuration::from_hours(1),
                status: "active",
            }
        }

        /// Everything about this network is right except what `spec` says.
        fn outsider(&self, change: impl FnOnce(&mut RecordSpec)) -> Vec<u8> {
            let mut spec = self.spec(OUTSIDER, 9);
            change(&mut spec);
            self.record(&self.sk, spec)
        }

        fn record(&self, sk: &SigningKey, spec: RecordSpec) -> Vec<u8> {
            let coordinator = spec.endpoint_id == COORDINATOR;
            let grant = sign_grant(
                sk,
                NetworkGrant {
                    network_id: spec.network_id,
                    endpoint_id: spec.grant_endpoint_id.into(),
                    role: if coordinator {
                        MemberRole::Coordinator
                    } else {
                        MemberRole::Member
                    },
                    network_epoch: spec.epoch,
                    issued_at: self.now - SignedDuration::from_hours(1),
                    expires_at: spec.expires_at,
                    content_key: String::new(),
                    sig: String::new(),
                },
            )
            .unwrap();
            let record = SignedMemberRecord {
                schema_version: MEMBER_SCHEMA_VERSION,
                network_id: spec.network_id,
                endpoint_id: spec.endpoint_id.into(),
                hostname: spec.endpoint_id.into(),
                ipv4: spec.ipv4,
                tags: vec![],
                status: spec.status.into(),
                sequence: spec.sequence,
                joined_at: spec.joined_at,
                grant,
                endpoint_sig: String::new(),
                coordinator,
            };
            serde_json::to_vec(&sign_member_record(sk, record).unwrap()).unwrap()
        }

        fn revocation(&self, sk: &SigningKey, endpoint_id: &str) -> Vec<u8> {
            let revocation = Revocation {
                endpoint_id: endpoint_id.into(),
                network_epoch: EPOCH,
                reason: "kicked".into(),
                sig: String::new(),
            };
            serde_json::to_vec(&sign_revocation(sk, revocation).unwrap()).unwrap()
        }

        fn epoch(&self, sk: &SigningKey, network_epoch: u64) -> Vec<u8> {
            let epoch = EpochRecord {
                network_epoch,
                sig: String::new(),
            };
            serde_json::to_vec(&sign_epoch(sk, epoch).unwrap()).unwrap()
        }

        /// Three members, and one removed whose old record is still there.
        fn valid_entries(&self) -> Vec<Entry> {
            let mut removed = self.spec(REMOVED, 4);
            removed.epoch = 0;
            vec![
                (EPOCH_KEY.into(), self.epoch(&self.sk, EPOCH)),
                (revocation_of(REMOVED), self.revocation(&self.sk, REMOVED)),
                (record_of(REMOVED), self.record(&self.sk, removed)),
                (
                    record_of(COORDINATOR),
                    self.record(&self.sk, self.spec(COORDINATOR, 1)),
                ),
                (record_of(ALICE), self.record(&self.sk, self.spec(ALICE, 2))),
                (record_of(BOB), self.record(&self.sk, self.spec(BOB, 3))),
            ]
        }

        fn derive<'e>(
            &self,
            entries: impl IntoIterator<Item = &'e Entry>,
        ) -> (EffectiveMembership, usize) {
            let mut derivation = MembershipDerivation::new(
                &self.genesis,
                &self.vk,
                self.now,
                HeldMembership::default(),
            );
            let rejected = entries
                .into_iter()
                .filter(|(key, content)| derivation.add(key, Ok(content)).is_err())
                .count();
            (derivation.finish(), rejected)
        }

        fn held(&self, epoch: u64, revoked: &[&str], records: Vec<RecordSpec>) -> HeldMembership {
            HeldMembership {
                epoch,
                revoked: revoked.iter().map(ToString::to_string).collect(),
                records: records
                    .into_iter()
                    .map(|spec| {
                        let record = serde_json::from_slice(&self.record(&self.sk, spec)).unwrap();
                        let record: SignedMemberRecord = record;
                        (record.endpoint_id.clone(), record)
                    })
                    .collect(),
            }
        }

        /// Derives with the content of the `missing` keys not arrived or
        /// unreadable, met before and after the readable entries, which must
        /// all give the same result.
        fn derive_holding(
            &self,
            held: impl Fn() -> HeldMembership,
            entries: &[Entry],
            missing: &[Vec<u8>],
        ) -> EffectiveMembership {
            let unreadable = || {
                missing
                    .iter()
                    .map(|key| (key, Err(EntryRejection::Unreadable)))
            };
            let not_arrived = || {
                missing
                    .iter()
                    .map(|key| (key, Err(EntryRejection::NotArrived)))
            };
            let readable = || entries.iter().map(|(key, content)| (key, Ok(&content[..])));
            let fold = |entries: Vec<ReadEntry<'_>>| {
                let mut derivation =
                    MembershipDerivation::new(&self.genesis, &self.vk, self.now, held());
                for (key, content) in entries {
                    let missing = content.is_err();
                    assert_eq!(derivation.add(key, content).is_err(), missing);
                }
                derivation.finish()
            };
            let last = fold(readable().chain(unreadable()).collect());
            for (case, order) in [
                ("unreadable first", unreadable().chain(readable()).collect()),
                (
                    "not arrived first",
                    not_arrived().chain(readable()).collect(),
                ),
                (
                    "not arrived last",
                    readable().chain(not_arrived()).collect(),
                ),
            ] {
                assert_same(&fold(order), &last, case);
            }
            last
        }
    }

    fn members(membership: &EffectiveMembership) -> Vec<&str> {
        let mut members: Vec<&str> = membership.records.keys().map(String::as_str).collect();
        members.sort_unstable();
        members
    }

    fn without(entries: Vec<Entry>, key: &[u8]) -> Vec<Entry> {
        entries.into_iter().filter(|(k, _)| k != key).collect()
    }

    fn record_of(endpoint_id: &str) -> Vec<u8> {
        format!("peers/{endpoint_id}/record").into()
    }

    fn revocation_of(endpoint_id: &str) -> Vec<u8> {
        format!("revocations/{endpoint_id}").into()
    }

    fn assert_same(actual: &EffectiveMembership, expected: &EffectiveMembership, case: &str) {
        let records = |membership: &EffectiveMembership| -> BTreeMap<String, serde_json::Value> {
            membership
                .records
                .iter()
                .map(|(id, record)| (id.clone(), serde_json::to_value(record).unwrap()))
                .collect()
        };
        assert_eq!(actual.epoch, expected.epoch, "{case}");
        assert_eq!(actual.revoked, expected.revoked, "{case}");
        assert_eq!(records(actual), records(expected), "{case}");
    }

    fn hostile_entries(net: &Network) -> Vec<(&'static str, Entry)> {
        let (other_sk, _) = generate_coordinator_keypair();
        let removal = net.revocation(&net.sk, REMOVED);
        let alice = net.record(&net.sk, net.spec(ALICE, 2));
        // Outranks every other record, so it would win wherever it counted.
        let mut bob_newer = net.spec(BOB, 3);
        bob_newer.sequence = 99;
        let bob_newer = net.record(&net.sk, bob_newer);
        let mut alice_stale = net.spec(ALICE, 7);
        (alice_stale.epoch, alice_stale.sequence) = (0, 99);
        let genuine = net.outsider(|_| {});
        let truncated = |content: &[u8]| content[..content.len() / 2].to_vec();

        vec![
            (
                "revocation under a member's key",
                (revocation_of(ALICE), removal.clone()),
            ),
            (
                "revocation under the coordinator's key",
                (revocation_of(COORDINATOR), removal.clone()),
            ),
            (
                "record under another member's key",
                (record_of(ALICE), bob_newer.clone()),
            ),
            (
                "record under the coordinator's key",
                (record_of(COORDINATOR), bob_newer),
            ),
            (
                "record under an outsider's key",
                (record_of(OUTSIDER), alice.clone()),
            ),
            (
                "record under a removed member's key",
                (record_of(REMOVED), alice),
            ),
            (
                "record of another network",
                (
                    record_of(OUTSIDER),
                    net.outsider(|spec| spec.network_id = Uuid::new_v4()),
                ),
            ),
            (
                "record signed by someone else",
                (
                    record_of(OUTSIDER),
                    net.record(&other_sk, net.spec(OUTSIDER, 9)),
                ),
            ),
            (
                "revocation signed by someone else",
                (revocation_of(ALICE), net.revocation(&other_sk, ALICE)),
            ),
            (
                "epoch signed by someone else",
                (EPOCH_KEY.into(), net.epoch(&other_sk, 99)),
            ),
            (
                "grant of another endpoint",
                (
                    record_of(OUTSIDER),
                    net.outsider(|spec| spec.grant_endpoint_id = ALICE),
                ),
            ),
            (
                "record below the network epoch",
                (record_of(OUTSIDER), net.outsider(|spec| spec.epoch = 0)),
            ),
            (
                "record below the network epoch with a higher sequence",
                (record_of(ALICE), net.record(&net.sk, alice_stale)),
            ),
            (
                "expired grant",
                (
                    record_of(OUTSIDER),
                    net.outsider(|spec| spec.expires_at = net.now),
                ),
            ),
            (
                "address outside the plan",
                (
                    record_of(OUTSIDER),
                    net.outsider(|spec| spec.ipv4 = Ipv4Addr::new(192, 168, 1, 5)),
                ),
            ),
            (
                "inactive member",
                (
                    record_of(OUTSIDER),
                    net.outsider(|spec| spec.status = "kicked"),
                ),
            ),
            (
                "invalid UTF-8 in a revocation key",
                (b"revocations/\xff".to_vec(), removal.clone()),
            ),
            (
                "invalid UTF-8 in a record key",
                (b"peers/\xff/record".to_vec(), genuine.clone()),
            ),
            (
                "unknown field of a peer",
                (b"peers/outsider/other".to_vec(), genuine.clone()),
            ),
            ("empty revocation", (revocation_of(ALICE), vec![])),
            ("empty record", (record_of(ALICE), vec![])),
            ("empty epoch", (EPOCH_KEY.into(), vec![])),
            (
                "truncated revocation",
                (revocation_of(ALICE), truncated(&removal)),
            ),
            (
                "truncated record",
                (record_of(OUTSIDER), truncated(&genuine)),
            ),
            (
                "truncated epoch",
                (EPOCH_KEY.into(), truncated(&net.epoch(&net.sk, 99))),
            ),
        ]
    }

    #[test]
    fn hostile_entries_never_change_the_membership() {
        let net = Network::new();
        let valid = net.valid_entries();
        let (expected, rejected) = net.derive(&valid);
        assert_eq!(rejected, 0);
        assert_eq!(expected.epoch, EPOCH);
        assert_eq!(expected.revoked, HashSet::from([REMOVED.to_string()]));
        let members: HashSet<&str> = expected.records.keys().map(String::as_str).collect();
        assert_eq!(members, HashSet::from([COORDINATOR, ALICE, BOB]));

        let hostile = hostile_entries(&net);
        for (case, entry) in &hostile {
            let (before, skipped) = net.derive(std::iter::once(entry).chain(&valid));
            assert_same(&before, &expected, case);
            assert_eq!(skipped + before.outdated.len(), 1, "{case} is not reported");
            let (after, _) = net.derive(valid.iter().chain([entry]));
            assert_same(&after, &expected, case);
        }
        let all = hostile.iter().map(|(_, entry)| entry);
        let (membership, _) = net.derive(all.chain(&valid));
        assert_same(&membership, &expected, "all hostile entries together");
    }

    /// The hostile outsider records differ from this one only in the field under test.
    #[test]
    fn the_outsider_record_would_count_if_nothing_were_wrong() {
        let net = Network::new();
        let mut entries = net.valid_entries();
        entries.push((record_of(OUTSIDER), net.outsider(|_| {})));
        let (membership, _) = net.derive(&entries);
        assert!(membership.records.contains_key(OUTSIDER));
    }

    #[test]
    fn a_copied_record_does_not_stand_in_for_a_missing_one() {
        let net = Network::new();
        let alice = net.record(&net.sk, net.spec(ALICE, 2));
        let (membership, _) =
            net.derive(&[(record_of(ALICE), alice.clone()), (record_of(BOB), alice)]);
        let members: Vec<&String> = membership.records.keys().collect();
        assert_eq!(members, [ALICE]);
    }

    #[test]
    fn a_reissued_record_wins_whatever_the_order() {
        let net = Network::new();
        let mut entries = net.valid_entries();
        let mut old = net.spec(ALICE, 2);
        (old.epoch, old.sequence) = (0, 4);
        entries.push((record_of(ALICE), net.record(&net.sk, old)));
        for _ in 0..2 {
            entries.reverse();
            let (membership, _) = net.derive(&entries);
            assert_eq!(membership.records[ALICE].sequence, 5);
            assert_eq!(membership.outdated, [ALICE]);
        }
    }

    #[test]
    fn metadata_counts_only_for_the_endpoint_that_signed_it() {
        let network_id = Uuid::new_v4();
        let sk = SigningKey::from_bytes(&[7; 32]);
        let endpoint_id = hex::encode(sk.verifying_key().to_bytes());
        let metadata = SignedMemberMetadata {
            schema_version: MEMBER_METADATA_SCHEMA_VERSION,
            network_id,
            endpoint_id: endpoint_id.clone(),
            ssh_host_key: "ssh-ed25519 AAAA".into(),
            sequence: 1,
            sig: String::new(),
        };
        let content = serde_json::to_vec(&sign_member_metadata(&sk, metadata).unwrap()).unwrap();
        assert!(verify_metadata_entry(network_id, &endpoint_id, &content).is_ok());
        assert!(verify_metadata_entry(network_id, ALICE, &content).is_err());
        assert!(verify_metadata_entry(Uuid::new_v4(), &endpoint_id, &content).is_err());
        assert!(verify_metadata_entry(network_id, &endpoint_id, &[]).is_err());
    }

    #[test]
    fn an_unreadable_revocation_keeps_a_held_one_over_a_readable_record() {
        let net = Network::new();
        let membership = net.derive_holding(
            || net.held(EPOCH, &[BOB, REMOVED], vec![net.spec(BOB, 3)]),
            &net.valid_entries(),
            &[revocation_of(BOB)],
        );
        assert_eq!(members(&membership), [ALICE, COORDINATOR]);
        assert!(membership.revoked.contains(BOB));
    }

    #[test]
    fn an_unreadable_record_keeps_a_held_member() {
        let net = Network::new();
        let held = || net.held(EPOCH, &[], vec![net.spec(ALICE, 2)]);
        let gone = without(net.valid_entries(), &record_of(ALICE));
        let membership = net.derive_holding(held, &gone, &[record_of(ALICE)]);
        assert_eq!(members(&membership), [ALICE, BOB, COORDINATOR]);

        // Anyone can post her old record again; it does not count as readable.
        let mut replayed = gone.clone();
        let mut old = net.spec(ALICE, 7);
        old.epoch = 0;
        replayed.push((record_of(ALICE), net.record(&net.sk, old)));
        let membership = net.derive_holding(held, &replayed, &[record_of(ALICE)]);
        assert_eq!(membership.records[ALICE].ipv4, Ipv4Addr::new(10, 31, 0, 2));

        // Being held is not enough without an entry that may have said so.
        let membership = net.derive_holding(held, &gone, &[]);
        assert_eq!(members(&membership), [BOB, COORDINATOR]);
    }

    #[test]
    fn an_unreadable_record_keeps_no_one_the_coordinator_dropped() {
        let net = Network::new();
        let valid = without(net.valid_entries(), &record_of(ALICE));
        let mut revoked = valid.clone();
        revoked.push((revocation_of(ALICE), net.revocation(&net.sk, ALICE)));
        let mut outdated = net.spec(ALICE, 2);
        outdated.epoch = 0;
        let outdated = net.record(&net.sk, outdated);
        let held_outdated = || {
            let mut held = net.held(EPOCH, &[], vec![]);
            let record = serde_json::from_slice(&outdated).unwrap();
            held.records.insert(ALICE.into(), record);
            held
        };
        let held_expired = || {
            let mut expired = net.spec(ALICE, 2);
            expired.expires_at = net.now;
            net.held(EPOCH, &[], vec![expired])
        };
        let held = || net.held(EPOCH, &[], vec![net.spec(ALICE, 2)]);
        let held_revoked = || net.held(EPOCH, &[ALICE], vec![net.spec(ALICE, 2)]);
        let record = [record_of(ALICE)];
        let both = [record_of(ALICE), revocation_of(ALICE)];

        for (case, membership) in [
            (
                "readable revocation",
                net.derive_holding(held, &revoked, &record),
            ),
            (
                "held record below the epoch",
                net.derive_holding(held_outdated, &valid, &record),
            ),
            (
                "held record that expired",
                net.derive_holding(held_expired, &valid, &record),
            ),
            (
                "held revocation",
                net.derive_holding(held_revoked, &valid, &record),
            ),
            (
                "held revocation, both unreadable",
                net.derive_holding(held_revoked, &valid, &both),
            ),
        ] {
            assert_eq!(members(&membership), [BOB, COORDINATOR], "{case}");
        }
    }

    #[test]
    fn an_unreadable_entry_never_overrides_a_readable_one_or_adds_anyone() {
        let net = Network::new();
        let valid = net.valid_entries();
        let (expected, _) = net.derive(&valid);
        let held = || {
            let mut other_address = net.spec(ALICE, 7);
            other_address.sequence = 99;
            net.held(EPOCH, &[REMOVED], vec![other_address, net.spec(BOB, 3)])
        };
        for key in [
            record_of(ALICE),
            record_of(OUTSIDER),
            record_of(REMOVED),
            revocation_of(ALICE),
            revocation_of(OUTSIDER),
            EPOCH_KEY.into(),
            b"revocations/\xff".to_vec(),
        ] {
            let case = key.escape_ascii().to_string();
            let membership = net.derive_holding(held, &valid, &[key]);
            assert_same(&membership, &expected, &case);
        }
    }

    #[test]
    fn oversized_content_is_never_genuine_so_nothing_is_kept_for_it() {
        let net = Network::new();
        let held = net.held(EPOCH, &[], vec![net.spec(ALICE, 2)]);
        let mut derivation = MembershipDerivation::new(&net.genesis, &net.vk, net.now, held);
        let key = record_of(ALICE);
        assert!(
            derivation
                .add(&key, Err(EntryRejection::Oversized))
                .is_err()
        );
        assert!(derivation.finish().records.is_empty());
    }

    #[test]
    fn the_known_epoch_is_a_floor_only_while_an_epoch_entry_is_unreadable() {
        let net = Network::new();
        let valid = net.valid_entries();
        let held = || net.held(EPOCH + 1, &[], vec![net.spec(ALICE, 2)]);

        let damaged = net.derive_holding(held, &valid, &[EPOCH_KEY.into()]);
        assert_eq!(damaged.epoch, EPOCH + 1);
        assert_eq!(members(&damaged), Vec::<&str>::new());

        // A removal interrupted before it published its epoch leaves this.
        let interrupted = net.derive_holding(held, &valid, &[]);
        assert_eq!(interrupted.epoch, EPOCH);
        assert_eq!(members(&interrupted), [ALICE, BOB, COORDINATOR]);

        let mut newer = valid.clone();
        newer.push((EPOCH_KEY.into(), net.epoch(&net.sk, EPOCH + 2)));
        let newer = net.derive_holding(held, &newer, &[EPOCH_KEY.into()]);
        assert_eq!(newer.epoch, EPOCH + 2);
    }

    fn left_behind(unfinished: &UnfinishedRemoval) -> Vec<(&str, u64)> {
        let mut left_behind: Vec<(&str, u64)> = unfinished
            .left_behind
            .iter()
            .map(|record| (record.endpoint_id.as_str(), record.sequence))
            .collect();
        left_behind.sort_unstable();
        left_behind
    }

    #[test]
    fn those_left_behind_are_admitted_and_have_no_record_at_the_last_epoch() {
        let net = Network::new();
        let unfinished = |entries: &[Entry]| {
            let mut derivation = MembershipDerivation::new(
                &net.genesis,
                &net.vk,
                net.now,
                HeldMembership::default(),
            );
            for (key, content) in entries {
                let _ = derivation.add(key, Ok(content));
            }
            derivation.unfinished_removal()
        };
        // REMOVED has an old record there too.
        let valid = net.valid_entries();
        let complete = unfinished(&valid);
        assert_eq!(left_behind(&complete), []);
        assert!(complete.epoch_is_published);

        // The highest epoch decides which record is the newest.
        let at = |epoch, sequence| {
            let mut spec = net.spec(OUTSIDER, 9);
            (spec.epoch, spec.sequence) = (epoch, sequence);
            (record_of(OUTSIDER), net.record(&net.sk, spec))
        };
        let mut entries = valid.clone();
        entries.extend([at(1, 3), at(0, 99), at(1, 7), at(1, 5)]);
        entries.push((EPOCH_KEY.into(), net.epoch(&net.sk, 2)));
        let behind = unfinished(&entries);
        assert_eq!(behind.epoch, 2);
        assert_eq!(
            left_behind(&behind),
            [(ALICE, 5), (BOB, 5), (COORDINATOR, 5), (OUTSIDER, 7)]
        );

        let mut expired = net.spec(OUTSIDER, 9);
        (expired.epoch, expired.expires_at) = (0, net.now);
        let mut entries = valid.clone();
        entries.push((record_of(OUTSIDER), net.record(&net.sk, expired)));
        assert_eq!(left_behind(&unfinished(&entries)), []);
    }

    #[test]
    fn a_removal_that_never_published_its_epoch_is_unfinished() {
        let net = Network::new();
        let unfinished = |entry: Entry| {
            let held = net.held(EPOCH, &[], vec![]);
            let mut derivation = MembershipDerivation::new(&net.genesis, &net.vk, net.now, held);
            for (key, content) in net.valid_entries().iter().chain([&entry]) {
                derivation.add(key, Ok(content)).unwrap();
            }
            derivation.unfinished_removal()
        };
        let mut revocation = Revocation {
            endpoint_id: BOB.into(),
            network_epoch: EPOCH + 1,
            reason: "kicked".into(),
            sig: String::new(),
        };
        revocation = sign_revocation(&net.sk, revocation).unwrap();
        let revocation = serde_json::to_vec(&revocation).unwrap();
        let revoked_only = unfinished((revocation_of(BOB), revocation));
        assert_eq!(revoked_only.epoch, EPOCH + 1);
        assert!(!revoked_only.epoch_is_published);
        assert_eq!(left_behind(&revoked_only), [(ALICE, 5), (COORDINATOR, 5)]);

        let mut reissued = net.spec(COORDINATOR, 1);
        (reissued.epoch, reissued.sequence) = (EPOCH + 1, 6);
        let reissued = unfinished((record_of(COORDINATOR), net.record(&net.sk, reissued)));
        assert_eq!(reissued.epoch, EPOCH + 1);
        assert!(!reissued.epoch_is_published);
        assert_eq!(left_behind(&reissued), [(ALICE, 5), (BOB, 5)]);
    }

    /// Two members on one address. Only the join time tells them apart in
    /// favour of the first: bob's endpoint id is higher and his record older.
    fn clashing(net: &Network) -> [RecordSpec; 2] {
        let mut bob = net.spec(BOB, 2);
        bob.joined_at = net.now - SignedDuration::from_secs(1);
        let mut alice = net.spec(ALICE, 2);
        alice.sequence = 9;
        [bob, alice]
    }

    fn signed<const N: usize>(net: &Network, specs: [RecordSpec; N]) -> [Entry; N] {
        specs.map(|spec| (record_of(spec.endpoint_id), net.record(&net.sk, spec)))
    }

    /// Derives from the entries in every order, which must give the same
    /// members. Rotations and their reversals are every order of up to three.
    fn members_in_every_order<const N: usize>(
        net: &Network,
        specs: [RecordSpec; N],
    ) -> Vec<String> {
        const { assert!(N <= 3) };
        let mut entries = signed(net, specs);
        let mut derived: Vec<Vec<String>> = Vec::new();
        for _ in 0..2 {
            entries.reverse();
            for _ in 0..N {
                entries.rotate_left(1);
                let (membership, rejected) = net.derive(&entries);
                assert_eq!(rejected, 0);
                derived.push(members(&membership).into_iter().map(String::from).collect());
            }
        }
        let first = derived[0].clone();
        assert!(derived.iter().all(|other| *other == first), "{derived:?}");
        first
    }

    #[test]
    fn the_coordinator_keeps_its_address_over_an_earlier_join() {
        let net = Network::new();
        let mut alice = net.spec(ALICE, 1);
        alice.joined_at = net.now - SignedDuration::from_secs(1);
        assert!(ALICE < COORDINATOR);
        assert_eq!(
            members_in_every_order(&net, [net.spec(COORDINATOR, 1), alice]),
            [COORDINATOR]
        );
    }

    #[test]
    fn the_earlier_join_keeps_the_address_over_a_lower_endpoint_id() {
        let net = Network::new();
        assert_eq!(members_in_every_order(&net, clashing(&net)), [BOB]);
    }

    #[test]
    fn the_lower_endpoint_id_keeps_the_address_when_both_joined_at_once() {
        let net = Network::new();
        let mut bob = net.spec(BOB, 2);
        bob.sequence = 9;
        assert_eq!(
            members_in_every_order(&net, [net.spec(ALICE, 2), bob]),
            [ALICE]
        );
    }

    #[test]
    fn three_members_on_one_address_leave_one() {
        let net = Network::new();
        let [bob, alice] = clashing(&net);
        assert_eq!(
            members_in_every_order(&net, [alice, net.spec(OUTSIDER, 2), bob]),
            [BOB]
        );
    }

    #[test]
    fn someone_who_is_no_longer_a_member_holds_no_address() {
        let net = Network::new();
        let mut entries = signed(&net, clashing(&net)).to_vec();
        entries.push((revocation_of(BOB), net.revocation(&net.sk, BOB)));
        assert_eq!(members(&net.derive(&entries).0), [ALICE]);

        let [mut bob, alice] = clashing(&net);
        bob.epoch = 0;
        let mut entries = signed(&net, [bob, alice]).to_vec();
        entries.push((EPOCH_KEY.into(), net.epoch(&net.sk, EPOCH)));
        assert_eq!(members(&net.derive(&entries).0), [ALICE]);
    }

    /// What a node held must not change who keeps an address.
    #[test]
    fn an_unreadable_record_does_not_change_who_keeps_the_address() {
        let net = Network::new();
        let entries = signed(&net, clashing(&net));
        let [bob, alice] = &entries;
        let held_bob = || net.held(EPOCH, &[], Vec::from(clashing(&net)).drain(..1).collect());
        let held_alice = || net.held(EPOCH, &[], Vec::from(clashing(&net)).drain(1..).collect());
        let held_both = || net.held(EPOCH, &[], clashing(&net).into());
        let bob = std::slice::from_ref(bob);
        let alice = std::slice::from_ref(alice);
        for (case, membership) in [
            (
                "the one who keeps it is unreadable",
                net.derive_holding(held_bob, alice, &[record_of(BOB)]),
            ),
            (
                "the other is unreadable",
                net.derive_holding(held_alice, bob, &[record_of(ALICE)]),
            ),
            (
                "both are unreadable",
                net.derive_holding(held_both, &[], &[record_of(ALICE), record_of(BOB)]),
            ),
            (
                "only the other was held, and both are readable",
                net.derive_holding(held_alice, &entries, &[]),
            ),
        ] {
            assert_eq!(members(&membership), [BOB], "{case}");
        }
    }
}
