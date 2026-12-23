//! Effective membership of a Direct network, derived from its document.
//!
//! Every member can write any key, so an entry counts only if the coordinator
//! signed it for the endpoint named in its key. Anything else is rejected on
//! its own and never affects the other entries.

use std::collections::{BTreeMap, HashMap, HashSet};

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
    #[error("below the network epoch")]
    OutdatedEpoch,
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
    #[expect(dead_code)]
    held: HeldMembership,
    epoch: u64,
    revoked: HashSet<String>,
    /// Highest sequence per endpoint and grant epoch. The network epoch, which
    /// decides which of them count, is known only once every entry is in.
    records: HashMap<String, BTreeMap<u64, SignedMemberRecord>>,
}

#[derive(Debug)]
pub(super) struct EffectiveMembership {
    pub epoch: u64,
    pub revoked: HashSet<String>,
    pub records: HashMap<String, SignedMemberRecord>,
    /// Endpoints with a genuine record that is below the network epoch.
    pub outdated: Vec<String>,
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
            revoked: HashSet::new(),
            records: HashMap::new(),
        }
    }

    pub(super) fn add(
        &mut self,
        key: &[u8],
        content: Result<&[u8], EntryRejection>,
    ) -> Result<(), EntryRejection> {
        let key = EntryKey::parse(key)?;
        let content = content?;
        match key {
            EntryKey::Epoch => self.add_epoch(content),
            EntryKey::Revocation(endpoint_id) => self.add_revocation(endpoint_id, content),
            EntryKey::Record(endpoint_id) => self.add_record(endpoint_id, content),
            // Endpoint-signed, so it cannot affect who is a member.
            EntryKey::Metadata(_) => Ok(()),
        }
    }

    fn add_epoch(&mut self, content: &[u8]) -> Result<(), EntryRejection> {
        let epoch: EpochRecord = parse_content(content)?;
        verify_epoch(self.coordinator, &epoch).map_err(EntryRejection::Unverified)?;
        self.epoch = self.epoch.max(epoch.network_epoch);
        Ok(())
    }

    fn add_revocation(&mut self, endpoint_id: &str, content: &[u8]) -> Result<(), EntryRejection> {
        let revocation: Revocation = parse_content(content)?;
        if revocation.endpoint_id != endpoint_id {
            return Err(EntryRejection::NamesAnotherEndpoint);
        }
        verify_revocation(self.coordinator, &revocation).map_err(EntryRejection::Unverified)?;
        self.revoked.insert(revocation.endpoint_id);
        Ok(())
    }

    fn add_record(&mut self, endpoint_id: &str, content: &[u8]) -> Result<(), EntryRejection> {
        let record: SignedMemberRecord = parse_content(content)?;
        if record.endpoint_id != endpoint_id {
            return Err(EntryRejection::NamesAnotherEndpoint);
        }
        verify_member_record_at(self.coordinator, &record, 0, self.now)
            .map_err(EntryRejection::Unverified)?;
        validate_member_against_genesis(self.genesis, &record)
            .map_err(EntryRejection::Unverified)?;
        if record.status == "kicked" {
            return Err(EntryRejection::NotActive);
        }
        let by_epoch = self.records.entry(record.endpoint_id.clone()).or_default();
        let epoch = record.grant.network_epoch;
        if by_epoch
            .get(&epoch)
            .is_none_or(|current| record.sequence > current.sequence)
        {
            by_epoch.insert(epoch, record);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> EffectiveMembership {
        let mut records = HashMap::new();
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
            }
        }
        EffectiveMembership {
            epoch: self.epoch,
            revoked: self.revoked,
            records,
            outdated,
        }
    }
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
    use std::net::Ipv4Addr;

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
                joined_at: self.now,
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
}
