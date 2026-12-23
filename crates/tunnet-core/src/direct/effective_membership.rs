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
    #[error("unrecognized key")]
    UnrecognizedKey,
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

/// Folds document entries, in any order, into an [`EffectiveMembership`].
///
/// Holds only what the coordinator signed, so junk in the document does not
/// accumulate in memory.
pub(super) struct MembershipDerivation<'a> {
    genesis: &'a Genesis,
    coordinator: &'a VerifyingKey,
    now: Timestamp,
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
    pub(super) fn new(genesis: &'a Genesis, coordinator: &'a VerifyingKey, now: Timestamp) -> Self {
        Self {
            genesis,
            coordinator,
            now,
            epoch: 0,
            revoked: HashSet::new(),
            records: HashMap::new(),
        }
    }

    pub(super) fn add(&mut self, key: &[u8], content: &[u8]) -> Result<(), EntryRejection> {
        match EntryKey::parse(key)? {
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
