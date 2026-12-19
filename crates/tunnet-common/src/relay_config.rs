//! Direct network relay configuration record.
//!
//! The coordinator signs one of these and publishes it in the membership
//! document (`config/relays`) and in invite codes. Signing and verification
//! live in the Direct runtime; this crate only carries the wire shape so the
//! invite payload can embed it.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::EffectiveRelayPolicy;

/// Readers reject records with any other schema version.
pub const RELAY_CONFIG_SCHEMA_VERSION: u16 = 1;

/// Coordinator-signed relay policy of a Direct network.
///
/// The serialized form carries relay auth tokens: every member can read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayConfig {
    pub schema_version: u16,
    pub network_id: Uuid,
    /// Strictly increasing per network. Readers keep the highest verified one.
    pub sequence: u64,
    pub issued_at: jiff::Timestamp,
    pub policy: EffectiveRelayPolicy,
    pub sig: String,
}
