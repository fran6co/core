//! mDNS local address lookup for Direct mode.
//!
//! Uses [`iroh_mdns_address_lookup::MdnsAddressLookup`] so peers on the same LAN
//! can establish direct paths without a relay. Membership still gates trust;
//! mDNS only supplies addresses for known endpoint IDs.

use iroh::endpoint::Builder;
use iroh_mdns_address_lookup::MdnsAddressLookup;

use super::connectivity::{RelayFilteredLookupBuilder, RelayPolicyFilter};

/// Attach mDNS address lookup to an endpoint builder when enabled, filtering
/// resolved relay URLs against `filter`.
pub fn apply_mdns(builder: Builder, enable: bool, filter: RelayPolicyFilter) -> Builder {
    if enable {
        tracing::info!("mDNS local address lookup enabled");
        builder.address_lookup(RelayFilteredLookupBuilder::new(
            MdnsAddressLookup::builder(),
            filter,
        ))
    } else {
        tracing::info!("mDNS local address lookup disabled");
        builder
    }
}
