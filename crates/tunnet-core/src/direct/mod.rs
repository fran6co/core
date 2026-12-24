//! Direct mode: P2P mesh without a control plane.

pub mod contact;
pub mod firewall;

pub mod addrplan;
pub mod grants;

#[cfg(feature = "direct")]
pub mod admin;
#[cfg(feature = "direct")]
pub mod antispoof;
#[cfg(feature = "direct")]
pub mod auth;
#[cfg(feature = "direct")]
pub mod authority;
#[cfg(feature = "direct")]
pub mod connect;
#[cfg(any(feature = "direct", feature = "managed"))]
pub mod connectivity;
#[cfg(feature = "direct")]
pub mod discovery;
#[cfg(feature = "direct")]
mod document_content;
#[cfg(feature = "direct")]
mod document_reader;
#[cfg(feature = "direct")]
mod effective_membership;
#[cfg(feature = "direct")]
pub mod invite;
#[cfg(feature = "direct")]
pub mod ip;
#[cfg(feature = "direct")]
pub mod join;
#[cfg(feature = "direct")]
pub mod mdns;
#[cfg(feature = "direct")]
pub mod membership;
#[cfg(feature = "direct")]
mod missing_content;
#[cfg(feature = "direct")]
pub mod policy_docs;
#[cfg(feature = "direct")]
pub mod presence;
#[cfg(feature = "direct")]
pub mod relay_docs;
pub mod relay_policy;
#[cfg(feature = "direct")]
pub mod relay_runtime;

pub use addrplan::{
    AddressPlan, AddressPlanError, ConflictCategory, NetworkConflict, allocate_peer_ip,
    detect_conflicts, is_usable_host, select_peer_cidr, usable_host_count, validate_member_ip,
    validate_peer_cidr,
};
#[cfg(feature = "direct")]
pub use admin::queue_kick;
#[cfg(feature = "direct")]
pub use antispoof::{SpoofTracker, source_matches_peer};
#[cfg(feature = "direct")]
pub use auth::{
    AUTH_ALPN, AuthCache, AuthClientError, AuthServerContext, CLOSE_GRANT_REFUSED, DirectAuthHook,
    SharedAuthServerContext, build_auth_server_context, run_auth_client, run_auth_server,
};
#[cfg(feature = "direct")]
pub use authority::{DirectAuthority, JoinDecision, JoinSnapshot, OutdatedDecision, PendingJoin};
#[cfg(any(feature = "direct", feature = "managed"))]
pub use connectivity::{
    ConnectivityOptions, DiscoveryOptions, RelayFilteredLookup, RelayFilteredLookupBuilder,
    RelayPolicyFilter, apply_connectivity, apply_connectivity_with_filter,
    apply_overlay_addr_filter, endpoint_builder, relay_auth_denied_detail, relay_map_from_configs,
    relay_uses_n0_preset, restrict_dial_relays, strip_overlay_addrs,
};
pub use contact::{contact_id_from_endpoint, contact_id_from_hex, is_contact_id, parse_contact_id};
#[cfg(feature = "direct")]
pub use discovery::{DiscoveryHandle, spawn_discovery, spawn_seed_auth, topic_from_name_secret};
#[cfg(feature = "direct")]
pub(crate) use document_content::open_document_content;
pub use firewall::{
    EvalResult, FirewallConfig, FirewallEngine, FirewallRule, FirewallStats, PacketDirection,
    default_firewall,
};
pub use grants::{
    EpochRecord, GENESIS_SCHEMA_VERSION, Genesis, MEMBER_METADATA_SCHEMA_VERSION,
    MEMBER_SCHEMA_VERSION, MemberRole, NetworkGrant, Revocation, SignedMemberMetadata,
    SignedMemberRecord, decrypt_content, encrypt_content, generate_coordinator_keypair,
    grant_expiry, sign_epoch, sign_genesis, sign_grant, sign_member_metadata, sign_member_record,
    sign_revocation, signing_key_from_hex, validate_member_against_genesis, verify_epoch,
    verify_genesis, verify_grant, verify_member_metadata, verify_member_record, verify_revocation,
    verifying_key_from_hex,
};
#[cfg(feature = "direct")]
pub use invite::{
    InviteAdmission, InviteCode, decode_invite, encode_invite, join_dial_addr,
    stamp_coordinator_addr,
};
#[cfg(feature = "direct")]
pub use ip::network_id_from_topic;
#[cfg(feature = "direct")]
pub use join::{
    JOIN_ALPN, JoinAdmission, JoinPublisher, JoinRequest, JoinResponse, JoinStatus, JoinWait,
    preflight_invite, run_join_client, run_join_client_notified, run_join_server,
    run_join_server_dispatch, run_join_server_dispatch_with_pending, verify_admission,
};
#[cfg(feature = "direct")]
pub use mdns::apply_mdns;
#[cfg(feature = "direct")]
pub use membership::{
    CATCH_UP_LIMIT, CatchUpLimits, DocsBootstrap, DocsMembership, MembershipEntry, Removal,
    WeakDocsMembership,
};
#[cfg(feature = "direct")]
pub use policy_docs::{
    POLICY_BUNDLE_KEY, PendingSuggestion, PolicyBundleDoc, SuggestedPolicy, effective_suggested,
    sign_policy_bundle, verify_policy_bundle,
};
#[cfg(feature = "direct")]
pub use presence::{
    PRESENCE_PUBLISH_INTERVAL, PRESENCE_TTL, PresenceBeacon, PresenceConfig, PresenceHandle,
    PresenceTable, build_beacon, sign_beacon, spawn_presence, verify_beacon,
};
#[cfg(feature = "direct")]
pub use relay_docs::{
    KnownRelayConfig, RELAY_CONFIG_KEY, RELAY_CONFIG_SCHEMA_VERSION, RelayConfigCell,
    SignedRelayConfig, load_persisted_relay_config, persist_relay_config, sign_relay_config,
    verify_relay_config,
};
pub use relay_policy::{
    DirectRelayInput, DirectRelayMode, DirectRelayResolution, EffectiveRelayPolicy,
    LocalRelayChoice, RelayDivergence, RelayResolveError, apply_network_relay_policy,
    combine_network_relay_policies, describe_relay_policy, network_policy_for_set,
    network_policy_with_token, relay_policy_within, resolve_direct_relay_policy,
    resolve_managed_relay_policy, validate_relay_policy,
};
#[cfg(feature = "direct")]
pub use relay_runtime::{
    DirectRelayRuntime, DirectRelayStatus, combined_network_policy, load_relay_config_cells,
    resolve_startup_relay,
};

/// ALPNs used by Direct membership (iroh-docs + its gossip transport).
#[cfg(feature = "direct")]
pub const DOCS_ALPN: &[u8] = iroh_docs::ALPN;
#[cfg(feature = "direct")]
pub const GOSSIP_ALPN: &[u8] = iroh_gossip::ALPN;
/// Dedicated Direct connect protocol (not AUTH).
#[cfg(feature = "direct")]
pub const CONNECT_ALPN: &[u8] = b"tunnet/direct-connect/1";
