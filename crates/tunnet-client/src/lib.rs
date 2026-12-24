//! Typed HTTP client for the Tunnet Local Management API.
//!
//! Connect to a running `tunnetd` over a machine-local Unix socket or Windows
//! named pipe and call [`TunnetClient`] methods for each `/v1/...` endpoint.
//! Request and response types live in [`tunnet_common::local_api`].

mod client;
mod daemon;
mod listener;
#[cfg(all(test, any(unix, windows)))]
mod listener_tests;
#[cfg(feature = "managed")]
mod managed;
mod source_dir;
mod transport;
mod upload;

pub use client::TunnetClient;

pub use tunnet_common::local_api::{
    ApiError, ApiErrorCode, DirectFirewallResponse, DirectPendingResponse, LocalEvent,
    LocalUiPolicy, MetaInfo, NetworkSummary, NetworksResponse, NodeModeApi, NodeSummary,
    PeerSummary, PeersResponse, PingEvent, PingLost, PingProbe, PingSummary, RoutesInfo,
    format_api_error,
};
