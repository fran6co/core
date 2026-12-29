pub mod accept;
pub mod acl;
pub mod agent_config;
#[cfg(any(feature = "send", feature = "direct"))]
mod blob_store;
#[cfg(feature = "managed")]
mod clock;
pub mod cloud_relay_meter;
#[cfg(feature = "managed")]
pub mod control;
pub mod coordinator;
pub mod direct;
#[cfg(feature = "dns")]
pub mod dns;
pub mod effective_config;
#[cfg(all(unix, any(test, feature = "test-util")))]
pub mod handle_shortage;
pub mod identity;
#[cfg(feature = "tunnel")]
pub mod inspect;
pub mod iroh_pool;
pub mod known_hosts;
pub mod leave;
pub mod local_account;
pub mod local_api;
#[cfg(feature = "direct")]
pub mod mdns_relay;
pub mod node;
pub mod ping;
#[cfg(feature = "recording")]
pub mod recording;
#[cfg(feature = "direct")]
pub mod rejoin;
pub mod routing;
pub mod secret_store;
#[cfg(feature = "send")]
pub mod send;
#[cfg(feature = "serve")]
pub mod serve;
pub mod state;
pub mod stream;
pub mod stream_proxy;
#[cfg(feature = "managed")]
pub mod sync;
pub mod task_group;
pub mod transport_auth;
#[cfg(feature = "tunnel")]
pub mod tunnel;
#[cfg(feature = "managed")]
pub mod ws_client;

pub use agent_config::{TunnetConfig, load_dns, load_firewall};
pub use cloud_relay_meter::CloudRelayMeter;
pub use effective_config::{EffectiveAgentConfigState, EffectiveConfigStore};
pub use secret_store::{
    AgentSecrets, NetworkSecrets, PlatformSealer, SavedAgent, SealError, SealErrorKind, SealPolicy,
    SealTier, change_agent, check_seal, clear_platform_sealer, load_agent, load_relay_auth,
    persist_agent, persist_new_agent, set_platform_sealer, store_relay_auth,
};

pub use acl::{AclEngine, SelfIdentity};
#[cfg(feature = "managed")]
pub use control::{ManagementClient, SignedClient, UnauthedClient};
pub use identity::AgentIdentity;
#[cfg(feature = "direct")]
pub use iroh_docs::protocol::Docs;
pub use iroh_pool::ConnPool;
pub use leave::leave_direct_network;
#[cfg(feature = "direct")]
pub use node::DirectNetworkRuntime;
pub use node::{CoreNode, CoreNodeConfig};
pub use routing::{PeerInfo, RoutingTable};
#[cfg(feature = "send")]
pub use send::{
    InboxError, InboxPolicy, ProcessRights, SendConfig, SendConfigChange, SendManager,
    TransferDirection, TransferRecord, TransferStatus, TransferTasks, UnsafeName, UploadArea,
    UploadError,
};
#[cfg(feature = "serve")]
pub use serve::{ServeAcl, ServeManager};
#[cfg(feature = "managed")]
pub use state::ManagedState;
#[cfg(not(feature = "managed"))]
pub use state::ManagedStateUnsupported;
pub use state::{CliAuthTokens, DirectState, NodeMode, PersistedState, StatePaths};
pub use stream::{
    StreamHandler, StreamProtocolHandler, TUNNEL_STREAM_ALPN, dial_stream, serve_stream_connection,
};
pub use stream_proxy::stream_handler;
pub use task_group::TaskGroup;
pub use transport_auth::{TransportAuth, TransportHook};
#[cfg(feature = "tunnel")]
pub use tunnel::TunnelManager;
