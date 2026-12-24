//! Destination-side Tunnet SSH server.
//!
//! Tunnet authenticates the remote principal at the mesh layer. SSH `none`
//! means SSH-layer credentials are unnecessary because that identity is
//! already established. Policy then authorizes a destination OS account, and
//! the platform backend runs the session as that account.

mod access;
mod account;
mod authorize;
mod capabilities;
mod exec;
mod host_key;
mod intercept;
mod listener;
#[cfg(all(test, unix))]
pub(crate) mod listener_tests;
#[cfg(all(test, unix))]
mod removal_tests;
mod server;
mod session_child;
#[cfg(unix)]
mod sftp;
mod tee;

pub use host_key::host_pubkey_openssh;
pub use intercept::{SshIntercept, rewrite_inbound, rewrite_inbound_needed, rewrite_outbound};
pub use listener::{SshBinding, SshServer, start_ssh_server};
pub use server::SshServeDeps;
pub use session_child::maybe_run;

use std::net::SocketAddrV4;
use std::time::Duration;

use intercept::SSH_INTERNAL_PORT;
use tunnet_core::CoreNode;

pub const IDLE_LIMIT: Duration = Duration::from_secs(3600);

pub fn bindings_from_runtime(
    node: &CoreNode,
    is_direct: bool,
    managed_network_id: uuid::Uuid,
    managed_network_name: &str,
) -> Vec<SshBinding> {
    if is_direct {
        node.direct
            .iter()
            .filter_map(|(network_id, runtime)| {
                let settings = runtime.ssh.subscribe();
                if !settings.borrow().enabled {
                    return None;
                }
                Some(SshBinding {
                    address: SocketAddrV4::new(runtime.state.self_record.ipv4, SSH_INTERNAL_PORT),
                    network_id: *network_id,
                    network_name: runtime.state.network_name.clone(),
                    policy: authorize::BindingPolicy::Direct { settings },
                })
            })
            .collect()
    } else {
        vec![SshBinding {
            address: SocketAddrV4::new(node.self_ipv4, SSH_INTERNAL_PORT),
            network_id: managed_network_id,
            network_name: managed_network_name.to_string(),
            policy: authorize::BindingPolicy::Managed,
        }]
    }
}
