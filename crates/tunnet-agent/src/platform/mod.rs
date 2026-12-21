//! Embedder-installed OS capabilities. Mesh and routing policy stay in the agent.

#[cfg(any(vpn_host, all(test, unix)))]
pub mod tun;
