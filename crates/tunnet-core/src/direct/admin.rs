//! Disk-backed Direct kick queue (applied when docs membership is ready).

use anyhow::Context;
use iroh::EndpointId;
use uuid::Uuid;

use crate::state::StatePaths;

/// The one spelling of an endpoint id that signed statements are filed under.
///
/// Filing a revocation under anything shorter would delete older ones:
/// iroh-docs drops an author's entries whose key starts with that of a newer one.
pub(crate) fn canonical_endpoint_id(peer_id: &str) -> anyhow::Result<String> {
    let endpoint_id: EndpointId = peer_id
        .parse()
        .ok()
        .context("invalid peer: a full endpoint id is needed, not a hostname or part of an id")?;
    Ok(endpoint_id.to_string())
}

pub fn queue_kick(paths: &StatePaths, network_id: Uuid, peer_id: &str) -> anyhow::Result<()> {
    let peer_id = canonical_endpoint_id(peer_id)?;
    paths.ensure_network_dirs(network_id)?;
    let kick_path = paths.pending_kick_file(network_id);
    let mut kicks: Vec<String> = if kick_path.exists() {
        serde_json::from_slice(&std::fs::read(&kick_path)?)?
    } else {
        vec![]
    };
    if !kicks.contains(&peer_id) {
        kicks.push(peer_id);
    }
    tunnet_common::persistence::atomic_write(&kick_path, serde_json::to_vec_pretty(&kicks)?)?;
    Ok(())
}
