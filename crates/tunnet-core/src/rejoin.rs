//! Replaces what is saved of one Direct network after joining it again.

use anyhow::Context;

use crate::direct::membership::{document_of_ticket, is_newer_self_record};
use crate::direct::{
    SignedRelayConfig, load_persisted_relay_config, persist_relay_config, verifying_key_from_hex,
};
use crate::identity::AgentIdentity;
use crate::secret_store::{SealPolicy, load_agent, persist_agent, persist_joined_again};
use crate::state::{DirectState, PersistedState, SAVED_STATE, StatePaths};

/// What was saved of a network before it was joined again.
pub struct ReplacedNetwork {
    paths: StatePaths,
    current: DirectState,
    previous: DirectState,
    /// The file, which need not have been readable.
    previous_relay_config: Option<Vec<u8>>,
}

struct SavedNetwork {
    identity: AgentIdentity,
    state: PersistedState,
    index: usize,
}

/// Finds the network that `joined` is about in what is saved now.
fn load_network(paths: &StatePaths, joined: &DirectState) -> anyhow::Result<SavedNetwork> {
    let (identity, state, _) = load_agent(paths, keep_seal())?;
    anyhow::ensure!(
        identity.endpoint_id_hex() == joined.self_record.endpoint_id,
        "the identity of this node was changed meanwhile"
    );
    let index = state
        .direct_networks()
        .iter()
        .position(|network| network.network_id == joined.network_id)
        .with_context(|| format!("'{}' was left meanwhile", joined.network_name))?;
    Ok(SavedNetwork {
        identity,
        state,
        index,
    })
}

/// Joining one network again does not change how the secrets of all are sealed.
fn keep_seal() -> SealPolicy {
    SealPolicy::from_env_and_flag(false)
}

/// Whether [`replace_direct_network`] would still find the network to replace.
pub fn check_replaceable(paths: &StatePaths, joined: &DirectState) -> anyhow::Result<()> {
    let _saved_state = SAVED_STATE.lock();
    load_network(paths, joined).map(|_| ())
}

/// Saves `joined` in the place of what is saved of the same network, and
/// `relay_config` unless a newer one is saved. Everything else stays as it is
/// at this moment. Saves nothing if it fails.
///
/// The network must not be running, or it would undo part of this.
pub fn replace_direct_network(
    paths: &StatePaths,
    mut joined: DirectState,
    relay_config: Option<&SignedRelayConfig>,
) -> anyhow::Result<ReplacedNetwork> {
    let coordinator = verifying_key_from_hex(&joined.genesis.coordinator_verifying_key)?;
    let document = document_of_ticket(joined.doc_ticket.as_deref().context("missing doc_ticket")?)?;
    joined.namespace_id = Some(document.clone());

    let _saved_state = SAVED_STATE.lock();
    let SavedNetwork {
        identity,
        mut state,
        index,
    } = load_network(paths, &joined)?;
    let networks = state.direct_networks_mut().context("not in Direct mode")?;
    let previous = networks[index].clone();
    // The coordinator may have signed a newer record since this admission.
    if previous.namespace_id == Some(document)
        && is_newer_self_record(&previous.self_record, &joined.self_record)
    {
        joined.network_epoch = previous.self_record.grant.network_epoch;
        joined.self_record = previous.self_record.clone();
        joined.network_grant = previous.network_grant.clone();
    }
    let network_id = joined.network_id;
    networks[index] = joined.clone();

    let replaced = ReplacedNetwork {
        paths: paths.clone(),
        current: joined,
        previous,
        previous_relay_config: std::fs::read(paths.relay_config_file(network_id)).ok(),
    };
    let known = load_persisted_relay_config(paths, network_id, &coordinator);
    let saved = relay_config
        .filter(|relay_config| known.is_superseded_by(relay_config))
        .map_or(Ok(()), |relay_config| {
            persist_relay_config(paths, relay_config)
        })
        .and_then(|()| persist_joined_again(paths, &identity, state, keep_seal()));
    if let Err(error) = saved {
        if let Err(error) = replaced.restore_locked() {
            tracing::error!(?error, "undo a half saved join");
        }
        return Err(error);
    }
    Ok(replaced)
}

impl ReplacedNetwork {
    /// What is saved now.
    pub fn current(&self) -> &DirectState {
        &self.current
    }

    /// Saves again what was there before, if the network has not been left.
    pub fn restore(&self) -> anyhow::Result<()> {
        let _saved_state = SAVED_STATE.lock();
        self.restore_locked()
    }

    fn restore_locked(&self) -> anyhow::Result<()> {
        let SavedNetwork {
            identity,
            mut state,
            index,
        } = load_network(&self.paths, &self.previous)?;
        let networks = state.direct_networks_mut().context("not in Direct mode")?;
        networks[index] = self.previous.clone();
        persist_agent(&self.paths, &identity, state, keep_seal())?;
        let relay_config = self.paths.relay_config_file(self.previous.network_id);
        match &self.previous_relay_config {
            Some(bytes) => {
                tunnet_common::persistence::atomic_write_private(&relay_config, bytes)?;
            }
            None => match std::fs::remove_file(&relay_config) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error)?,
                _ => {}
            },
        }
        Ok(())
    }
}
