//! Helpers to persist public state + sealed secrets together.

use std::collections::BTreeMap;

use anyhow::Context;
use uuid::Uuid;

use crate::direct::addrplan::overlaps;
use crate::identity::AgentIdentity;
use crate::secret_store::{self, AgentSecrets, NetworkSecrets, SealPolicy, SealTier};
use crate::state::{DirectState, PersistedState, SAVED_STATE, SavedStateLock, StatePaths};

/// Who this node is and what it belongs to, secrets included.
pub struct SavedAgent {
    pub identity: AgentIdentity,
    /// `None` before its first network.
    pub state: Option<PersistedState>,
}

impl SavedAgent {
    pub fn network_mut(&mut self, network_id: Uuid) -> Option<&mut DirectState> {
        let networks = self.state.as_mut()?.direct_networks_mut()?;
        networks.iter_mut().find(|n| n.network_id == network_id)
    }

    /// Adds a network that knows this node by the identity it had when it asked,
    /// unless it clashes with one that is saved by now.
    pub fn add_network(&mut self, network: DirectState) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.identity.endpoint_id_hex() == network.self_record.endpoint_id,
            "the identity of this node was changed meanwhile"
        );
        let none = PersistedState::Direct {
            networks: Vec::new(),
        };
        let networks = self
            .state
            .get_or_insert(none)
            .direct_networks_mut()
            .context("this node was enrolled in a Managed network meanwhile")?;
        let range = network.genesis.address_plan.peer_cidr;
        for saved in networks.iter() {
            anyhow::ensure!(
                saved.network_id != network.network_id
                    && !saved
                        .network_name
                        .eq_ignore_ascii_case(&network.network_name),
                "already joined a network named '{}'",
                saved.network_name
            );
            // The node would not start on both.
            let saved_range = saved.genesis.address_plan.peer_cidr;
            anyhow::ensure!(
                !overlaps(&range, &saved_range),
                "the address range of '{}' ({range}) overlaps '{}' ({saved_range})",
                network.network_name,
                saved.network_name
            );
        }
        networks.push(network);
        Ok(())
    }
}

/// Changes what is saved of this node at this moment, which may be more than
/// the caller has read. What `change` leaves alone stays as it is, and nothing
/// is written if it fails.
pub fn change_agent<T>(
    paths: &StatePaths,
    policy: SealPolicy,
    change: impl FnOnce(&mut SavedAgent) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let lock = SAVED_STATE.lock();
    let (mut secrets, _) = secret_store::load_secrets(paths)?;
    let mut state = PersistedState::try_load(paths)?;
    if let Some(state) = &mut state {
        state.apply_secrets(&secrets);
    }
    let mut saved = SavedAgent {
        identity: secrets.identity(),
        state,
    };
    let changed = change(&mut saved)?;
    secrets.identity_seed = saved.identity.secret_bytes;
    if let Some(state) = &saved.state {
        secrets.networks = network_secrets(state);
        state.save_public(&lock, paths)?;
    }
    secret_store::save_secrets(&lock, paths, &secrets, policy)?;
    Ok(changed)
}

/// Write `state.json` + `state.enc`, whatever they hold. Only the login and the
/// relay tokens stay. Use [`change_agent`] to change one part.
pub fn persist_agent(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    write_agent(&SAVED_STATE.lock(), paths, identity, state, policy)
}

/// [`persist_agent`] for a node that had no network when the caller looked.
/// Fails if it has one by now.
pub fn persist_new_agent(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    let lock = SAVED_STATE.lock();
    if let Ok(existing) = PersistedState::load(paths) {
        anyhow::bail!(
            "this node was added to '{}' meanwhile",
            existing.primary_network_name().unwrap_or("?")
        );
    }
    write_agent(&lock, paths, identity, state, policy)
}

pub(crate) fn write_agent(
    lock: &SavedStateLock,
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    let secrets = secrets_of(paths, identity, &state);
    state.save_public(lock, paths)?;
    secret_store::save_secrets(lock, paths, &secrets, policy)
}

fn secrets_of(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: &PersistedState,
) -> AgentSecrets {
    AgentSecrets {
        identity_seed: identity.secret_bytes,
        networks: network_secrets(state),
        auth: secret_store::load_auth(paths).ok().flatten(),
        relay_auth: secret_store::load_relay_auth(paths).unwrap_or_default(),
    }
}

fn network_secrets(state: &PersistedState) -> BTreeMap<Uuid, NetworkSecrets> {
    let networks = state.direct_networks().iter();
    networks
        .map(|d| {
            let secrets = NetworkSecrets {
                join_secret: d.join_secret.clone(),
                doc_ticket: d.doc_ticket.clone(),
                coordinator_signing_key: d.coordinator_signing_key.clone(),
                network_grant: d.network_grant.clone(),
                content_key: d.content_key.clone(),
            };
            (d.network_id, secrets)
        })
        .collect()
}

/// [`write_agent`] with a network that was joined again: secrets first.
///
/// If nothing more gets written, the old record goes with the new ticket. The
/// node starts on that and finds its new record in the document. The new record
/// with the old ticket could name a document that nobody else uses any more.
#[cfg(feature = "direct")]
pub(crate) fn persist_joined_again(
    lock: &SavedStateLock,
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<()> {
    secret_store::save_secrets(lock, paths, &secrets_of(paths, identity, &state), policy)?;
    state.save_public(lock, paths)
}

/// Load identity + persisted state with secrets merged from `state.enc`.
pub fn load_agent(
    paths: &StatePaths,
    _policy: SealPolicy,
) -> anyhow::Result<(AgentIdentity, PersistedState, SealTier)> {
    let (secrets, tier) = secret_store::load_secrets(paths)?;
    let identity = secrets.identity();
    let mut state = PersistedState::load(paths)?;
    state.apply_secrets(&secrets);
    Ok((identity, state, tier))
}

#[cfg(all(test, feature = "direct"))]
mod tests {
    use super::*;

    #[test]
    fn a_join_that_is_half_saved_has_the_new_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        // Nothing can take its place.
        std::fs::create_dir_all(paths.state_file().join("in the way")).unwrap();
        let identity = AgentIdentity::generate();
        let mut network = crate::state::tests::test_direct(
            "home",
            uuid::Uuid::nil(),
            "10.21.0.0/24",
            "10.21.0.1",
        );
        network.doc_ticket = Some("new".into());
        let state = PersistedState::Direct {
            networks: vec![network],
        };
        let policy = SealPolicy {
            allow_encrypt: false,
        };

        persist_joined_again(&SAVED_STATE.lock(), &paths, &identity, state, policy).unwrap_err();

        let (secrets, _) = secret_store::load_secrets(&paths).unwrap();
        let network = &secrets.networks[&uuid::Uuid::nil()];
        assert_eq!(network.doc_ticket.as_deref(), Some("new"));
    }

    /// The caller has checked this too, but on what was saved earlier.
    #[test]
    fn a_network_that_clashes_with_one_saved_meanwhile_is_not_added() {
        let identity = AgentIdentity::generate();
        let network = |name: &str, id: u128, range: &str| {
            let address = range.replace(".0/24", ".1");
            let mut network =
                crate::state::tests::test_direct(name, Uuid::from_u128(id), range, &address);
            network.self_record.endpoint_id = identity.endpoint_id_hex();
            network
        };
        let mut saved = SavedAgent {
            identity: identity.clone(),
            state: None,
        };
        saved
            .add_network(network("home", 1, "10.21.0.0/24"))
            .unwrap();

        for (clash, reason) in [
            (network("HOME", 2, "10.22.0.0/24"), "named 'home'"),
            (network("office", 3, "10.21.0.0/24"), "overlaps 'home'"),
        ] {
            let error = saved.add_network(clash).expect_err("added a clash");
            assert!(error.to_string().contains(reason), "{error:#}");
        }

        saved
            .add_network(network("office", 4, "10.22.0.0/24"))
            .unwrap();
        let state = saved.state.unwrap();
        let names = state
            .direct_networks()
            .iter()
            .map(|n| n.network_name.as_str());
        assert_eq!(names.collect::<Vec<_>>(), ["home", "office"]);
    }
}
