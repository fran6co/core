//! Helpers to persist public state + sealed secrets together.

use std::collections::BTreeMap;

use crate::identity::AgentIdentity;
use crate::secret_store::{self, AgentSecrets, NetworkSecrets, SealPolicy, SealTier};
use crate::state::{PersistedState, StatePaths};

/// Write `state.json` + `state.enc`.
pub fn persist_agent(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<SealTier> {
    let secrets = secrets_of(paths, identity, &state);
    state.save_public(paths)?;
    secret_store::save_secrets(paths, &secrets, policy)
}

fn secrets_of(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: &PersistedState,
) -> AgentSecrets {
    let mut networks = BTreeMap::new();
    for d in state.direct_networks() {
        networks.insert(
            d.network_id,
            NetworkSecrets {
                join_secret: d.join_secret.clone(),
                doc_ticket: d.doc_ticket.clone(),
                coordinator_signing_key: d.coordinator_signing_key.clone(),
                network_grant: d.network_grant.clone(),
                content_key: d.content_key.clone(),
            },
        );
    }
    let auth = secret_store::load_auth(paths).ok().flatten();
    let relay_auth = secret_store::load_relay_auth(paths).unwrap_or_default();

    AgentSecrets {
        identity_seed: identity.secret_bytes,
        networks,
        auth,
        relay_auth,
    }
}

/// [`persist_agent`] with a network that was joined again: secrets first.
///
/// If nothing more gets written, the old record goes with the new ticket. The
/// node starts on that and finds its new record in the document. The new record
/// with the old ticket could name a document that nobody else uses any more.
#[cfg(feature = "direct")]
pub(crate) fn persist_joined_again(
    paths: &StatePaths,
    identity: &AgentIdentity,
    state: PersistedState,
    policy: SealPolicy,
) -> anyhow::Result<()> {
    secret_store::save_secrets(paths, &secrets_of(paths, identity, &state), policy)?;
    state.save_public(paths)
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

        persist_joined_again(&paths, &identity, state, policy).unwrap_err();

        let (secrets, _) = secret_store::load_secrets(&paths).unwrap();
        let network = &secrets.networks[&uuid::Uuid::nil()];
        assert_eq!(network.doc_ticket.as_deref(), Some("new"));
    }
}
