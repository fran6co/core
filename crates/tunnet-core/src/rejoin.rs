//! Replaces what is saved of one Direct network after joining it again.

use anyhow::Context;

use crate::direct::membership::{document_of_ticket, is_newer_self_record};
use crate::direct::{
    SignedRelayConfig, load_persisted_relay_config, persist_relay_config, verifying_key_from_hex,
};
use crate::identity::AgentIdentity;
use crate::secret_store::{SealPolicy, load_agent, persist_joined_again, write_agent};
use crate::state::{DirectState, PersistedState, SAVED_STATE, SavedStateLock, StatePaths};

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

/// The document that `joined` was given a ticket for.
fn document_of(joined: &DirectState) -> anyhow::Result<String> {
    document_of_ticket(joined.doc_ticket.as_deref().context("missing doc_ticket")?)
}

/// Whether `joined` can be used and [`replace_direct_network`] would still find
/// the network to replace.
pub fn check_replaceable(paths: &StatePaths, joined: &DirectState) -> anyhow::Result<()> {
    document_of(joined)?;
    let _saved_state = SAVED_STATE.lock();
    load_network(paths, joined).map(|_| ())
}

/// Saves `joined` in the place of what is saved of the same network, and
/// `relay_config` unless a newer one is saved. Everything else stays as it is
/// at this moment. If that fails, it saves again what was there before.
///
/// The network must not be running, or it would undo part of this.
pub fn replace_direct_network(
    paths: &StatePaths,
    mut joined: DirectState,
    relay_config: Option<&SignedRelayConfig>,
) -> Result<ReplacedNetwork, ReplaceError> {
    let coordinator = verifying_key_from_hex(&joined.genesis.coordinator_verifying_key)?;
    let document = document_of(&joined)?;
    joined.namespace_id = Some(document.clone());

    let lock = SAVED_STATE.lock();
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
        .and_then(|()| persist_joined_again(&lock, paths, &identity, state, keep_seal()));
    match saved {
        Ok(()) => Ok(replaced),
        Err(error) => Err(ReplaceError {
            error,
            not_restored: replaced.restore_locked(&lock).err(),
        }),
    }
}

/// Why a network was not replaced.
#[derive(Debug, thiserror::Error)]
#[error("{error:#}")]
pub struct ReplaceError {
    pub error: anyhow::Error,
    /// `None` if all that is on disk is what was there before.
    pub not_restored: Option<RestoreError>,
}

impl From<anyhow::Error> for ReplaceError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            error,
            not_restored: None,
        }
    }
}

/// What is on disk after an attempt to restore what was there before.
#[derive(Debug, thiserror::Error)]
#[error(
    "what was saved before could not be restored ({error:#}): on disk are {record} record, \
     {secrets} ticket and grant, and {relay_config} relay config"
)]
pub struct RestoreError {
    error: anyhow::Error,
    record: Version,
    secrets: Version,
    relay_config: Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Previous,
    New,
    Missing,
    Unreadable,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Previous => "the previous",
            Self::New => "the new",
            Self::Missing => "no",
            Self::Unreadable => "an unreadable",
        })
    }
}

impl Version {
    fn previous_if(is_previous: bool) -> Self {
        if is_previous {
            Self::Previous
        } else {
            Self::New
        }
    }
}

impl ReplacedNetwork {
    /// What is saved now.
    pub fn current(&self) -> &DirectState {
        &self.current
    }

    /// Saves again what was there before, if the network has not been left.
    pub fn restore(&self) -> Result<(), RestoreError> {
        self.restore_locked(&SAVED_STATE.lock())
    }

    fn restore_locked(&self, lock: &SavedStateLock) -> Result<(), RestoreError> {
        // One may work where the other does not.
        let state = self.restore_state(lock);
        let relay_config = self.restore_relay_config();
        state.and(relay_config).map_err(|error| {
            let (record, secrets) = self.saved_versions();
            let relay_config = match std::fs::read(self.relay_config_file()) {
                Ok(bytes) => Version::previous_if(Some(bytes) == self.previous_relay_config),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Version::Missing,
                Err(_) => Version::Unreadable,
            };
            RestoreError {
                error,
                record,
                secrets,
                relay_config,
            }
        })
    }

    fn restore_state(&self, lock: &SavedStateLock) -> anyhow::Result<()> {
        let SavedNetwork {
            identity,
            mut state,
            index,
        } = load_network(&self.paths, &self.previous)?;
        let networks = state.direct_networks_mut().context("not in Direct mode")?;
        networks[index] = self.previous.clone();
        write_agent(lock, &self.paths, &identity, state, keep_seal()).map(|_| ())
    }

    fn relay_config_file(&self) -> std::path::PathBuf {
        self.paths.relay_config_file(self.previous.network_id)
    }

    fn restore_relay_config(&self) -> anyhow::Result<()> {
        let relay_config = self.relay_config_file();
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

    /// Which record, and which ticket and grant, are on disk.
    fn saved_versions(&self) -> (Version, Version) {
        let Ok((_, state, _)) = load_agent(&self.paths, keep_seal()) else {
            return (Version::Unreadable, Version::Unreadable);
        };
        let Some(saved) = state.direct_by_id(self.previous.network_id) else {
            return (Version::Missing, Version::Missing);
        };
        let previous = &self.previous;
        (
            Version::previous_if(saved.created_at == previous.created_at),
            Version::previous_if(
                saved.doc_ticket == previous.doc_ticket
                    && saved.network_grant == previous.network_grant,
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use iroh_docs::{Capability, DocTicket, NamespaceId};
    use tunnet_common::EffectiveRelayPolicy;
    use uuid::Uuid;

    use super::*;
    use crate::direct::{generate_coordinator_keypair, sign_relay_config};
    use crate::secret_store::persist_agent;
    use crate::state::tests::test_direct;

    const HOME: Uuid = Uuid::from_u128(1);
    const DOCUMENT: [u8; 32] = [1; 32];

    struct Saved {
        _dir: tempfile::TempDir,
        paths: StatePaths,
        key: ed25519_dalek::SigningKey,
        home: DirectState,
    }

    fn ticket(document: [u8; 32]) -> Option<String> {
        let capability = Capability::Read(NamespaceId::from(&document));
        let coordinator = iroh::SecretKey::generate().public();
        Some(DocTicket::new(capability, vec![coordinator.into()]).to_string())
    }

    fn save(paths: &StatePaths, identity: &AgentIdentity, home: &DirectState) {
        let networks = vec![home.clone()];
        let state = PersistedState::Direct { networks };
        let policy = SealPolicy {
            allow_encrypt: false,
        };
        persist_agent(paths, identity, state, policy).unwrap();
    }

    /// A member with one network, on the record with sequence 5.
    fn saved() -> Saved {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        let identity = AgentIdentity::generate();
        let (key, verifying_key) = generate_coordinator_keypair();
        let mut home = test_direct("home", HOME, "10.21.0.0/24", "10.21.0.5");
        home.coordinator = false;
        home.genesis.coordinator_verifying_key = hex::encode(verifying_key.to_bytes());
        home.self_record.endpoint_id = identity.endpoint_id_hex();
        home.self_record.sequence = 5;
        home.network_grant = Some("grant 5".into());
        home.doc_ticket = ticket(DOCUMENT);
        home.namespace_id = Some(NamespaceId::from(&DOCUMENT).to_string());
        save(&paths, &identity, &home);
        Saved {
            _dir: dir,
            paths,
            key,
            home,
        }
    }

    impl Saved {
        fn load(&self) -> DirectState {
            let (_, state, _) = load_agent(&self.paths, keep_seal()).unwrap();
            state.direct_networks()[0].clone()
        }

        fn admitted_with(&self, sequence: u64, document: [u8; 32]) -> DirectState {
            let mut joined = self.home.clone();
            joined.self_record.sequence = sequence;
            joined.network_grant = Some(format!("grant {sequence}"));
            joined.doc_ticket = ticket(document);
            joined.namespace_id = None;
            joined.created_at += jiff::SignedDuration::from_secs(1);
            joined
        }
    }

    /// A removal signs new records for all, also while a join waits.
    #[test]
    fn a_record_signed_after_the_admission_is_kept_if_it_is_from_the_same_document() {
        for (admitted, document, expected) in [
            (6, DOCUMENT, 6),
            (4, DOCUMENT, 5),
            // The coordinator lost all it had signed.
            (4, [2; 32], 4),
        ] {
            let saved = saved();

            let joined = saved.admitted_with(admitted, document);
            replace_direct_network(&saved.paths, joined, None).unwrap();

            let now = saved.load();
            assert_eq!(now.self_record.sequence, expected);
            assert_eq!(now.network_grant, Some(format!("grant {expected}")));
            let document = NamespaceId::from(&document).to_string();
            assert_eq!(now.namespace_id, Some(document));
        }
    }

    #[test]
    fn a_relay_config_replaces_only_an_older_one_until_it_is_restored() {
        let saved = saved();
        let signed = |sequence| {
            let policy = EffectiveRelayPolicy::Disabled;
            sign_relay_config(&saved.key, HOME, sequence, policy).unwrap()
        };
        let sequence_now = || {
            let vk = saved.key.verifying_key();
            let known = load_persisted_relay_config(&saved.paths, HOME, &vk);
            known.signed().map(|record| record.sequence)
        };
        let replace = |relay_config| {
            let joined = saved.admitted_with(6, DOCUMENT);
            replace_direct_network(&saved.paths, joined, Some(&signed(relay_config))).unwrap()
        };

        let first = replace(3);
        assert_eq!(sequence_now(), Some(3));
        replace(2);
        assert_eq!(sequence_now(), Some(3));

        replace(4).restore().unwrap();
        assert_eq!(sequence_now(), Some(3));
        first.restore().unwrap();
        assert_eq!(sequence_now(), None);
        assert_eq!(saved.load().self_record.sequence, 5);
    }

    #[test]
    fn nothing_is_replaced_once_the_identity_was_changed() {
        let saved = saved();
        save(&saved.paths, &AgentIdentity::generate(), &saved.home);
        let before = std::fs::read(saved.paths.state_file()).unwrap();
        let joined = saved.admitted_with(6, DOCUMENT);

        check_replaceable(&saved.paths, &joined).unwrap_err();
        assert!(replace_direct_network(&saved.paths, joined, None).is_err());

        assert_eq!(std::fs::read(saved.paths.state_file()).unwrap(), before);
    }

    #[test]
    fn a_join_without_a_usable_ticket_is_refused_before_anything_stops() {
        let saved = saved();
        let mut joined = saved.admitted_with(6, DOCUMENT);
        joined.doc_ticket = Some("damaged".into());

        check_replaceable(&saved.paths, &joined).unwrap_err();
    }

    /// Until this is dropped. `None` for a user, such as root, whom nothing stops.
    #[cfg(unix)]
    fn block_writes(saved: &Saved) -> Option<impl Drop> {
        use std::os::unix::fs::PermissionsExt;

        struct Writable(std::path::PathBuf);
        impl Drop for Writable {
            fn drop(&mut self) {
                let mode = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(&self.0, mode).unwrap();
            }
        }
        let dir = saved.paths.root().to_path_buf();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let blocked = Writable(dir);
        std::fs::write(blocked.0.join("probe"), "")
            .is_err()
            .then_some(blocked)
    }

    /// The relay config is in a directory of its own.
    #[cfg(unix)]
    #[test]
    fn a_relay_config_saved_for_nothing_is_taken_back() {
        let saved = saved();
        let relays = saved.paths.relay_config_file(HOME);
        let signed = |sequence| {
            let policy = EffectiveRelayPolicy::Disabled;
            sign_relay_config(&saved.key, HOME, sequence, policy).unwrap()
        };
        persist_relay_config(&saved.paths, &signed(1)).unwrap();
        let before = std::fs::read(&relays).unwrap();
        let joined = saved.admitted_with(6, DOCUMENT);
        let Some(_blocked) = block_writes(&saved) else {
            return;
        };

        assert!(replace_direct_network(&saved.paths, joined, Some(&signed(2))).is_err());

        assert_eq!(std::fs::read(&relays).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn what_cannot_be_restored_is_named() {
        let saved = saved();
        let policy = EffectiveRelayPolicy::Disabled;
        let relays = sign_relay_config(&saved.key, HOME, 1, policy).unwrap();
        let joined = saved.admitted_with(6, DOCUMENT);
        let replaced = replace_direct_network(&saved.paths, joined, Some(&relays)).unwrap();
        let Some(_blocked) = block_writes(&saved) else {
            return;
        };

        let error = format!("{:#}", replaced.restore().unwrap_err());

        let on_disk = "on disk are the new record, the new ticket and grant, and no relay config";
        assert!(error.contains(on_disk), "{error}");
    }
}
