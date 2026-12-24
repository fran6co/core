//! State that v0.10.5 itself wrote. `tests/fixtures/state-v0.10.5/generate.sh`
//! says how it was made.

use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::TempDir;

use super::*;
use crate::state::PersistedState;

thread_local! {
    /// How many more changes to the files work. `None` if all do.
    pub(super) static STEPS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

const MACHINE_ID: &str = "00000000000000000000000000000105";
const DEFAULT: SealPolicy = SealPolicy {
    allow_encrypt: true,
};

/// `state.enc` and `state.enc.meta`, sealed in one of the ways of v0.10.5.
#[derive(Clone, Copy)]
struct Sealed {
    tier: SealTier,
    file: &'static [u8],
    meta: &'static str,
}

macro_rules! fixture {
    ($include:ident, $name:expr) => {
        $include!(concat!("../../tests/fixtures/state-v0.10.5/sealed/", $name))
    };
}

macro_rules! sealed {
    ($tier:ident, $name:literal) => {
        Sealed {
            tier: SealTier::$tier,
            file: fixture!(include_bytes, concat!($name, "/state.enc")),
            meta: fixture!(include_str, concat!($name, "/state.enc.meta")),
        }
    };
}

const TPM: Sealed = sealed!(Tpm, "tpm");
const KEYSTORE: Sealed = sealed!(Keystore, "keystore");
const KEYCHAIN: Sealed = sealed!(Keychain, "keychain");
const DERIVED: Sealed = sealed!(Derived, "derived");
const PLAINTEXT: Sealed = sealed!(Plaintext, "plaintext");
const ALL: [Sealed; 5] = [TPM, KEYSTORE, KEYCHAIN, DERIVED, PLAINTEXT];

/// The key that v0.10.5 had in the only account it used.
const KEYCHAIN_KEY: &[u8] = fixture!(include_bytes, "keychain.dek");
/// What all of them hold, as the same code printed it.
const SECRETS: &str = fixture!(include_str, "secrets.json");
/// The networks that these secrets belong to.
const NETWORKS: &str = fixture!(include_str, "state.json");

/// Stands in for the Android Keystore, as the one that made the fixture did.
struct Keystore;

impl PlatformSealer for Keystore {
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(plaintext.iter().map(|byte| byte ^ 0xa5).collect())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
        self.wrap(wrapped)
    }
}

impl Sealed {
    /// Its directory, on the machine that it was made on.
    fn on_disk(self) -> (TempDir, StatePaths) {
        derived::STAND_IN_MACHINE_ID.set(Some(MACHINE_ID));
        platform::store_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT, KEYCHAIN_KEY).unwrap();
        let dir = TempDir::new().unwrap();
        let paths = StatePaths::from_dir(dir.path().to_path_buf());
        std::fs::write(paths.secrets_file(), self.file).unwrap();
        #[cfg_attr(not(windows), expect(unused_mut))]
        let mut meta = self.meta.to_string();
        #[cfg(windows)]
        if self.tier == SealTier::Tpm {
            // DPAPI has another key on every machine.
            let mut fields: serde_json::Value = serde_json::from_str(&meta).unwrap();
            let stand_in = hex::decode(fields["wrapped_dek_hex"].as_str().unwrap()).unwrap();
            let dek = Keystore.unwrap(&stand_in).unwrap();
            fields["wrapped_dek_hex"] = hex::encode(platform::wrap_dek_tpm(&dek).unwrap()).into();
            meta = fields.to_string();
        }
        std::fs::write(meta_file(&paths), meta).unwrap();
        (dir, paths)
    }
}

fn meta_file(paths: &StatePaths) -> std::path::PathBuf {
    paths.root().join("state.enc.meta")
}

/// Everything in `secrets`, in the form of [`SECRETS`].
fn in_clear(secrets: &AgentSecrets) -> serde_json::Value {
    serde_json::to_value(SensitivePayloadRef {
        version: PAYLOAD_VERSION,
        identity_seed_hex: &hex::encode(secrets.identity_seed),
        networks: &secrets.networks,
        auth: secrets.auth.as_ref(),
        relay_auth: &secrets.relay_auth,
    })
    .unwrap()
}

fn assert_nothing_lost(paths: &StatePaths, what: &str) -> SealTier {
    let (secrets, tier) =
        load_secrets(paths).unwrap_or_else(|error| panic!("{what} does not open: {error:#}"));
    let expected: serde_json::Value = serde_json::from_str(SECRETS).unwrap();
    assert_eq!(in_clear(&secrets), expected, "{what}");
    tier
}

fn save_again(paths: &StatePaths) -> anyhow::Result<SealTier> {
    let lock = SAVED_STATE.lock();
    save_secrets(&lock, paths, &load_secrets(paths)?.0, DEFAULT)
}

fn files_in(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let files = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap());
    let files = files.filter(|entry| entry.file_type().unwrap().is_file());
    files
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// Every test here that needs a Keystore needs this one.
fn with_keystore(body: impl FnOnce()) {
    let _guard = super::tests::SEALER_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    set_platform_sealer(std::sync::Arc::new(Keystore));
    body();
    clear_platform_sealer();
}

#[test]
fn it_opens_however_it_was_sealed() {
    with_keystore(|| {
        for sealed in ALL {
            let (_dir, paths) = sealed.on_disk();
            let tier = assert_nothing_lost(&paths, sealed.tier.as_str());
            assert_eq!(tier, sealed.tier);
        }
    });
}

#[test]
fn the_first_save_leaves_only_the_new_format() {
    with_keystore(|| {
        for sealed in ALL {
            let (_dir, paths) = sealed.on_disk();

            let saved = save_again(&paths).unwrap();

            // As root on macOS, nobody else could read a key in the Keychain.
            let expected = match sealed.tier {
                SealTier::Keychain => DEFAULT.pick_tier(),
                tier => tier,
            };
            assert_eq!(saved, expected);
            assert_eq!(assert_nothing_lost(&paths, sealed.tier.as_str()), expected);
            let files = files_in(paths.root());
            assert_eq!(files.keys().collect::<Vec<_>>(), ["state.enc"]);
            assert!(files["state.enc"].starts_with(ENVELOPE_MAGIC));
        }
    });
    // Other state directories may still need it.
    platform::load_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT).unwrap();
}

/// Fails if another account could read a file in `dir`, which v0.10.5 made.
#[cfg(unix)]
fn assert_closed(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let mode = entry.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{}", entry.path().display());
    }
}

/// With and without an update that may have to go back.
#[test]
fn a_first_save_that_stops_after_any_step_leaves_state_that_opens() {
    for is_on_trial in [false, true] {
        for steps in 0.. {
            let (_dir, paths) = DERIVED.on_disk();
            std::fs::write(paths.state_file(), NETWORKS).unwrap();
            // As v0.10.5 left it.
            #[cfg(unix)]
            std::fs::set_permissions(paths.state_file(), PermissionsExt::from_mode(0o644)).unwrap();
            if is_on_trial {
                std::fs::create_dir_all(paths.update_previous_dir()).unwrap();
                std::fs::write(paths.update_pending_file(), "{}").unwrap();
            }

            let before = files_in(paths.root());

            STEPS_LEFT.set(Some(steps));
            let saved = change_agent(&paths, DEFAULT, |_| Ok(()));
            STEPS_LEFT.set(None);

            assert_nothing_lost(&paths, &format!("what is left after {steps} steps"));
            assert!(PersistedState::load(&paths).unwrap().is_direct());
            // The next save finishes it.
            save_again(&paths).unwrap();
            assert_nothing_lost(&paths, "what the next save leaves");
            assert!(!meta_file(&paths).exists(), "after {steps} steps");
            if is_on_trial {
                let kept = files_in(&paths.update_previous_dir());
                assert_eq!(kept, before, "kept for v0.10.5 after {steps} steps");
                #[cfg(unix)]
                assert_closed(&paths.update_previous_dir());
            }
            if saved.is_ok() {
                assert!(steps > 1, "the save did not stop at all");
                break;
            }
        }
    }
}

/// Fails unless every way to load or change the state says what to do, and
/// leaves the files alone.
fn assert_refused(paths: &StatePaths, what: &str, says: &[&str]) {
    let before = files_in(paths.root());
    let login = serde_json::from_str::<serde_json::Value>(SECRETS).unwrap();
    let login = || serde_json::from_value(login["auth"].clone()).unwrap();
    for (attempt, result) in [
        ("load", load_secrets(paths).map(|_| ())),
        ("log in", store_auth(paths, login())),
        ("log out", clear_auth(paths)),
        ("change", change_agent(paths, DEFAULT, |_| Ok(()))),
        ("create", load_or_create_secrets(paths, DEFAULT).map(|_| ())),
    ] {
        let error = result.expect_err(&format!("{what}: {attempt} worked"));
        let error = format!("{error:#}");
        for says in says {
            assert!(error.contains(says), "{what}: {attempt}: {error}");
        }
    }
    assert_eq!(files_in(paths.root()), before, "{what}");
}

const WHAT_TO_DO: [&str; 3] = ["state.enc.meta", "from the same backup", "tunnet reset"];

#[test]
fn files_that_do_not_belong_together_are_refused() {
    for sealed in [PLAINTEXT, DERIVED, KEYCHAIN] {
        let (_dir, paths) = sealed.on_disk();
        std::fs::write(paths.secrets_file(), TPM.file).unwrap();
        assert_refused(&paths, "the state.enc of another save", &WHAT_TO_DO);

        std::fs::write(paths.secrets_file(), sealed.file).unwrap();
        std::fs::remove_file(meta_file(&paths)).unwrap();
        assert_refused(&paths, "no state.enc.meta", &WHAT_TO_DO);
    }

    let (_dir, paths) = DERIVED.on_disk();
    derived::STAND_IN_MACHINE_ID.set(Some("another machine"));
    assert_refused(&paths, "another machine", &WHAT_TO_DO);
}

/// It may work later, so nobody should start over because of it.
#[test]
fn a_keystore_that_does_not_answer_is_not_taken_for_damage() {
    with_keystore(|| {
        clear_platform_sealer();
        let (_dir, paths) = KEYSTORE.on_disk();
        let error = load_secrets(&paths).err().unwrap();
        let kind = error.downcast_ref::<SealError>().map(|error| error.kind);
        assert_eq!(kind, Some(SealErrorKind::NotInstalled), "{error:#}");
        assert!(!error.to_string().contains("reset"), "{error:#}");
    });
}

#[test]
fn damaged_files_are_refused() {
    let (_dir, paths) = PLAINTEXT.on_disk();
    for at in [0, 11, 12, PLAINTEXT.file.len() - 1] {
        let mut damaged = PLAINTEXT.file.to_vec();
        damaged[at] ^= 1;
        std::fs::write(paths.secrets_file(), damaged).unwrap();
        assert_refused(&paths, "a changed state.enc", &WHAT_TO_DO);
    }
    for length in [0, 3, 27, PLAINTEXT.file.len() - 1] {
        std::fs::write(paths.secrets_file(), &PLAINTEXT.file[..length]).unwrap();
        assert_refused(&paths, "a short state.enc", &WHAT_TO_DO);
    }
    std::fs::write(paths.secrets_file(), PLAINTEXT.file).unwrap();
    for meta in ["", "{", r#"{"version":2,"tier":"plaintext"}"#] {
        std::fs::write(meta_file(&paths), meta).unwrap();
        assert_refused(&paths, "a changed state.enc.meta", &WHAT_TO_DO);
    }
}

/// A reset would delete an identity that opens once the key can be read again.
#[test]
fn a_key_that_cannot_be_read_is_not_taken_for_damage() {
    let assert_only_the_key = |sealed: Sealed, paths: &StatePaths, says: &[&str]| {
        assert_refused(paths, sealed.tier.as_str(), says);
        let error = format!("{:#}", load_secrets(paths).err().unwrap());
        assert!(!error.contains("reset"), "{error}");
    };

    let (_dir, paths) = DERIVED.on_disk();
    derived::STAND_IN_MACHINE_ID.set(Some(""));
    let says = ["the key of state.enc cannot be read", "no machine-id found"];
    assert_only_the_key(DERIVED, &paths, &says);

    let (_dir, paths) = KEYCHAIN.on_disk();
    platform::delete_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT).unwrap();
    let says = ["only to the program that stored it", "no such key"];
    assert_only_the_key(KEYCHAIN, &paths, &says);

    // Sealed by DPAPI elsewhere, or by nothing that it knows.
    #[cfg(windows)]
    {
        let (_dir, paths) = TPM.on_disk();
        std::fs::write(meta_file(&paths), TPM.meta).unwrap();
        assert_only_the_key(TPM, &paths, &["the key of state.enc cannot be read"]);
    }
}

/// macOS gives a key that v0.10.5 stored after an installation by hand to the
/// program at its path, which is the new one by then. The next version would not
/// get it.
#[test]
fn a_key_that_is_given_to_this_program_is_not_needed_twice() {
    let (_dir, paths) = KEYCHAIN.on_disk();
    std::fs::write(paths.state_file(), NETWORKS).unwrap();

    assert!(save_while_key_is_given(&paths, DEFAULT).unwrap());

    let tier = assert_nothing_lost(&paths, "what was saved once");
    assert_eq!(tier, DEFAULT.pick_tier());
    assert!(is_taken_over(&paths));
    assert!(!save_while_key_is_given(&paths, DEFAULT).unwrap());
}

#[test]
fn state_that_later_versions_open_too_is_not_saved_without_need() {
    let (_dir, withheld) = KEYCHAIN.on_disk();
    platform::delete_dek_keychain(platform::LEGACY_KEYCHAIN_ACCOUNT).unwrap();
    assert!(!save_while_key_is_given(&withheld, DEFAULT).unwrap());
    assert_eq!(
        std::fs::read(withheld.secrets_file()).unwrap(),
        KEYCHAIN.file
    );

    let (_dir, derived) = DERIVED.on_disk();
    assert!(!save_while_key_is_given(&derived, DEFAULT).unwrap());
    assert_eq!(std::fs::read(derived.secrets_file()).unwrap(), DERIVED.file);
}

/// What was kept for v0.10.5 is used up by a rollback, also by one that is cut
/// short and done again.
#[test]
fn what_was_kept_is_put_back_once() {
    for has_networks in [true, false] {
        for steps in 0.. {
            let (_dir, paths) = DERIVED.on_disk();
            if has_networks {
                std::fs::write(paths.state_file(), NETWORKS).unwrap();
            }
            std::fs::create_dir_all(paths.update_previous_dir()).unwrap();
            std::fs::write(paths.update_pending_file(), "{}").unwrap();
            let before = files_in(paths.root());
            save_again(&paths).unwrap();
            std::fs::write(paths.state_file(), "networks of the new version").unwrap();

            STEPS_LEFT.set(Some(steps));
            let restored = restore_state_of_v0_10_5(&paths);
            STEPS_LEFT.set(None);
            restore_state_of_v0_10_5(&paths).unwrap();

            let what = format!("{steps} steps, with networks: {has_networks}");
            assert_eq!(files_in(paths.root()), before, "{what}");
            assert!(files_in(&paths.update_previous_dir()).is_empty(), "{what}");
            std::fs::write(paths.state_file(), "networks from later").unwrap();
            restore_state_of_v0_10_5(&paths).unwrap();
            let networks = std::fs::read_to_string(paths.state_file()).unwrap();
            assert_eq!(networks, "networks from later", "{what}");
            if restored.is_ok() {
                assert!(steps > 1, "it did not stop at all");
                break;
            }
        }
    }
}

/// What a first save that was cut short leaves is no such pair.
#[test]
fn a_new_file_opens_beside_what_v0_10_5_left() {
    let (_dir, paths) = DERIVED.on_disk();
    save_again(&paths).unwrap();
    std::fs::write(meta_file(&paths), PLAINTEXT.meta).unwrap();

    assert_nothing_lost(&paths, "a new state.enc");
    save_again(&paths).unwrap();

    assert!(!meta_file(&paths).exists());
}

/// Up to v0.9.1. The key was derived in another way.
#[test]
fn an_older_format_is_refused_as_before() {
    let (_dir, paths) = DERIVED.on_disk();
    let older = DERIVED.meta.replace(r#""version": 2"#, r#""version": 1"#);
    std::fs::write(meta_file(&paths), older).unwrap();
    let says = ["is not a recognized sealed state file; reset or re-enroll"];
    assert_refused(&paths, "an older format", &says);
}
