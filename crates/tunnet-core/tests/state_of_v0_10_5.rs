//! Opens state with the real key of the machine. The other tests of this use
//! stand-ins for the TPM and the Keychain.

use tunnet_core::StatePaths;
use tunnet_core::secret_store::load_secrets;

/// Before it, on this machine: install the released v0.10.5, create a network
/// and stop the daemon. Then run this as the account of the daemon, with
/// `TUNNET_TEST_STATE_OF_V0_10_5` set to its state directory. Nothing is written.
///
/// On macOS this fails: the Keychain gives the key only to the program that stored
/// it, so the new daemon has that program fetch it.
#[test]
#[ignore = "needs state that v0.10.5 wrote on this machine"]
fn state_that_v0_10_5_wrote_on_this_machine_opens() {
    let dir = std::env::var_os("TUNNET_TEST_STATE_OF_V0_10_5").expect("a state directory");

    let (secrets, tier) = load_secrets(&StatePaths::from_dir(dir.into())).unwrap();

    println!("sealed with {tier:?}");
    assert!(!secrets.networks.is_empty());
}
