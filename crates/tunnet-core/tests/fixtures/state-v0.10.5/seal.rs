//! Seals the secrets of the coordinator in every way that v0.10.5 had. A module
//! of its `tunnet_core::secret_store`, see `generate.sh`.

use std::path::PathBuf;

use super::*;

struct Sealer;

impl PlatformSealer for Sealer {
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(platform::stand_in(plaintext))
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(platform::stand_in(wrapped))
    }
}

#[test]
fn seal() {
    let out = PathBuf::from(std::env::var_os("OUT").unwrap());
    let coordinator = StatePaths::from_dir(out.join("coordinator"));
    let (secrets, _) = load_secrets(&coordinator).unwrap();
    let payload = SensitivePayload {
        version: PAYLOAD_VERSION,
        identity_seed_hex: hex::encode(secrets.identity_seed),
        networks: secrets.networks.clone(),
        auth: secrets.auth.clone(),
        relay_auth: secrets.relay_auth.clone(),
    };
    let sealed = out.join("sealed");
    std::fs::create_dir_all(&sealed).unwrap();
    let clear = serde_json::to_vec_pretty(&payload).unwrap();
    std::fs::write(sealed.join("secrets.json"), clear).unwrap();
    std::fs::copy(coordinator.state_file(), sealed.join("state.json")).unwrap();
    set_platform_sealer(std::sync::Arc::new(Sealer));
    for tier in [
        SealTier::Tpm,
        SealTier::Keystore,
        SealTier::Keychain,
        SealTier::Derived,
        SealTier::Plaintext,
    ] {
        let paths = StatePaths::from_dir(sealed.join(tier.as_str()));
        paths.ensure().unwrap();
        seal_secrets(&paths, &secrets, tier).unwrap();
        assert_eq!(load_secrets(&paths).unwrap().1, tier);
    }
}
