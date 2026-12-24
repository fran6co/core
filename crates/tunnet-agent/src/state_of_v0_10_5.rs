//! State directories that v0.10.5 itself wrote. See `generate.sh` next to them.

#[cfg(not(windows))]
use std::collections::BTreeMap;
use std::path::Path;

use tunnet_core::StatePaths;

macro_rules! archive {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../tunnet-core/tests/fixtures/state-v0.10.5/",
            $name,
            ".tar.gz"
        ))
        .as_slice()
    };
}

/// Puts the state of `node` in `dir`: the `coordinator` of the network `home`,
/// its `member`, or a `managed` node.
pub(crate) fn unpack(node: &str, dir: &Path) {
    let archive = match node {
        "coordinator" => archive!("coordinator"),
        "member" => archive!("member"),
        "managed" => archive!("managed"),
        _ => panic!("no state of a {node}"),
    };
    let unpacked = tempfile::tempdir().unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(archive))
        .unpack(unpacked.path())
        .unwrap();
    std::fs::create_dir_all(dir).unwrap();
    for entry in std::fs::read_dir(unpacked.path().join(node)).unwrap() {
        let entry = entry.unwrap();
        std::fs::rename(entry.path(), dir.join(entry.file_name())).unwrap();
    }
}

/// Those of its files that this version writes too, or replaces.
#[cfg(not(windows))]
pub(crate) fn files(paths: &StatePaths) -> BTreeMap<&'static str, Vec<u8>> {
    let names = ["state.json", "state.enc", "state.enc.meta"];
    let read = |name| Some((name, std::fs::read(paths.root().join(name)).ok()?));
    names.into_iter().filter_map(read).collect()
}

/// Every file in `dir` that is called as if it held secrets, wherever it is.
#[cfg(not(windows))]
pub(crate) fn copies_of_secrets(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut waiting = vec![dir.to_path_buf()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.to_string_lossy().contains("state.enc") {
                let relative = path.strip_prefix(dir).unwrap();
                found.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    found
}

/// The same secrets, sealed with a key that the Keychain gives only to v0.10.5.
#[cfg(not(windows))]
pub(crate) fn seal_with_keychain(paths: &StatePaths) {
    write_secrets(
        paths.root(),
        include_bytes!("../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/keychain/state.enc"),
        include_bytes!(
            "../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/keychain/state.enc.meta"
        ),
    );
}

/// The same secrets, sealed with a key that needs a `PlatformSealer`.
pub(crate) fn seal_with_keystore(paths: &StatePaths) {
    write_secrets(
        paths.root(),
        include_bytes!("../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/keystore/state.enc"),
        include_bytes!(
            "../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/keystore/state.enc.meta"
        ),
    );
}

fn write_secrets(dir: &Path, state_enc: &[u8], meta: &[u8]) {
    std::fs::write(dir.join("state.enc"), state_enc).unwrap();
    std::fs::write(dir.join("state.enc.meta"), meta).unwrap();
}

/// Puts a program at `path` that stands in for `tunnetd` of v0.10.5. Its last
/// word is what [`crate::update_host::test_support`] takes for its version.
#[cfg(not(windows))]
pub(crate) fn install_stand_in(path: &Path) {
    let tests = std::env::current_exe().unwrap();
    let dir = path.parent().unwrap();
    let name = path.file_name().unwrap().to_str().unwrap();
    let run = format!(
        "exec '{}' --exact state_of_v0_10_5::stand_in_for_tunnetd --ignored\n# old",
        tests.display()
    );
    crate::update_host::test_support::write_program(dir, name, &run);
}

/// Does what `tunnetd` of v0.10.5 does with only secrets in its state directory:
/// it starts without a network, and `tunnet logout` makes it save them again.
#[cfg(not(windows))]
#[test]
#[ignore = "a program that other tests start"]
fn stand_in_for_tunnetd() {
    use std::io::{Read, Write};

    let variable = |name| std::env::var(name).ok();
    let Some(socket) = variable("TUNNET_API_PATH") else {
        return;
    };
    let dir = variable("TUNNET_STATE_DIR").unwrap();
    let dir = Path::new(&dir);
    // It takes no other word for this, and would start a network with the other.
    assert_eq!(variable("TUNNET_NO_ENCRYPT_STATE").as_deref(), Some("true"));
    assert!(!dir.join("state.json").exists());

    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let (mut client, _) = listener.accept().unwrap();
    let mut request = [0; 1024];
    let length = client.read(&mut request).unwrap();
    assert!(request[..length].starts_with(b"POST /v1/auth/logout HTTP/1.1\r\n"));
    write_secrets(
        dir,
        include_bytes!("../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/plaintext/state.enc"),
        include_bytes!(
            "../../tunnet-core/tests/fixtures/state-v0.10.5/sealed/plaintext/state.enc.meta"
        ),
    );
    client
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        .unwrap();
    // Until it is stopped.
    std::thread::sleep(std::time::Duration::from_secs(60));
}
