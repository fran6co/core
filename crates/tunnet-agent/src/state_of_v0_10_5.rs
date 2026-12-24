//! State directories that v0.10.5 itself wrote. See `generate.sh` next to them.

#[cfg(not(windows))]
use std::collections::BTreeMap;
use std::path::Path;

#[cfg(not(windows))]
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
