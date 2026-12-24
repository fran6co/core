//! Rewrite the Tunnet `known_hosts` file from peer membership host keys.

use std::path::Path;

use anyhow::Context;

/// Build a single OpenSSH known_hosts line for a peer.
///
/// `openssh_pubkey` is `ssh-ed25519 AAAA... [comment]`.
pub fn known_hosts_line(hosts: &[&str], openssh_pubkey: &str) -> Option<String> {
    let key = openssh_pubkey.trim();
    if key.is_empty() || hosts.is_empty() {
        return None;
    }
    let mut parts = key.split_whitespace();
    let key_type = parts.next()?;
    let key_data = parts.next()?;
    if key_type.is_empty() || key_data.is_empty() {
        return None;
    }
    let mut host_list = Vec::new();
    for h in hosts {
        let h = h.trim();
        if !h.is_empty() && !host_list.iter().any(|x: &String| x == h) {
            host_list.push(h.to_string());
        }
    }
    if host_list.is_empty() {
        return None;
    }
    Some(format!("{} {} {}", host_list.join(","), key_type, key_data))
}

/// Creates the directory of the `known_hosts` file. On Windows only the service
/// does: it refuses a state directory that belongs to another account.
pub fn create_state_dir(state_dir: &Path) -> std::io::Result<()> {
    if cfg!(windows) {
        return Ok(());
    }
    tunnet_common::persistence::create_state_dir(state_dir)
}

/// Upsert one peer's host key into an existing known_hosts file (gossip path).
pub fn upsert_known_hosts_entry(
    state_dir: &Path,
    hosts: &[&str],
    openssh_pubkey: &str,
) -> anyhow::Result<()> {
    let Some(new_line) = known_hosts_line(hosts, openssh_pubkey) else {
        return Ok(());
    };
    let path = state_dir.join("known_hosts");
    create_state_dir(state_dir)?;

    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let host_set: std::collections::HashSet<&str> = hosts.iter().copied().collect();
    let mut kept = Vec::new();
    for line in existing.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            kept.push(line.to_string());
            continue;
        }
        let Some((host_field, _)) = line.split_once(char::is_whitespace) else {
            kept.push(line.to_string());
            continue;
        };
        let overlaps = host_field.split(',').any(|h| host_set.contains(h));
        if !overlaps {
            kept.push(line.to_string());
        }
    }
    kept.push(new_line);
    kept.sort();
    kept.dedup();
    let mut body = kept.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    tunnet_common::persistence::atomic_write_shared(&path, body)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The service refuses a state directory that belongs to someone else.
    #[cfg(windows)]
    #[test]
    fn a_client_does_not_make_the_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("tunnet");

        let written = upsert_known_hosts_entry(&state_dir, &["db"], "ssh-ed25519 AAAA");

        assert!(!state_dir.exists(), "made by the client: {written:?}");
        assert!(written.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn others_cannot_list_a_state_directory_that_a_client_makes() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("lib").join("tunnet");
        let mode = |dir: &Path| dir.metadata().unwrap().mode() & 0o777;
        let ordinary_dir = dir.path().join("ordinary");
        std::fs::create_dir(&ordinary_dir).unwrap();
        let umask_allows = mode(&ordinary_dir);

        create_state_dir(&state_dir).unwrap();

        assert_eq!(mode(&state_dir), 0o711 & umask_allows);
        assert_eq!(mode(state_dir.parent().unwrap()), umask_allows);
    }

    #[test]
    fn formats_known_hosts_line() {
        let line = known_hosts_line(
            &["db", "db.tunnet", "10.21.0.2"],
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample comment",
        )
        .unwrap();
        assert!(
            line.starts_with("db,db.tunnet,10.21.0.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample")
        );
    }
}
