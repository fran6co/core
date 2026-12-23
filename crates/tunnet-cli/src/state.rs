//! Minimal read-only view of `state.json` for offline `tunnet status`.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tunnet_service::{resolve_state_dir, system_state_dir};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct StatePaths {
    pub dir: PathBuf,
}

impl StatePaths {
    pub fn resolve(state_dir: Option<&str>) -> Self {
        Self {
            dir: if let Some(s) = state_dir {
                resolve_state_dir(Some(s))
            } else if let Ok(s) = std::env::var("TUNNET_STATE_DIR") {
                resolve_state_dir(Some(&s))
            } else {
                system_state_dir()
            },
        }
    }

    pub fn system_dir() -> PathBuf {
        system_state_dir()
    }

    pub fn state_file(&self) -> PathBuf {
        self.dir.join("state.json")
    }
}

/// Mirrors `tunnet_core::PersistedState` wire shape (`{"mode":"managed"|\"direct\", ...}`).
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum PersistedState {
    Managed(ManagedState),
    Direct { networks: Vec<DirectState> },
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManagedState {
    pub network_name: String,
    pub network_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectState {
    pub network_name: String,
    pub network_id: Uuid,
    pub hostname: String,
    pub self_record: DirectMemberRecord,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectMemberRecord {
    pub ipv4: Ipv4Addr,
}

impl DirectState {
    pub fn assigned_ipv4(&self) -> Ipv4Addr {
        self.self_record.ipv4
    }
}

impl PersistedState {
    pub fn mode(&self) -> &'static str {
        match self {
            PersistedState::Managed(_) => "Managed",
            PersistedState::Direct { .. } => "Direct",
        }
    }
}

/// What this account can tell about the daemon's state from its file.
pub enum LocalState {
    Missing,
    /// Only administrators may read it. It holds the content key of a Direct
    /// network.
    Unreadable,
    Known(PersistedState),
}

impl LocalState {
    pub fn read(paths: &StatePaths) -> anyhow::Result<Self> {
        match std::fs::read(paths.state_file()) {
            Ok(state) => Ok(Self::Known(serde_json::from_slice(&state)?)),
            Err(error) => match error.kind() {
                std::io::ErrorKind::NotFound => Ok(Self::Missing),
                std::io::ErrorKind::PermissionDenied => Ok(Self::Unreadable),
                _ => Err(error.into()),
            },
        }
    }
}

pub fn known_hosts_path(state_dir: &Path) -> PathBuf {
    state_dir.join("known_hosts")
}
