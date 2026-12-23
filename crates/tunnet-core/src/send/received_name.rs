//! Which file names a peer may choose.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameRules {
    Unix,
    Windows,
}

impl NameRules {
    pub(crate) const LOCAL: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UnsafeName {}

/// Checks a `/`-separated name received from a peer, relative to the directory
/// it will be created in.
pub(crate) fn check_received_name(_name: &str, _rules: NameRules) -> Result<(), UnsafeName> {
    Ok(())
}
