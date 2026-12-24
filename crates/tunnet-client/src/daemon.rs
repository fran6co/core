//! Where to look for the daemon, and whether whoever listens there may be it.

use std::io;
use std::path::{Path, PathBuf};

use tunnet_common::local_api::named_api_path;

use crate::listener::Caller;
use crate::transport::{ClientStream, connect};

/// Where a client finds the daemon.
#[derive(Clone, Debug)]
pub(crate) struct Daemon {
    /// The path that the user of this client named. Whoever listens there is
    /// the daemon, and nobody else is.
    pub(crate) named: Option<PathBuf>,
    /// Where a daemon usually listens. Other accounts may listen there too.
    pub(crate) places: Vec<PathBuf>,
    pub(crate) caller: fn() -> io::Result<Caller>,
}

#[derive(Debug)]
pub(crate) enum ConnectError {
    NotRunning,
    /// Nobody listens but someone who must not get what this client sends.
    Refused(String),
}

impl Daemon {
    pub(crate) fn usual() -> Self {
        Self {
            named: named_api_path(),
            places: usual_places(),
            caller: Caller::current,
        }
    }

    pub(crate) fn at(path: PathBuf) -> Self {
        Self {
            named: Some(path),
            ..Self::usual()
        }
    }

    /// Checks who listens on the very connection that it returns.
    pub(crate) async fn connect(&self) -> Result<ClientStream, ConnectError> {
        if let Some(path) = &self.named {
            let place = self.place_of(path);
            let stream = connect(&place).await;
            let stream = stream.map_err(|_| ConnectError::NotRunning)?;
            if leads_nowhere_else(path) {
                return Ok(stream);
            }
            return self.trusted(path, stream).map_err(ConnectError::Refused);
        }
        let mut silent = Vec::new();
        let mut refusals = Vec::new();
        for place in &self.places {
            match connect(place).await {
                Ok(stream) => match self.trusted(place, stream) {
                    Ok(stream) => return Ok(stream),
                    Err(refusal) => refusals.push(refusal),
                },
                Err(_) => silent.push(format!("no daemon answers at {}", place.display())),
            }
        }
        if refusals.is_empty() {
            return Err(ConnectError::NotRunning);
        }
        refusals.append(&mut silent);
        Err(ConnectError::Refused(refusals.join("; ")))
    }

    /// Where a named path leads.
    #[cfg(windows)]
    fn place_of(&self, path: &Path) -> PathBuf {
        let usual = || self.places.first().cloned().unwrap_or_default();
        tunnet_common::local_api::pipe_of(path).unwrap_or_else(usual)
    }

    #[cfg(not(windows))]
    fn place_of(&self, path: &Path) -> PathBuf {
        path.into()
    }

    fn trusted(&self, place: &Path, stream: ClientStream) -> Result<ClientStream, String> {
        let caller = (self.caller)().map_err(anyhow::Error::from);
        match caller.and_then(|caller| caller.check(&stream)) {
            Ok(()) => Ok(stream),
            Err(reason) => Err(format!(
                "refused to talk to {}: {reason:#}",
                place.display()
            )),
        }
    }
}

/// Whether [`connect`] goes where the user said. On Windows, a path is that of a
/// pipe or of a file with its name, and without the file the usual pipe is opened.
#[cfg(windows)]
fn leads_nowhere_else(path: &Path) -> bool {
    path.to_string_lossy().starts_with(r"\\.\pipe\")
        || std::fs::read_to_string(path).is_ok_and(|name| !name.trim().is_empty())
}

#[cfg(not(windows))]
fn leads_nowhere_else(_: &Path) -> bool {
    true
}

/// Nothing asks this yet.
#[cfg(test)]
pub(crate) fn is_same_pipe(a: &Path, b: &Path) -> bool {
    a == b
}

#[cfg(unix)]
fn usual_places() -> Vec<PathBuf> {
    let chosen = std::env::var_os("TUNNET_RUNTIME_DIR").map(PathBuf::from);
    let usual = ["/run/tunnet", "/tmp"].map(PathBuf::from);
    let dirs = chosen.into_iter().chain(usual);
    let mut places: Vec<_> = dirs.map(|dir| dir.join("tunnetd.sock")).collect();
    places.dedup();
    places
}

#[cfg(windows)]
fn usual_places() -> Vec<PathBuf> {
    vec![tunnet_common::local_api::PIPE.into()]
}

#[cfg(not(any(unix, windows)))]
fn usual_places() -> Vec<PathBuf> {
    vec![]
}
