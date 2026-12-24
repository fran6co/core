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
    /// the daemon, and nobody else is. On Windows, others may take the usual pipe
    /// also if it is named, and a daemon listens on no other.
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
            let place = place_of(path).ok_or(ConnectError::NotRunning)?;
            let stream = connect(&place).await;
            let stream = stream.map_err(|_| ConnectError::NotRunning)?;
            let is_usual = |usual: &PathBuf| is_same_pipe(usual, &place);
            if cfg!(windows) && self.places.iter().any(is_usual) {
                return self.trusted(&place, stream).map_err(ConnectError::Refused);
            }
            return Ok(stream);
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

/// The one place that a named path leads to, if any.
#[cfg(windows)]
fn place_of(path: &Path) -> Option<PathBuf> {
    tunnet_common::local_api::pipe_of(path)
}

#[cfg(not(windows))]
fn place_of(path: &Path) -> Option<PathBuf> {
    Some(path.into())
}

/// Windows ignores the case of a pipe's name, and there are several ways to write
/// what comes before it.
pub(crate) fn is_same_pipe(a: &Path, b: &Path) -> bool {
    let name = |path: &Path| {
        let path = path.to_string_lossy().to_lowercase();
        path.rsplit(['\\', '/']).next().map(str::to_owned)
    };
    name(a) == name(b)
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
