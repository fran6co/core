//! Where to look for the daemon, and whether whoever listens there may be it.

use std::io;
use std::path::{Path, PathBuf};

use tunnet_common::local_api::named_api_path;

use crate::listener::Caller;
use crate::transport::{ClientStream, connect, is_busy};

/// Where a client finds the daemon.
#[derive(Clone, Debug)]
pub(crate) struct Daemon {
    /// The path that the user of this client named. Nobody listens anywhere else.
    /// On Unix, whoever listens there is the daemon.
    pub(crate) named: Option<PathBuf>,
    /// Where a daemon usually listens. Other accounts may listen there too.
    pub(crate) places: Vec<PathBuf>,
    pub(crate) caller: fn() -> io::Result<Caller>,
}

#[derive(Debug)]
pub(crate) enum ConnectError {
    NotRunning,
    /// Whoever listens is busy, or must not get what this client sends.
    Unusable(String),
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
            #[cfg(windows)]
            tunnet_common::local_api::ensure_local_pipe(path)
                .map_err(|error| ConnectError::Unusable(error.to_string()))?;
            let stream = reach(path).await?;
            // Anyone can take the name of a pipe while the daemon is down.
            if cfg!(windows) {
                return self.trusted(path, stream);
            }
            return Ok(stream);
        }
        let mut silent = Vec::new();
        let mut refusals = Vec::new();
        for place in &self.places {
            let reached = reach(place).await;
            match reached.and_then(|stream| self.trusted(place, stream)) {
                Ok(stream) => return Ok(stream),
                Err(ConnectError::Unusable(reason)) => refusals.push(reason),
                Err(ConnectError::NotRunning) => {
                    silent.push(format!("no daemon answers at {}", place.display()));
                }
            }
        }
        if refusals.is_empty() {
            return Err(ConnectError::NotRunning);
        }
        refusals.append(&mut silent);
        Err(ConnectError::Unusable(refusals.join("; ")))
    }

    fn trusted(&self, place: &Path, stream: ClientStream) -> Result<ClientStream, ConnectError> {
        let caller = (self.caller)().map_err(anyhow::Error::from);
        match caller.and_then(|caller| caller.check(&stream)) {
            Ok(()) => Ok(stream),
            Err(reason) => Err(ConnectError::Unusable(format!(
                "refused to talk to {}: {reason:#}",
                place.display()
            ))),
        }
    }
}

async fn reach(place: &Path) -> Result<ClientStream, ConnectError> {
    connect(place).await.map_err(|error| {
        if is_busy(&error) {
            let place = place.display();
            ConnectError::Unusable(format!("the daemon at {place} is busy; try again"))
        } else {
            ConnectError::NotRunning
        }
    })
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
