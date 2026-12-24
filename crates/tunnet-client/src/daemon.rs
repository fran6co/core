//! Where to look for the daemon.

use std::io;
use std::path::PathBuf;

use crate::listener::Caller;
use crate::transport::{ClientStream, connect, default_api_path};

/// Where a client finds the daemon.
#[derive(Clone, Debug)]
pub(crate) struct Daemon {
    /// The path that the user of this client named.
    pub(crate) named: Option<PathBuf>,
    /// Where a daemon usually listens.
    pub(crate) places: Vec<PathBuf>,
    #[allow(dead_code)]
    pub(crate) caller: fn() -> io::Result<Caller>,
}

impl Daemon {
    pub(crate) fn usual() -> Self {
        let is_named = std::env::var("TUNNET_API_PATH").is_ok();
        Self {
            named: is_named.then(default_api_path),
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

    pub(crate) async fn connect(&self) -> io::Result<ClientStream> {
        let mut last = None;
        for place in self.named.iter().chain(&self.places) {
            match connect(place).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("there is nowhere to connect to")))
    }
}

#[cfg(unix)]
fn usual_places() -> Vec<PathBuf> {
    crate::transport::unix_api_candidates()
}

#[cfg(not(unix))]
fn usual_places() -> Vec<PathBuf> {
    vec![default_api_path()]
}
