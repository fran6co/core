//! Where to look for the daemon, and whether whoever listens there may be it.

use std::io;
use std::path::{Path, PathBuf};

use tunnet_common::local_api::named_api_path;

use crate::listener::Caller;
use crate::transport::{ClientStream, connect};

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
            let place = place_of(path)?;
            let stream = connect(&place).await;
            let stream = stream.map_err(|_| ConnectError::NotRunning)?;
            // A daemon on Windows listens on the same pipe whatever its user names,
            // and others may take it.
            if cfg!(windows) {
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

/// The one place that a named path leads to.
#[cfg(not(windows))]
fn place_of(path: &Path) -> Result<PathBuf, ConnectError> {
    Ok(path.into())
}

/// The one pipe that a named path leads to: itself, or the one named in that file.
#[cfg(windows)]
fn place_of(path: &Path) -> Result<PathBuf, ConnectError> {
    let shown = path.to_string_lossy();
    let is_slash = |c| matches!(c, '\\' | '/');
    // Reading a pipe as a file would let its owner act as this account.
    let name = if shown.chars().take(2).all(is_slash) {
        shown.into_owned()
    } else {
        let written = std::fs::read_to_string(path).unwrap_or_default();
        written.trim().to_owned()
    };
    if name.is_empty() {
        return Err(ConnectError::NotRunning);
    }
    if !is_local_pipe(&name) {
        let reason = format!(r"{name} is not a pipe of this machine, such as \\.\pipe\tunnetd");
        return Err(ConnectError::Refused(reason));
    }
    Ok(name.into())
}

/// Whether Windows can only look on this machine for a pipe of that name. The
/// owner of one elsewhere proves nothing: SYSTEM has the same SID everywhere.
#[cfg(any(windows, test))]
pub(crate) fn is_local_pipe(name: &str) -> bool {
    let name = name.strip_prefix(r"\\.\pipe\");
    name.is_some_and(|name| !name.is_empty() && !name.contains(['\\', '/']))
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
