//! Wait until the Local Management API is actually serving HTTP.
//!
//! SCM / systemd "running" only means the process exists. Ready means
//! `GET /v1/meta` succeeds over the named pipe / Unix socket.

use std::time::{Duration, Instant};

use tunnet_client::TunnetClient;

const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// On a thread of its own, because callers may already be in an async runtime.
fn meta_ready() -> anyhow::Result<String> {
    let ask = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let client = TunnetClient::connect();
            let meta = tokio::time::timeout(ANSWER_LIMIT, client.meta()).await??;
            Ok(meta.daemon_version)
        })
    };
    std::thread::spawn(ask)
        .join()
        .unwrap_or_else(|_| anyhow::bail!("the check for the Local API panicked"))
}

/// Block until `GET /v1/meta` succeeds, or fail after `timeout`. Returns the version
/// of the daemon.
pub fn wait_for_local_api(timeout: Duration) -> anyhow::Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let error = match meta_ready() {
            Ok(version) => return Ok(version),
            Err(error) => error,
        };
        if Instant::now() >= deadline {
            anyhow::bail!(
                "tunnetd Local API did not become ready within {}s (`GET /v1/meta`): {error:#}\n\
                 Check `tunnet status` or the service log under the state directory.",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
