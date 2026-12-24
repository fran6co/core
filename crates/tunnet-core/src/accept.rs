//! Accepting connections for as long as there is a listener.

use std::io::ErrorKind;
use std::time::Duration;

const PAUSE: Duration = Duration::from_secs(1);

/// The next connection that `accept` returns. `listener` is its name in the log.
///
/// An error does not end the wait. Most come back at once, such as that no file
/// handle is left, so this pauses after each. Dropping the future ends the pause
/// as well.
pub async fn next_connection<T, E, F>(listener: &str, mut accept: impl FnMut() -> F) -> T
where
    F: Future<Output = Result<T, E>>,
    E: Into<anyhow::Error>,
{
    loop {
        let error = match accept().await {
            Ok(connection) => return connection,
            Err(error) => error.into(),
        };
        if concerns_one_connection(&error) {
            tracing::debug!(
                ?error,
                listener,
                "a connection ended before it was accepted"
            );
            continue;
        }
        tracing::warn!(?error, listener, "cannot accept connections");
        tokio::time::sleep(PAUSE).await;
    }
}

/// Whoever opened it must not be able to delay the others.
fn concerns_one_connection(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<std::io::Error>();
    error.is_some_and(|error| {
        matches!(
            error.kind(),
            ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
        )
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use tokio::time::Instant;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_a_connection_that_went_away_causes_no_pause() {
        let mut results = [
            Err(io::Error::from(ErrorKind::ConnectionAborted)),
            Err(io::Error::from(ErrorKind::ConnectionReset)),
            Err(io::Error::other("no file handle is left")),
            Err(io::Error::other("no file handle is left")),
            Ok("a connection"),
        ]
        .into_iter();
        let started = Instant::now();

        let accepted = next_connection("test", || std::future::ready(results.next().unwrap()));

        assert_eq!(accepted.await, "a connection");
        assert_eq!(started.elapsed(), 2 * PAUSE);
    }
}
