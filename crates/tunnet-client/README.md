# tunnet-client

Typed HTTP client for the Tunnet Local Management API (`/v1/...`).

Talk to a running `tunnetd` over a machine-local Unix socket (or Windows named pipe) using [`TunnetClient`](https://docs.rs/tunnet-client/latest/tunnet_client/struct.TunnetClient.html). JSON types are shared with the daemon via [`tunnet-common`](https://docs.rs/tunnet-common).

```rust
use tunnet_client::TunnetClient;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let client = TunnetClient::connect();
    let status = client.status(true).await?;
    println!("{} @ {}", status.hostname, status.ip);
    Ok(())
}
```

## Which daemon

On Unix, `TunnetClient::connect` looks for a socket in `$TUNNET_RUNTIME_DIR`, `/run/tunnet` and then `/tmp`. On Windows it opens the pipe of the daemon. Before it sends anything, it checks who listens on that connection: root, SYSTEM, an administrator or your own account. Anyone else is refused, and the error says who it is. Root only accepts root.

To choose the daemon yourself, set `TUNNET_API_PATH` or use `TunnetClient::with_path`. The client then looks nowhere else. On Unix, it talks to whoever listens there. On Windows, the path is that of a pipe on this machine, such as `\\.\pipe\tunnetd`, or of a file with the name of one, and the client checks who listens there too. You need this for a daemon outside your container if the container has its own user namespace, because Linux does not say there which account the daemon runs as.

## Sending files

`transfers_send` opens the file or directory in your process and streams it to the daemon, so it sends only what your user may read. Relative paths are resolved in your working directory, and links inside a directory are skipped. If a file changes during the upload, the call fails and nothing is offered to the peer.

```rust
client.transfers_send("photos".as_ref(), "laptop", None).await?;
```

The daemon never opens a path that a client names. `validate_config` takes the contents of the configuration for the same reason. The wire format is described in [`tunnet_common::upload`](https://docs.rs/tunnet-common/latest/tunnet_common/upload/).

## License

Apache-2.0. See the repository [LICENSE](../../LICENSE).
