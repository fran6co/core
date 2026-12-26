# Tunnet core

[![badge](https://shieldcn.dev/badge/Read%20the%20Docs-abcde3.svg?variant=ghost&logo=readthedocs)](https://docs.tunnet.io)
[![badge](https://shieldcn.dev/badge/Join%20Discord.svg?brand=discord)](https://discord.gg/y5bNc3MYKz)

The peer-to-peer core of [Tunnet](https://github.com/tunnetio/Tunnet): an encrypted mesh network built on [iroh](https://github.com/n0-computer/iroh). Machines join a network, get an overlay IP and a hostname, and talk directly to each other, through NAT, with relays only as a fallback. No coordination server is needed ([Direct mode](https://docs.tunnet.io/modes/direct/)).

This repository holds:

| Crate | What it is |
|---|---|
| `tunnet-agent` | `tunnetd`, the mesh daemon (TUN device, routing, DNS, SSH, serve and tunnel endpoints, Local API) |
| `tunnet-cli` | `tunnet`, the command-line client |
| `tunnet-core` | the mesh runtime shared by the daemon, the SDK and mobile |
| `tunnet` | Rust SDK to embed a mesh node in an application |
| `tunnet-node-napi`, `packages/tunnet` | the Node.js SDK (`@tunnet/sdk` and its `tunnet` alias on npm) |
| `tunnet-mobile` | the native library used by the mobile apps |
| `android/` | the Android library hosting `tunnet-mobile` (VpnService, JNI, Keystore); see [android/README.md](android/README.md) |
| `ios/` | `TunnetKit`, the Swift package hosting `tunnet-mobile` (packet tunnel provider, C ABI wrapper, Keychain), and a mesh-only example app; the VPN is not yet tested on a device, see [ios/README.md](ios/README.md) |
| `tunnet-common`, `tunnet-client` | wire types and the Local API client |
| `tunnet-service`, `tunnet-update` | OS service integration and self-update |
| `tunnet-posture`, `tunnet-policy-engine`, `tunnet-policy-napi` | used by Managed mode (see below) |

The managed product (control plane, dashboard, edge, operator, desktop and mobile apps) lives in [tunnetio/Tunnet](https://github.com/tunnetio/Tunnet) and builds on released versions of this repository. Managed mode support in the agent is behind the `managed` cargo feature, on by default; see [CONTRIBUTING.md](CONTRIBUTING.md) for the feature matrix.

## Install

```bash
# Linux / macOS
curl -fsSL https://get.tunnet.io | sh
```

```powershell
# Windows (PowerShell as Administrator)
irm https://get.tunnet.io | iex
```

Then create a network on one machine and join it from another:

```bash
# first machine
sudo tunnet create --name home
sudo tunnet service start
sudo tunnet invite home    # prints an invite code

# other machine
sudo tunnet join <INVITE_CODE>
sudo tunnet service start
```

On a single-user machine, let your account run `tunnet invite`, admit peers and manage the firewall and policy without `sudo`:

```bash
sudo tunnet service install --operator "$USER"   # or: curl -fsSL https://get.tunnet.io | sh -s -- --operator "$USER"
```

This adds the account to `[local_api] admin_users` in `tunnet.toml`. Create, join, enroll, reset, replacing the node's identity and changing the send settings still need elevation.

On Linux and macOS the state is in `/var/lib/tunnet`. Other accounts of the computer can read only the SSH host keys of peers and the files you received there.

On Windows the programs and the state are in `%ProgramFiles%\Tunnet`. An update from a version that used `%ProgramData%\tunnet` takes over its networks and then deletes what it left there, except the files you received, which stay in `%ProgramData%\tunnet\inbox`. If the first start of the new version fails, the earlier one runs again with the state it had before the update. If the earlier service was uninstalled before, its networks are not taken over by themselves; `tunnet service install --take-over` says what to check and keeps them. Blocks that `tunnet ssh config` wrote with the earlier version have to be written again. A state directory that you chose yourself stays where it is, but only administrators may have access to it. Otherwise Tunnet does not start or update, and prints the commands that change this.

See the [Direct quick start](https://docs.tunnet.io/guide/quickstart-direct) and the [CLI reference](https://docs.tunnet.io/cli/).

## Build from source

```bash
cargo build --release -p tunnet-agent -p tunnet-cli
```

Direct-only, without Managed mode:

```bash
cargo build --release -p tunnet-agent --no-default-features --features daemon-base,host-dns
cargo build --release -p tunnet-cli --no-default-features
```

## License

Each crate declares its license in its `Cargo.toml`: MPL-2.0 for the runtime, agent, SDKs, mobile crates, the Android library and the iOS package, Apache-2.0 for `tunnet-common`, `tunnet-client`, `tunnet-cli`, `tunnet-policy-engine`, `tunnet-policy-napi` and the install scripts. The license texts are in [`licenses/`](licenses/). See [LICENSE](LICENSE) and [TRADEMARKS.md](TRADEMARKS.md).
