# TunnetKit (iOS)

> **Status: the mesh works on a real iPhone, the VPN is not yet tested on a device.** The [mesh-only example app](Example/README.md) ran on an iPhone 13 (iOS 18.3): it joined a Direct network and pinged peers over both direct and relay paths, using about 30 MB of memory (35 MB peak while joining), SwiftUI app included. Still untested on a device: the packet tunnel, the Network Extension and shared Keychain group entitlements it needs, and the extension's memory use (iOS caps packet-tunnel extensions at about 50 MB). CI builds the XCFramework and runs the unit tests in the iOS Simulator.

The iOS host for `tunnet-mobile`: a Swift package (`TunnetKit`) bundling the Rust static library as `TunnetMobileFFI.xcframework`, a Swift wrapper (`TunnetNative`), Keychain DEK sealing (`TunnetKeychain`), WireGuard-style `utun` descriptor discovery (`UtunFileDescriptor`), and a base `NEPacketTunnelProvider` subclass (`TunnetPacketTunnelProvider`). An iOS app supplies only its UI and Network Extension target wiring.

## FFI Choice

`tunnet-mobile` exposes a small hand-written `extern "C"` ABI (`crates/tunnet-mobile/src/ios_ffi.rs`) with a `cbindgen`-compatible header (`ios/Headers/tunnet_mobile.h`) rather than UniFFI. Structured lifecycle/command payloads (`NativeResult` and `Snapshot`) are protobuf bytes defined in `proto/tunnet/agent.proto` and shared with Android; `tunnet_mobile_ping_peer` returns a small `#[repr(C)]` struct (`TunnetPingResult`) so an iOS-only diagnostic call does not alter the shared proto schema. Adding UniFFI would introduce a second serialization layer and bindgen toolchain for no structural benefit.

## Mesh-only test app

To test iroh mesh connectivity, NAT traversal, QUIC ping, and memory usage on a physical iPhone without a paid Apple Developer account (no Network Extension), see `ios/Example/README.md`.

## Use from an app

1. Build the XCFramework on macOS:

```sh
./ios/build-xcframework.sh
```

2. Add `core/ios` as a local Swift Package dependency in Xcode and link `TunnetKit` into your Network Extension target (and containing app if needed).
3. Subclass `TunnetPacketTunnelProvider` in the Network Extension target and override `stateDirectoryURL()` (typically an App Group container), `deviceName()`, `keychainAccessGroup()`, and `onSnapshot(_:)`.

## Prerequisites

- macOS with Xcode 15 or newer (iOS 16+ deployment target)
- Rust targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`

`build-xcframework.sh` sets `IPHONEOS_DEPLOYMENT_TARGET=16.0` because Rust's default iOS 10 deployment target lacks `___chkstk_darwin`.

## Build and test

```sh
./ios/build-xcframework.sh
cd ios
xcodebuild test \
  -scheme TunnetKit \
  -destination 'platform=iOS Simulator,name=iPhone 16' \
  CODE_SIGNING_ALLOWED=NO
```

Unit tests cover protobuf `NativeResult` decoding, `VpnTunnelSpec` validation and `NEPacketTunnelNetworkSettings` construction, AES-256-GCM wrapping logic in `TunnetKeychain`, and `UtunFileDescriptor` layout and descriptor duplication. Live `NEPacketTunnelProvider` execution, kernel `utun` packet flow, and Keychain entitlements require a signed build on a physical iOS device and cannot be exercised in the iOS Simulator.

## Known follow-ups

- **Logging.** The agent logs with `tracing` to stderr, which a Network Extension discards. Route it to `os_log` (for example `tracing-oslog`) so device logs are readable with Console or `idevicesyslog`.
- **Typed snapshots.** `AgentSnapshot.swift` decodes `tunnet.agent.Snapshot` using the same zero-dependency `ProtoCursor` as `NativeResult.swift`, keeping `TunnetKit` free of external SwiftPM dependencies. If the proto grows substantially, switch to SwiftProtobuf generated from `proto/tunnet/agent.proto`.
