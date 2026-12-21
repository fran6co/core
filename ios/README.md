# TunnetKit (iOS)

> **Status: groundwork, not yet run on a device.** CI builds the XCFramework and runs the unit tests in the iOS Simulator. Signing, Network Extension and Keychain entitlements, the live packet tunnel and the extension's memory use (iOS caps packet-tunnel extensions at about 50 MB) are untested until a signed build runs on an iPhone.

The iOS host for `tunnet-mobile`: a Swift package (`TunnetKit`) bundling the Rust static library as `TunnetMobileFFI.xcframework`, a Swift wrapper (`TunnetNative`), Keychain DEK sealing (`TunnetKeychain`), WireGuard-style `utun` descriptor discovery (`UtunFileDescriptor`), and a base `NEPacketTunnelProvider` subclass (`TunnetPacketTunnelProvider`). An iOS app supplies only its UI and Network Extension target wiring.

## FFI Choice

`tunnet-mobile` exposes a small hand-written `extern "C"` ABI (`crates/tunnet-mobile/src/ios_ffi.rs`) with a `cbindgen`-compatible header (`ios/Headers/tunnet_mobile.h`) rather than UniFFI. The surface is eight functions and all structured payloads (`NativeResult` and `Snapshot`) are already protobuf bytes defined in `proto/tunnet/agent.proto` and shared with Android. Adding UniFFI would introduce a second serialization layer and bindgen toolchain for no structural benefit.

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
- **Typed snapshots.** `NativeResult.swift` hand-decodes the three-field result envelope to keep the package dependency-free; snapshots reach the app as raw bytes. Once Swift needs typed `Snapshot` fields (status notification, UI), generate them with SwiftProtobuf from `proto/tunnet/agent.proto` instead of extending the hand decoder.
