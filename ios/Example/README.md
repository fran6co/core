# TunnetExample (iOS Mesh-Only Test App)

A minimal SwiftUI app that runs the Tunnet agent in-process with no Network Extension and no TUN device. It exists to test on a real iPhone with a free Apple ID: joining a Direct network, discovering peers across NAT, running QUIC mesh pings (reporting latency and direct/relay path), and measuring resident memory (`phys_footprint`).

## Limits

- **No VPN / TUN:** mesh-only mode skips TUN creation. Traffic from other apps is not routed into Tunnet.
- **Foreground only:** iOS suspends an ordinary app shortly after it leaves the foreground, which drops mesh connections.
- **Free Apple ID sideloading limits:** apps expire after 7 days unless re-signed, at most 3 sideloaded apps can be active at once (including SideStore/AltStore itself), and at most 10 App IDs can be registered per 7-day window.

## 1. Download the unsigned `.ipa` from CI

Every CI run of the `iOS library` job builds `TunnetExample` for the iOS Simulator and packages an unsigned device `.ipa` as an artifact (`tunnet-ios-example-ipa`, retained for 14 days).

Download it from the GitHub Actions run page in the browser, or with the GitHub CLI:

```sh
gh run list -R tunnetio/core --workflow ci.yml --limit 5
gh run download <run-id> -R tunnetio/core -n tunnet-ios-example-ipa
```

That downloads `TunnetExample-unsigned.ipa`.

## 2. Sideload from Linux with a free Apple ID

Because Apple requires a USB pairing file and Anisette authentication to sign and install an `.ipa`, you need a one-time setup from Linux over USB. Make sure `usbmuxd` is installed and running on your Linux machine before plugging in the iPhone.

### Option A: SideStore + iloader (recommended)

[SideStore](https://docs.sidestore.io/docs/installation/install) re-signs apps directly on the iPhone using a local loopback VPN (LocalDevVPN), so after the one-time USB setup you do not need a computer to refresh every 7 days.

1. Download [iloader](https://github.com/nab138/iloader) (Linux AppImage/binary from GitHub Releases). `iloader` is the desktop tool recommended by SideStore docs; it installs SideStore and imports the device pairing file in one flow.
2. Connect the iPhone over USB, unlock it, and tap Trust if prompted.
3. Open `iloader`, sign in with your free Apple Account, select your iPhone, and choose **Install SideStore (Stable)**.
4. On the iPhone:
   - Trust the developer certificate in **Settings > General > VPN & Device Management**.
   - Enable **Settings > Privacy & Security > Developer Mode** (the device restarts).
   - Install and connect **LocalDevVPN** (per the [SideStore install guide](https://docs.sidestore.io/docs/installation/install)).
   - Open **SideStore**, sign in with the same Apple Account, and refresh SideStore once.
5. Copy `TunnetExample-unsigned.ipa` onto the iPhone (Files app, AirDrop alternative, or local HTTP server), open it in SideStore, and install it. SideStore rewrites the bundle ID (`io.github.wighawag.tunnetexample`) to match your Apple Account and signs the app.

If you prefer generating the pairing file separately from the command line, [jitterbugpair](https://github.com/osy/Jitterbug) also produces a `.mobiledevicepairing` file on Linux over USB (`chmod +x ./jitterbugpair && ./jitterbugpair` while the iPhone is unlocked).

### Option B: Direct install with AltServer-Linux (or AltStore)

If you only want a one-off install over USB without keeping SideStore on the phone:

1. Use [AltServer-Linux](https://github.com/NyaMisty/AltServer-Linux) together with `usbmuxd` and an Anisette server (for example `anisette-v3-server`, as documented in the AltServer-Linux README).
2. Install `TunnetExample-unsigned.ipa` directly over USB with `AltServer -u <udid> -a <apple-id> -p <password> TunnetExample-unsigned.ipa` (or install AltStore first and install the `.ipa` from AltStore).

## Building locally (macOS)

```sh
./ios/build-xcframework.sh
brew install xcodegen
cd ios/Example
xcodegen generate
open TunnetExample.xcodeproj
```

To change the bundle ID, edit `PRODUCT_BUNDLE_IDENTIFIER` in `ios/Example/project.yml` and re-run `xcodegen generate`.
