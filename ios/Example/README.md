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

Because Apple requires a USB pairing file and Anisette authentication to sign and install an `.ipa`, the install goes over USB from a Linux machine. Make sure `usbmuxd` is installed and running on your Linux machine before plugging in the iPhone.

### Option A: iloader (recommended)

[iloader](https://github.com/nab138/iloader) signs the `.ipa` with your Apple Account and installs it over USB. Repeat the import every 7 days, when the signature expires.

1. Download iloader (Linux AppImage/binary from GitHub Releases).
2. Connect the iPhone over USB, unlock it, and tap Trust if prompted.
3. Open iloader, sign in with your free Apple Account, select your iPhone, and import `TunnetExample-unsigned.ipa`.
4. On the iPhone:
   - Trust the developer certificate in **Settings > General > VPN & Device Management**.
   - Enable **Settings > Privacy & Security > Developer Mode** (the device restarts). The entry only appears once a developer-signed app is installed.
   - Open **TunnetExample** and allow Local Network access when prompted, so peers on the same LAN can connect directly.

### Option B: SideStore (refresh without a computer)

[SideStore](https://docs.sidestore.io/docs/installation/install) re-signs apps on the iPhone itself using a local loopback VPN (LocalDevVPN), so you do not need a computer to refresh every 7 days.

1. In iloader, choose **Install SideStore (Stable)** instead of importing the `.ipa`. This also imports the device pairing file.
2. Trust the certificate and enable Developer Mode as in Option A.
3. Install and connect **LocalDevVPN** (per the [SideStore install guide](https://docs.sidestore.io/docs/installation/install)).
4. Open **SideStore**, sign in with the same Apple Account, and refresh SideStore once.
5. Copy `TunnetExample-unsigned.ipa` onto the iPhone (Files app or local HTTP server), open it in SideStore, and install it. SideStore rewrites the bundle ID (`io.github.wighawag.tunnetexample`) to match your Apple Account and signs the app.

## Building locally (macOS)

```sh
./ios/build-xcframework.sh
brew install xcodegen
cd ios/Example
xcodegen generate
open TunnetExample.xcodeproj
```

To change the bundle ID, edit `PRODUCT_BUNDLE_IDENTIFIER` in `ios/Example/project.yml` and re-run `xcodegen generate`.
