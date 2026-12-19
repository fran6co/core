# tunnet-android

The Android host for `tunnet-mobile`: an Android library (`io.tunnet:tunnet-android`, package `io.tunnet.android`, resources under `io.tunnet.mobile.R`) with the `VpnService`, the JNI facade (`TunnetNative`), Keystore sealing, LAN and multicast handling, and the agent `.so` built from this workspace with cargo-ndk. An app supplies only its UI.

## Use from an app

Check out this repository (for example as a git submodule at `core/`), then in the app's `settings.gradle.kts`:

```kotlin
includeBuild("core/android")
```

and in the app module:

```kotlin
dependencies {
    implementation("io.tunnet:tunnet-android")
}
```

The library declares `TunnetVpnService` and its permissions in its manifest. Override the `app_name` string to name the VPN session and notification. The library ships consumer R8 rules for the classes the agent reaches over JNI.

## Prerequisites

- JDK 17 or newer
- Android SDK with `platforms;android-37.0` and NDK `30.0.16248370`
- `cargo-ndk` 4.1.2 (`cargo install cargo-ndk --version 4.1.2 --locked`)
- Rust targets `aarch64-linux-android` and `x86_64-linux-android`

Set `ANDROID_HOME` or `sdk.dir` in `local.properties`.

## Build and test

```sh
cd android
./gradlew testDebugUnitTest lintDebug assembleRelease
```

Debug variants build arm64-v8a and x86_64, release builds arm64-v8a. `-Ptunnet.abis=arm64-v8a` overrides the list. The agent always uses the Rust release profile: an unstripped debug agent is about 800 MB per ABI.
