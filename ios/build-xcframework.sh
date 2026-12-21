#!/usr/bin/env bash
set -euo pipefail

# Build libtunnet_mobile.a for iOS device (arm64) and Simulator (arm64) and
# package both slices with the C header into ios/TunnetMobileFFI.xcframework.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/TunnetMobileFFI.xcframework"
HEADERS_DIR="${SCRIPT_DIR}/Headers"

# Rust defaults to iOS 10, which lacks ___chkstk_darwin.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

DEVICE_TARGET="aarch64-apple-ios"
SIM_TARGET="aarch64-apple-ios-sim"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

CARGO_FLAGS=(--release --locked -p tunnet-mobile)
if [[ "${TUNNET_IOS_NO_DEFAULT_FEATURES:-0}" == "1" ]]; then
    CARGO_FLAGS+=(--no-default-features)
fi

echo "Building tunnet-mobile for ${DEVICE_TARGET} (iOS >= ${IPHONEOS_DEPLOYMENT_TARGET})..."
(cd "${REPO_ROOT}" && cargo build "${CARGO_FLAGS[@]}" --target "${DEVICE_TARGET}")

echo "Building tunnet-mobile for ${SIM_TARGET} (iOS >= ${IPHONEOS_DEPLOYMENT_TARGET})..."
(cd "${REPO_ROOT}" && cargo build "${CARGO_FLAGS[@]}" --target "${SIM_TARGET}")

DEVICE_LIB="${TARGET_DIR}/${DEVICE_TARGET}/release/libtunnet_mobile.a"
SIM_LIB="${TARGET_DIR}/${SIM_TARGET}/release/libtunnet_mobile.a"

test -f "${DEVICE_LIB}" || { echo "missing ${DEVICE_LIB}" >&2; exit 1; }
test -f "${SIM_LIB}" || { echo "missing ${SIM_LIB}" >&2; exit 1; }

rm -rf "${OUT_DIR}"

xcodebuild -create-xcframework \
    -library "${DEVICE_LIB}" -headers "${HEADERS_DIR}" \
    -library "${SIM_LIB}" -headers "${HEADERS_DIR}" \
    -output "${OUT_DIR}"

echo "Built ${OUT_DIR}"
