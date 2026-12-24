#!/bin/sh
# Tunnet installer - download from GitHub Releases, verify, install.
# Usage:
#   curl -fsSL https://get.tunnet.io | sh
#
# Environment:
#   TUNNET_REPO          Override repository (default: tunnetio/core)
#   TUNNET_INSTALL_DIR   Override install path (default: /usr/local/bin)
#   TUNNET_NO_SERVICE    Set to 1 to skip service installation
#   TUNNET_VERIFY        Set to 0 to skip checksum and attestation verification
set -eu

main() {

REPO="${TUNNET_REPO:-tunnetio/core}"
INSTALL_DIR="${TUNNET_INSTALL_DIR:-/usr/local/bin}"
VERSION=""
INSTALL_SERVICE="${TUNNET_NO_SERVICE:+0}"
INSTALL_SERVICE="${INSTALL_SERVICE:-1}"
VERIFY="${TUNNET_VERIFY:-1}"
BINS="tunnet tunnetd"
OPERATORS=""
GITHUB_API="${GITHUB_API:-https://api.github.com}"
GITHUB_DOWNLOAD="${GITHUB_DOWNLOAD:-https://github.com}"
CORE_CHANNEL_URL="${TUNNET_CORE_CHANNEL_URL:-https://get.tunnet.io/core/latest.json}"

RED=""
GREEN=""
YELLOW=""
BOLD=""
RESET=""

if [ -t 1 ]; then
  RED='\033[0;31m'
  GREEN='\033[0;32m'
  YELLOW='\033[0;33m'
  BOLD='\033[1m'
  RESET='\033[0m'
fi

info()  { printf "${GREEN}=>${RESET} %s\n" "$*"; }
warn()  { printf "${YELLOW}warning:${RESET} %s\n" "$*" >&2; }
die()   { printf "${RED}error:${RESET} %s\n" "$*" >&2; exit 1; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

usage() {
  cat <<EOF
Tunnet installer

Usage: install.sh [options]

Options:
  --version <tag>   Install a specific Core release (e.g. v1.0.0). Default: stable Core channel
  --install-dir <d> Binary install directory (default: ${INSTALL_DIR})
  --no-service      Skip systemd / launchd service unit
  --no-verify       Skip checksum and attestation verification
  --bins <list>     Space-separated binaries to install (default: tunnet tunnetd)
  --operator <user> Let this local account invite, admit peers and manage
                    firewall / policy without sudo (repeatable)
  -h, --help        Show this help

Environment:
  TUNNET_REPO         Repository to download from (default: tunnetio/core)
  TUNNET_INSTALL_DIR  Override install directory
  TUNNET_NO_SERVICE   Set to 1 to skip service installation
  TUNNET_VERIFY       Set to 0 to skip checksum and attestation verification
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [ $# -ge 2 ] || die "--install-dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --no-service)
      INSTALL_SERVICE=0
      shift
      ;;
    --no-verify)
      VERIFY=0
      shift
      ;;
    --bins)
      [ $# -ge 2 ] || die "--bins requires a value"
      BINS="$2"
      shift 2
      ;;
    --operator)
      [ $# -ge 2 ] || die "--operator requires a value"
      case "$2" in
        ""|*[!A-Za-z0-9._@-]*) die "--operator: invalid username: $2" ;;
      esac
      OPERATORS="${OPERATORS} $2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (try --help)"
      ;;
  esac
done

need_cmd uname
need_cmd tar
need_cmd mktemp

FETCH=""
FETCH_TO_FILE=""
if command -v curl >/dev/null 2>&1; then
  FETCH="curl -fsSL"
  FETCH_TO_FILE="curl -fsSL -o"
elif command -v wget >/dev/null 2>&1; then
  FETCH="wget -qO-"
  FETCH_TO_FILE="wget -qO"
else
  die "curl or wget is required"
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux)  ;;
  darwin) ;;
  *)      die "unsupported OS: $OS (use install.ps1 on Windows)" ;;
esac

case "$ARCH" in
  x86_64|amd64)  ARCH="x86_64" ;;
  aarch64|arm64)  ARCH="aarch64" ;;
  *)              die "unsupported architecture: $ARCH" ;;
esac

if [ "$OS" = "linux" ]; then
  LIBC="gnu"
  if [ -f /etc/alpine-release ]; then
    LIBC="musl"
  elif command -v ldd >/dev/null 2>&1; then
    case "$(ldd --version 2>&1 || true)" in
      *musl*) LIBC="musl" ;;
    esac
  fi
  TARGET="${ARCH}-unknown-linux-${LIBC}"
else
  TARGET="${ARCH}-apple-darwin"
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  elif command -v doas >/dev/null 2>&1; then
    SUDO="doas"
  else
    die "root required to install into ${INSTALL_DIR} (re-run as root or set --install-dir to a writable path)"
  fi
fi

resolve_latest_tag() {
  manifest="$($FETCH "$CORE_CHANNEL_URL")"
  version="$(printf '%s' "$manifest" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  [ -n "$version" ] || return 1
  printf 'v%s\n' "$version"
}

if [ -z "$VERSION" ]; then
  info "Resolving latest Core release…"
  VERSION="$(resolve_latest_tag)" || die "could not read the Core update channel"
  [ -n "$VERSION" ] || die "could not resolve latest Core version"
fi

case "$VERSION" in
  v*) TAG="$VERSION"; VERSION="${VERSION#v}" ;;
  *)  TAG="v${VERSION}" ;;
esac

if command -v tunnet >/dev/null 2>&1; then
  INSTALLED="$(tunnet --version 2>/dev/null | sed -n 's/.*[[:space:]]\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -1)"
  if [ "$INSTALLED" = "$VERSION" ]; then
    info "Tunnet v${VERSION} is already installed"
    info "If you have not restarted the service since then: sudo tunnet service restart"
    for op in $OPERATORS; do
      info "To add operator ${op}: sudo tunnet service install --operator ${op}"
    done
    exit 0
  fi
  if [ -n "$INSTALLED" ]; then
    info "Upgrading Tunnet v${INSTALLED} -> v${VERSION}"
  fi
fi

ARCHIVE=""
EXTRACTED=""

TMP="$(mktemp -d)"
# shellcheck disable=SC2064
trap 'rm -rf "$TMP"' EXIT

for candidate in \
  "tunnet-headless-${VERSION}-${TARGET}" \
  "tunnet-${VERSION}-${TARGET}"
do
  probe="${candidate}.tar.gz"
  if $FETCH_TO_FILE "${TMP}/${probe}" "${GITHUB_DOWNLOAD}/${REPO}/releases/download/${TAG}/${probe}" 2>/dev/null; then
    ARCHIVE="$probe"
    EXTRACTED="$candidate"
    break
  fi
done

[ -n "$ARCHIVE" ] || die "no release archive found for ${TAG} (${TARGET})"

URL="${GITHUB_DOWNLOAD}/${REPO}/releases/download/${TAG}/${ARCHIVE}"
CHECKSUM_URL="${URL}.sha256"

info "Installing Tunnet ${TAG} (${TARGET})"

info "Downloading ${ARCHIVE}…"

if [ "$VERIFY" = "1" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    SHA256_CHECK="sha256sum -c"
  elif command -v shasum >/dev/null 2>&1; then
    SHA256_CHECK="shasum -a 256 -c"
  else
    die "no sha256 tool found (install sha256sum or shasum, or re-run with --no-verify)"
  fi

  $FETCH_TO_FILE "${TMP}/${ARCHIVE}.sha256" "$CHECKSUM_URL" 2>/dev/null \
    || die "could not download checksum file ${CHECKSUM_URL} (re-run with --no-verify to skip)"
  HASH="$(awk '{print $1}' "${TMP}/${ARCHIVE}.sha256" | head -n 1)"
  [ -n "$HASH" ] || die "empty checksum file"
  printf '%s  %s\n' "$HASH" "$ARCHIVE" > "${TMP}/SHA256SUMS"
  cd "$TMP"
  $SHA256_CHECK SHA256SUMS >/dev/null 2>&1 || die "checksum verification failed"
  info "Checksum verified"

  if command -v gh >/dev/null 2>&1; then
    info "Verifying build provenance…"
    gh attestation verify "$ARCHIVE" --repo "$REPO" >/dev/null 2>&1 \
      || die "attestation verification failed for ${ARCHIVE} (re-run with --no-verify to skip)"
    info "Attestation verified"
  else
    warn "gh not found; skipping build provenance attestation"
  fi
else
  warn "verification disabled; skipping checksum and attestation verification"
fi

cd "$TMP"
tar xzf "$ARCHIVE"
[ -d "$EXTRACTED" ] || die "unexpected archive layout (missing ${EXTRACTED}/)"

# Up to v0.10.5 the key of the state is in the Keychain, which gives it only to
# the tunnetd that stored it. The new one runs that once, and then deletes it.
keep_daemon_of_v0_10_5() {
  # What the service was given; this shell need not know it.
  state_dir="$(plutil -extract EnvironmentVariables.TUNNET_STATE_DIR xml1 -o - \
    /Library/LaunchDaemons/com.tunnet.agent.plist 2>/dev/null \
    | sed -n 's/.*<string>\(.*\)<\/string>.*/\1/p')"
  meta="${state_dir:-${TUNNET_STATE_DIR:-/var/lib/tunnet}}/state.enc.meta"
  $SUDO grep -q '"keychain"' "$meta" 2>/dev/null || return 0
  case "$("${INSTALL_DIR}/tunnetd" --version 2>/dev/null || true)" in
    *" 0.10."[0-5])
      # macOS can refuse to run a file that was changed after it ran.
      kept="${INSTALL_DIR}/tunnetd.v0.10.5"
      { $SUDO cp -p "${INSTALL_DIR}/tunnetd" "${kept}.new" && $SUDO mv -f "${kept}.new" "$kept"; } \
        || {
          $SUDO rm -f "${kept}.new"
          die "could not keep the installed tunnetd, which alone gets the key of your networks; nothing was changed"
        }
      ;;
  esac
}

$SUDO mkdir -p "$INSTALL_DIR"

# Before anything is replaced: the next run stops early if it finds the new client.
if [ "$OS" = "darwin" ]; then
  keep_daemon_of_v0_10_5
fi

UPGRADE=0
if [ -n "${INSTALLED:-}" ] || [ -e "${INSTALL_DIR}/tunnetd" ]; then
  UPGRADE=1
fi

INSTALLED_COUNT=0
for bin in $BINS; do
  src="${EXTRACTED}/${bin}"
  if [ ! -f "$src" ]; then
    warn "skipping missing binary: ${bin}"
    continue
  fi
  $SUDO install -m 755 "$src" "${INSTALL_DIR}/${bin}"
  info "Installed ${bin} -> ${INSTALL_DIR}/${bin}"
  INSTALLED_COUNT=$((INSTALLED_COUNT + 1))
done

[ "$INSTALLED_COUNT" -gt 0 ] || die "no binaries were installed"

if [ "$INSTALL_SERVICE" -eq 1 ] && [ -x "${INSTALL_DIR}/tunnet" ]; then
  # Usernames were validated to [A-Za-z0-9._@-], so word splitting is safe.
  set --
  OP_FLAGS=""
  for op in $OPERATORS; do
    set -- "$@" --operator "$op"
    OP_FLAGS="${OP_FLAGS} --operator ${op}"
  done
  # What the client says next does not fit an upgrade. The end of this script does.
  if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    if $SUDO "${INSTALL_DIR}/tunnet" service install "$@" >/dev/null 2>&1; then
      info "systemd service installed${OPERATORS:+, operators:${OPERATORS}}"
    else
      warn "could not install systemd service (run: sudo tunnet service install${OP_FLAGS})"
    fi
  elif [ "$OS" = "darwin" ]; then
    if $SUDO "${INSTALL_DIR}/tunnet" service install "$@" >/dev/null 2>&1; then
      info "launchd service installed${OPERATORS:+, operators:${OPERATORS}}"
    else
      warn "could not install launchd service (run: sudo tunnet service install${OP_FLAGS})"
    fi
  fi
fi

info ""
info "${BOLD}Tunnet ${TAG} installed successfully!${RESET}"
info ""
if [ "$UPGRADE" -eq 1 ]; then
  info "If Tunnet is running, the earlier version still runs. Replace it now:"
  info "  sudo tunnet service restart"
  info "A shell that is connected through Tunnet ends then. Connect again in a moment."
else
  info "Next steps:"
  info "  tunnet --version                                        # verify"
  info "  sudo tunnet enroll --control-url <url> --token <token>  # enroll"
  info "  sudo tunnet service start                               # start"
fi

}

main "$@"
