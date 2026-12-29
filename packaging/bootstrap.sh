#!/usr/bin/env bash
# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# xtminer bootstrap; one-liner installer. Run directly from the web:
#
#   curl -fsSL https://raw.githubusercontent.com/PotR3288/xtminer/main/packaging/bootstrap.sh | bash
#
# What it does (and nothing else):
#   1. verifies the platform (Linux x86_64 with glibc >= 2.28, or macOS on
#      Intel/Apple Silicon);
#   2. downloads the LATEST release tarball for this platform from GitHub
#      Releases;
#   3. verifies the published SHA256 checksum;
#   4. extracts it and runs the tarball's own installer (install.sh on Linux,
#      install-macos.sh on macOS; platform checks, seed-once config,
#      ~/.local/bin link);
#   5. prints the --wizard / --check next steps.
#
# Piping curl to bash is trust-on-first-use for anything; the checksum step
# only proves the download matches the release the GitHub API named, not that
# the release itself is honest. Pin a version instead by setting XTMINER_VERSION:
#   XTMINER_VERSION=v0.2.1 bash bootstrap.sh
set -euo pipefail

REPO="${XTMINER_REPO:-PotR3288/xtminer}"
VERSION="${XTMINER_VERSION:-latest}"
PREFIX_HINT='~/xtminer'

fail() { echo "ERROR: $*" >&2; exit 1; }

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS:$ARCH" in
    Linux:x86_64)   TARBALL_ARCH="linux-x86_64";   INSTALLER="install.sh" ;;
    Darwin:x86_64)  TARBALL_ARCH="macos-x86_64";   INSTALLER="install-macos.sh" ;;
    Darwin:arm64)   TARBALL_ARCH="macos-aarch64";  INSTALLER="install-macos.sh" ;;
    *) fail "no prebuilt binary for $OS/$ARCH; build from source: cargo build --release (see README, Building)" ;;
esac

command -v curl >/dev/null 2>&1 || fail "curl is required (install it, then re-run)"

if [ "$OS" = Linux ]; then
    GLIBC_OK="$(ldd --version 2>/dev/null | head -1 | grep -o '[0-9]*\.[0-9]*$' || true)"
    if [ -n "$GLIBC_OK" ]; then
        awk 'BEGIN{exit !(ARGV[1] >= ARGV[2])}' "$GLIBC_OK" 2.28 \
            || fail "glibc >= 2.28 required (this system reports $GLIBC_OK). Upgrade the distro, or build from source."
    fi
fi

# ── Resolve the release to download ─────────────────────────────────────────
API="https://api.github.com/repos/$REPO/releases"
if [ "$VERSION" = "latest" ]; then
    META="$(curl -fsSL "$API/latest")" || fail "cannot reach GitHub Releases (no releases published yet, or no connection)"
else
    META="$(curl -fsSL "$API/tags/$VERSION")" || fail "release $VERSION not found in $REPO"
fi
TAG="$(printf '%s' "$META" | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/.*"\(.*\)"$/\1/')"
[ -n "$TAG" ] || fail "could not parse the release tag from the GitHub API response"

TARBALL_NAME="xtminer-$TAG-$TARBALL_ARCH.tar.gz"
URL="https://github.com/$REPO/releases/download/$TAG/$TARBALL_NAME"
# The release publishes one merged manifest, SHA256SUMS.txt. Older tags shipped
# a bare SHA256SUMS for Linux plus SHA256SUMS-<target>.txt per other target, so
# fall back to those names rather than failing installs on an older tag.
CHECKSUM_FILES="SHA256SUMS.txt SHA256SUMS SHA256SUMS-$TARBALL_ARCH.txt"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Downloading xtminer $TAG ($TARBALL_ARCH) ..."
curl -fsSL -o "$TMP/xtminer.tar.gz" "$URL" || fail "download failed: $URL (no $TARBALL_ARCH release yet? check the repo's releases)"

# ── Checksum verification ("<hash>  <tarball name>" lines) ─────────────────
GOT_CHECKSUM=0
for CHECKSUM_FILE in $CHECKSUM_FILES; do
    SHA_URL="https://github.com/$REPO/releases/download/$TAG/$CHECKSUM_FILE"
    if curl -fsSL -o "$TMP/SHA256SUMS" "$SHA_URL"; then
        GOT_CHECKSUM=1
        break
    fi
done
if [ "$GOT_CHECKSUM" = 1 ]; then
    EXPECTED="$(grep "$TARBALL_NAME" "$TMP/SHA256SUMS" | awk '{print $1}')"
    [ -n "$EXPECTED" ] || fail "checksum file does not list $TARBALL_NAME"
    ACTUAL="$(sha256sum "$TMP/xtminer.tar.gz" | awk '{print $1}')"
    [ "$EXPECTED" = "$ACTUAL" ] || fail "checksum mismatch (expected $EXPECTED, got $ACTUAL); do not install this download"
    echo "checksum verified: $ACTUAL"
else
    fail "no checksum manifest published for $TAG; refusing to install unverified binaries"
fi

# ── Extract + run the tarball's own installer ───────────────────────────────
tar xzf "$TMP/xtminer.tar.gz" -C "$TMP"
DIR="$(find "$TMP" -maxdepth 1 -type d -name 'xtminer-*' | head -1)"
[ -n "$DIR" ] || DIR="$TMP"
"$DIR/$INSTALLER"

echo
echo "Next steps:"
echo "  1. cd $PREFIX_HINT && ./xtminer --wizard   # asks pool + wallet, writes config.toml here"
echo "  2. ./xtminer --check                       # verifies this machine is ready"
echo "  3. ./xtminer                               # mine"
