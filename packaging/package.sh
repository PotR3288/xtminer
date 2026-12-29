#!/usr/bin/env bash
# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# Assemble a public release tarball for xtminer.
#
# Usage:
#   ./packaging/package.sh                     # linux-x86_64 (default)
#   XTMINER_BIN=/path/to/xtminer ./packaging/package.sh   # override binary
#   XTMINER_TARGET=macos-aarch64 \
#       XTMINER_BIN=target/aarch64-apple-darwin/release/xtminer \
#       ./packaging/package.sh                 # Apple Silicon tarball
#
# XTMINER_TARGET: linux-x86_64 (default), macos-x86_64, macos-aarch64.
# Each target bundles its own installer (install.sh / install-macos.sh) and
# publishes its own checksum file; Linux keeps the combined SHA256SUMS,
# macOS/Windows use per-target SHA256SUMS-<target>.txt (bootstrap.sh picks
# the right one).
#
# Prerequisites (build first, see README):
#   cargo build --release
#   (release CI uses cargo-zigbuild with a glibc 2.28 floor for Linux and
#    cross-compiles both macOS targets on the same runner; the universal-
#    build strategy as edgecase; see .github/workflows/release.yml)
#
# Output: dist/xtminer-v<VERSION>-<target>.tar.gz (+ per-target checksums).
# Mirrors edgecase's packaging/package.sh so both miners ship the same
# tarball shape: binary + config-sample.toml + README/LICENSE/
# THIRD_PARTY_NOTICES.md + VERSION + installer, with checksums next to the
# tarball.
set -euo pipefail
cd "$(dirname "$0")/.."

HOST_BIN="${XTMINER_BIN:-target/release/xtminer}"
TARGET="${XTMINER_TARGET:-linux-x86_64}"
case "$TARGET" in
    linux-x86_64)   INSTALLER="packaging/install.sh" ;;
    macos-x86_64|macos-aarch64) INSTALLER="packaging/install-macos.sh" ;;
    *) echo "ERROR: unknown XTMINER_TARGET '$TARGET' (linux-x86_64, macos-x86_64, macos-aarch64)" >&2; exit 1 ;;
esac
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
DIST="dist"
STAGE="$DIST/xtminer-v${VERSION}-${TARGET}"

[ -x "$HOST_BIN" ] || { echo "ERROR: $HOST_BIN not found; build for $TARGET first (or set XTMINER_BIN)." >&2; exit 1; }

rm -rf "$STAGE"
mkdir -p "$STAGE"
install -m 755 "$HOST_BIN"              "$STAGE/xtminer"
install -m 644 config-sample.toml       "$STAGE/config-sample.toml"
install -m 755 "$INSTALLER"             "$STAGE/$(basename "$INSTALLER")"
# The license texts are part of the distribution, not documentation: BSD-3 and
# Apache-2.0 require them to accompany the binary, and install.sh copies both
# into $PREFIX. A release archive without them is a licensing defect, so this
# fails closed instead of warning.
[ -f LICENSE ] || { echo "ERROR: LICENSE missing - the binary cannot ship without its license text." >&2; exit 1; }
install -m 644 LICENSE                 "$STAGE/LICENSE"
[ -f THIRD_PARTY_NOTICES.md ] || { echo "ERROR: THIRD_PARTY_NOTICES.md missing - regenerate it with scripts/gen-notices.sh." >&2; exit 1; }
install -m 644 THIRD_PARTY_NOTICES.md  "$STAGE/THIRD_PARTY_NOTICES.md"
[ -f README.md ] && install -m 644 README.md "$STAGE/README.md" || true
echo "v${VERSION}" > "$STAGE/VERSION"

# Strip debug info from the shipped binary (keeps the tarball small; symbols
# are not needed for bug reports; the log file carries the diagnostics).
# GNU strip only handles ELF; Mach-O (macOS) falls through to shipping the
# unstripped binary, which is fine.
if command -v strip >/dev/null; then
    cp "$HOST_BIN" "$STAGE/.xtminer.strip-tmp" && strip --strip-unneeded "$STAGE/.xtminer.strip-tmp" 2>/dev/null \
        && mv "$STAGE/.xtminer.strip-tmp" "$STAGE/xtminer" || rm -f "$STAGE/.xtminer.strip-tmp"
fi

cd "$DIST"
tar czf "xtminer-v${VERSION}-${TARGET}.tar.gz" "$(basename "$STAGE")"
# Linux keeps the historical combined SHA256SUMS; other targets get their own
# per-target file (same convention as the Windows zip).
if [ "$TARGET" = linux-x86_64 ]; then
    sha256sum "xtminer-v${VERSION}-${TARGET}.tar.gz" > SHA256SUMS
else
    sha256sum "xtminer-v${VERSION}-${TARGET}.tar.gz" > "SHA256SUMS-${TARGET}.txt"
fi
cd ..

echo
echo "Packaged: $DIST/xtminer-v${VERSION}-${TARGET}.tar.gz"
# Remove the staging tree: it matches the asset glob and a self-hosted
# runner's reused workspace would otherwise feed it to the publish step.
rm -rf "$STAGE"
ls -lh "$DIST"/xtminer-v${VERSION}* 2>/dev/null | sed 's/^/  /'
cat "$DIST"/SHA256SUMS* 2>/dev/null | sed 's/^/  sha256: /'
