#!/usr/bin/env bash
# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# xtminer installer (macOS); run from inside an extracted release tarball:
#   tar xzf xtminer-vX.Y.Z-macos-aarch64.tar.gz && cd xtminer-vX.Y.Z-macos-aarch64
#   ./install-macos.sh
#
# What it does (and nothing else):
#   1. checks the platform (macOS) and that the bundled binary matches this
#      machine's architecture; one installer serves both macos tarballs, so
#      the binary itself is inspected;
#   2. copies xtminer into $PREFIX (default: ~/xtminer);
#   3. copies LICENSE and THIRD_PARTY_NOTICES.md beside the binary (required
#      attribution; the tarball always carries both);
#   4. clears the Gatekeeper quarantine attribute if present (release
#      binaries are unsigned; browser downloads get quarantined, curl/wget
#      ones don't, so this is a no-op for piped installs);
#   5. copies config-sample.toml next to the binary as a reference; it is not
#      installed as config.toml, which the wizard writes (a pre-seeded file
#      makes `--wizard` refuse to run and no pool can use it);
#   6. links `xtminer` into ~/.local/bin when that directory is on PATH.
#
# Uninstall: rm -rf ~/xtminer (your config lives in $PREFIX/config.toml).
set -euo pipefail

PREFIX="${XTMINER_PREFIX:-$HOME/xtminer}"
SRC="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "ERROR: $*" >&2; exit 1; }

# ── Platform checks ─────────────────────────────────────────────────────────
[ "$(uname -s)" = "Darwin" ] || fail "xtminer is a macOS build (got $(uname -s)); Linux ships as a linux-x86_64 tarball, Windows as a .zip"
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|arm64) : ;;
    *) fail "no prebuilt binary for $ARCH; build from source: cargo build --release" ;;
esac

[ -f "$SRC/xtminer" ] || fail "'$SRC/xtminer' not found; run install-macos.sh from inside the extracted tarball"

# This one installer serves both macos tarballs; verify the bundled binary is
# for THIS machine (an x86_64 build on Apple Silicon only runs under Rosetta).
BIN_ARCH="$(file -b "$SRC/xtminer" 2>/dev/null | grep -oE 'arm64|x86_64' | head -1 || true)"
if [ -n "$BIN_ARCH" ] && [ "$BIN_ARCH" != "$ARCH" ]; then
    fail "this tarball's binary is $BIN_ARCH but your machine reports $ARCH; grab the xtminer-v*-macos-$ARCH.tar.gz release instead"
fi

# ── Install files ───────────────────────────────────────────────────────────
mkdir -p "$PREFIX"
install -m 755 "$SRC/xtminer" "$PREFIX/xtminer"

# License texts: BSD-3 and Apache-2.0 require them to accompany the binary.
# The release tarball always carries both; refuse rather than install a binary
# whose attribution went missing.
for f in LICENSE THIRD_PARTY_NOTICES.md; do
    [ -f "$SRC/$f" ] || fail "'$SRC/$f' not found; the release tarball should contain it (re-download, or build from source)"
    install -m 644 "$SRC/$f" "$PREFIX/$f"
done

if xattr -q com.apple.quarantine "$PREFIX/xtminer" 2>/dev/null; then
    xattr -d com.apple.quarantine "$PREFIX/xtminer"
    echo "gatekeeper: cleared quarantine attribute on $PREFIX/xtminer (release binaries are unsigned)"
fi

# The commented sample ships as a reference. It is not installed as
# config.toml: the wizard writes that, and a pre-seeded file would make
# `--wizard` refuse to run ("already exists").
install -m 644 "$SRC/config-sample.toml" "$PREFIX/config-sample.toml"

# Convenience link so `xtminer` works from any directory.
LOCAL_BIN="$HOME/.local/bin"
if [ -d "$LOCAL_BIN" ] && case ":$PATH:" in *":$LOCAL_BIN:"*) true;; *) false;; esac; then
    ln -sf "$PREFIX/xtminer" "$LOCAL_BIN/xtminer"
    echo "linked: $LOCAL_BIN/xtminer -> $PREFIX/xtminer"
fi

echo
echo "Installed to $PREFIX. Next steps:"
echo "  1. cd $PREFIX && ./xtminer --wizard   # asks pool + wallet, writes config.toml here"
echo "  2. ./xtminer --check                  # verify this machine is ready; huge pages / MSR / core pinning show as unavailable on macOS; that's expected"
echo "  3. ./xtminer                          # mine"
echo "     Prefer to edit a file? cp config-sample.toml config.toml and set wallet_address."
echo "     Logs land in $PREFIX/logs/miner.log; the xmrig-compatible API is [api].port."
