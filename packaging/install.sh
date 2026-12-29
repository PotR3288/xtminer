#!/usr/bin/env bash
# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# xtminer installer; run from inside an extracted release tarball:
#   tar xzf xtminer-vX.Y.Z-linux-x86_64.tar.gz && cd xtminer-vX.Y.Z-linux-x86_64
#   ./install.sh
#
# What it does (and nothing else):
#   1. checks the platform, with per-distro hints;
#   2. copies xtminer into $PREFIX (default: ~/xtminer);
#   3. copies LICENSE and THIRD_PARTY_NOTICES.md beside the binary (required
#      attribution; the tarball always carries both);
#   4. copies config-sample.toml next to the binary as a reference; it is not
#      installed as config.toml, which the wizard writes (a pre-seeded file
#      makes `--wizard` refuse to run and no pool can use it);
#   5. links `xtminer` into ~/.local/bin when that directory is on PATH.
#
# Uninstall: rm -rf ~/xtminer (your config lives in $PREFIX/config.toml).
set -euo pipefail

PREFIX="${XTMINER_PREFIX:-$HOME/xtminer}"
SRC="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }

# ── Platform checks ─────────────────────────────────────────────────────────
[ "$(uname -s)" = "Linux" ] || fail "xtminer is a Linux miner (got $(uname -s)); Windows ships as a .zip"
ARCH="$(uname -m)"
[ "$ARCH" = "x86_64" ] || fail "this tarball is for x86_64 (your machine reports $ARCH)"

# Release binaries are built with a pinned glibc 2.28 floor (cargo-zigbuild,
# same universal-build strategy as edgecase). Anything older glibc-wise is not
# covered; verify the dynamic loader can version.
GLIBC_OK="$(ldd --version 2>/dev/null | head -1 | grep -o '[0-9]*\.[0-9]*$' || true)"
if [ -n "$GLIBC_OK" ]; then
    # (No grep -q: under `set -o pipefail`, -q's early exit can SIGPIPE ldd.)
    if ! awk 'BEGIN{exit !(ARGV[1] >= ARGV[2])}' "$GLIBC_OK" 2.28; then
        fail "glibc >= 2.28 required (this system reports $GLIBC_OK). Upgrade the distro, or build from source: cargo build --release"
    fi
    echo "glibc floor check: $GLIBC_OK >= 2.28 OK"
else
    warn "could not determine glibc version from 'ldd --version'; proceeding anyway."
fi

# ── Install files ───────────────────────────────────────────────────────────
[ -f "$SRC/xtminer" ] || fail "'$SRC/xtminer' not found; run install.sh from inside the extracted tarball"

mkdir -p "$PREFIX"
install -m 755 "$SRC/xtminer" "$PREFIX/xtminer"

# License texts: BSD-3 and Apache-2.0 require them to accompany the binary.
# The release tarball always carries both; refuse rather than install a binary
# whose attribution went missing.
for f in LICENSE THIRD_PARTY_NOTICES.md; do
    [ -f "$SRC/$f" ] || fail "'$SRC/$f' not found; the release tarball should contain it (re-download, or build from source)"
    install -m 644 "$SRC/$f" "$PREFIX/$f"
done

# Copy the commented sample alongside the binary as a reference. It is not
# installed as config.toml: the wizard writes that, and a pre-seeded file
# would make `--wizard` refuse to run ("already exists") and leave the miner
# with a config no pool can use.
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
echo "  2. ./xtminer --check                  # verify this machine is ready (endpoints, privileges)"
echo "  3. ./xtminer                          # mine"
echo "     Prefer to edit a file? cp config-sample.toml config.toml and set wallet_address."
echo "     Logs land in $PREFIX/logs/miner.log; the xmrig-compatible API is [api].port."
