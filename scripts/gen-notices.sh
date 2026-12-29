#!/usr/bin/env bash
# Copyright (c) 2026 PotR3288
# SPDX-License-Identifier: BSD-3-Clause
# Regenerate THIRD_PARTY_NOTICES.md from the resolved dependency graph.
#
#   ./scripts/gen-notices.sh
#
# Requires cargo-about with its CLI feature:
#   cargo install cargo-about --locked --features cli
#
# Run it after any change to Cargo.toml / Cargo.lock; the release workflow
# packages the committed file, and `cargo test` does not check it.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cargo-about >/dev/null 2>&1 || {
    echo "ERROR: cargo-about not found. Install it with:" >&2
    echo "  cargo install cargo-about --locked --features cli" >&2
    exit 1
}
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required." >&2; exit 1; }

# cargo-about reads license files from the local registry/checkout copies, so
# the crates must be present before it runs.
cargo fetch --locked >/dev/null

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cargo about generate --format json --locked -o "$tmp/licenses.json"
python3 scripts/gen_notices.py "$tmp/licenses.json" THIRD_PARTY_NOTICES.md
