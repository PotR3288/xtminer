#!/usr/bin/env python3
"""Render THIRD_PARTY_NOTICES.md from `cargo about --format json` output.

Usage: gen_notices.py <licenses.json> <output.md>

Non-crate components (the vendored RandomX library, the WinRing0 driver) are
appended from their license files: the RandomX and randomx-rs license files are
read from the cargo git checkouts, WinRing0's from the repo tree.
"""
import glob
import json
import os
import re
import sys
from collections import OrderedDict

LICENSE_ORDER = ["Apache-2.0", "MIT", "BSD-3-Clause", "ISC", "Unicode-3.0", "CDLA-Permissive-2.0"]
ID_NAMES = {
    "Apache-2.0": "Apache License 2.0",
    "MIT": "MIT License",
    "BSD-3-Clause": 'BSD 3-Clause "New" or "Revised" License',
    "ISC": "ISC License",
    "Unicode-3.0": "Unicode License v3",
    "CDLA-Permissive-2.0": "Community Data License Agreement - Permissive - Version 2.0",
}
# Crates covered by hand-written sections instead of the generated crawl.
MANUAL_SKIP = {"randomx-rs", "nexus"}
# These licenses have a fixed canonical text; their per-crate copies differ only
# in whitespace, so one text plus the crate list is complete. MIT/BSD/ISC carry
# per-crate copyright lines, so every distinct text is reproduced.
CANONICAL = {"Apache-2.0", "Unicode-3.0", "CDLA-Permissive-2.0"}

RUST_STD_MIT = """MIT License

Copyright (c) The Rust Project Developers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def norm(text):
    return re.sub(r"\s+", " ", text).strip()


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().strip()


def find_one(pattern):
    hits = sorted(glob.glob(pattern))
    if not hits:
        sys.exit("missing license file: " + pattern)
    return hits[-1]


def cargo_checkout(name, rev):
    home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
    return find_one(os.path.join(home, "git", "checkouts", name + "-*", rev))


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: gen_notices.py <licenses.json> <output.md>")
    json_path, out_path = sys.argv[1], sys.argv[2]
    d = json.load(open(json_path))
    crates = sorted(d["crates"], key=lambda c: c["package"]["name"].lower())

    lines = []
    w = lines.append

    w("# Third-Party Notices")
    w("")
    w("XTMiner is distributed under the BSD 3-Clause License (see `LICENSE`,")
    w("Copyright (c) 2026 PotR3288).")
    w("")
    w("This file lists every third-party component compiled into or shipped with the")
    w("xtminer binaries and reproduces the license text for each. Versions are the ones")
    w("resolved in `Cargo.lock` for this release. Credits for adopted conventions and")
    w("influences live in `README.md` under \"Acknowledgments\"; this file covers")
    w("components present in the tree or the binaries.")
    w("")
    w("Regenerate with `scripts/gen-notices.sh` after any dependency change; the")
    w("non-crate components at the end are maintained by hand.")
    w("")

    w("## Components")
    w("")
    w("Every crate in the dependency graph, including crates used only at build time.")
    w("")
    w("| Component | Version | License |")
    w("|---|---|---|")
    for c in crates:
        p = c["package"]
        lic = c.get("license") or p.get("license") or "see crate"
        w("| `%s` | %s | %s |" % (p["name"], p["version"], lic))
    w("")

    w("## License texts")
    w("")
    w("Where a crate offers a choice of licenses, the permissive option is elected:")
    w("`r-efi` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`) is used under MIT/Apache-2.0,")
    w("`linux-raw-sys`, `rustix` and `wasi` (`Apache-2.0 WITH LLVM-exception OR")
    w("Apache-2.0 OR MIT`) under Apache-2.0, `memchr` (`Unlicense OR MIT`) under MIT,")
    w("and `ryu` (`Apache-2.0 OR BSL-1.0`) under Apache-2.0. The LGPL-2.1, BSL-1.0 and")
    w("Unlicense texts are therefore deliberately not reproduced. No crate in this")
    w("graph is GPL, AGPL, MPL or SSPL licensed.")
    w("")
    w("Where several crates ship the same license with different copyright lines, each")
    w("distinct text is reproduced and the crates it covers are named.")
    w("")

    by_id = OrderedDict((i, []) for i in LICENSE_ORDER)
    for e in d["licenses"]:
        names = [u["crate"]["name"] for u in e.get("used_by", [])]
        if names and set(names) <= MANUAL_SKIP:
            continue
        by_id.setdefault(e["id"], []).append(e)

    overview = {o["id"]: o for o in d["overview"]}

    for lid in by_id:
        entries = by_id[lid]
        if not entries:
            continue
        w("### " + ID_NAMES.get(lid, lid) + " (`%s`)" % lid)
        w("")
        names = sorted({u["crate"]["name"] for e in entries for u in e.get("used_by", [])})
        if lid in CANONICAL:
            w("Applies to: " + ", ".join("`%s`" % n for n in names))
            w("")
            w("```text")
            w(overview[lid]["text"].strip("\n"))
            w("```")
            w("")
            if lid == "Apache-2.0":
                home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
                notice = find_one(os.path.join(home, "registry", "src", "*", "cfg_aliases-*", "NOTICES.md"))
                w("**NOTICE — `cfg_aliases`** (the only dependency in this graph that ships a")
                w("NOTICE file; reproduced as Apache-2.0 section 4(d) requires):")
                w("")
                w("```text")
                w(read(notice))
                w("```")
                w("")
            continue
        variants = OrderedDict()
        for e in entries:
            key = norm(e["text"])
            variants.setdefault(key, {"text": e["text"].strip("\n"), "crates": set()})
            for u in e.get("used_by", []):
                if u["crate"]["name"] not in MANUAL_SKIP:
                    variants[key]["crates"].add(u["crate"]["name"])
        for idx, v in enumerate(variants.values(), 1):
            if len(variants) > 1:
                w("**Text %d of %d** — %s" % (idx, len(variants), ", ".join("`%s`" % n for n in sorted(v["crates"]))))
                w("")
            w("```text")
            w(v["text"])
            w("```")
            w("")

    rx_rs = os.path.join(cargo_checkout("randomx-rs", "57b8b60"), "LICENSE")
    rx = os.path.join(cargo_checkout("randomx-rs", "57b8b60"), "RandomX", "LICENSE")
    nx = os.path.join(cargo_checkout("nexus", "5834b7f"), "LICENSE")
    root = os.path.dirname(os.path.abspath(out_path))
    wr = os.path.join(root, "packaging", "winring0", "LICENSE")

    w("## Bundled non-crate components")
    w("")
    w("### randomx-rs (bindings)")
    w("")
    w("`randomx-rs` is the Tari project's RandomX binding crate, forked at")
    w("`github.com/PotR3288/randomx-rs` and pinned by `rev` in `Cargo.toml`. The fork")
    w("carries local patches (Send/Sync, parallel dataset init, per-NUMA `copy_from`,")
    w("huge-page gating, RandomX v2); the patch list is summarized in `Cargo.toml`.")
    w("")
    w("```text")
    w(read(rx_rs))
    w("```")
    w("")
    w("### RandomX (library vendored inside randomx-rs)")
    w("")
    w("The fork vendors the RandomX library (v2.0.1) in-tree. Its license:")
    w("")
    w("```text")
    w(read(rx))
    w("```")
    w("")
    w("Portions of the vendored tree carry additional copyright notices and are used")
    w("under the same BSD 3-Clause terms: Copyright (c) 2019, jtgrassie; Copyright")
    w("(c) 2019-2026, SCher (SChernykh); Copyright (c) 2025-2026, PotR3288 (local")
    w("patches). The vendored tree also contains the Argon2 reference implementation and")
    w("BLAKE2b reference code, used under CC0 1.0 as stated in their file headers.")
    w("")
    w("### nexus")
    w("")
    w("Host infrastructure shared with the author's other miner: config merge and")
    w("masking, HTTP API core, config watcher, notification transports, stratum")
    w("framing. Pinned by `rev` in `Cargo.toml`.")
    w("")
    w("```text")
    w(read(nx))
    w("```")
    w("")
    w("### WinRing0x64.sys (Windows only)")
    w("")
    w("Shipped in `packaging/winring0/` and installed by the Windows installer for MSR")
    w("access. The packaged archive also carries this text as `WinRing0-LICENSE`, and")
    w("the installer copies it beside the driver.")
    w("")
    w("```text")
    w(read(wr))
    w("```")
    w("")
    w("## Runtime and toolchain components")
    w("")
    w("### Rust standard library")
    w("")
    w("Release binaries statically link the Rust standard library, used under")
    w("MIT OR Apache-2.0 (Copyright (c) The Rust Project Developers). The MIT text:")
    w("")
    w("```text")
    w(RUST_STD_MIT)
    w("```")
    w("")
    w("The Apache-2.0 text is reproduced above.")
    w("")
    w("### System runtime libraries")
    w("")
    w("Linux release builds link the platform C runtime dynamically: glibc")
    w("(LGPL-2.1-or-later) and libgcc_s (GPLv3 with the GCC Runtime Library")
    w("Exception). macOS builds link the system libSystem. Windows MSVC builds link")
    w("the Microsoft C runtime; Windows GNU builds additionally link libstdc++ (GPLv3")
    w("with the GCC Runtime Library Exception). These are dynamically linked system")
    w("and toolchain libraries; the GCC Runtime Library Exception and the LGPL's")
    w("dynamic-linking provision mean no source-code obligation attaches to xtminer's")
    w("distribution, and none of these libraries is modified.")
    w("")

    out = "\n".join(lines) + "\n"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(out)
    print("wrote %s (%d bytes, %d crates)" % (out_path, len(out), len(crates)))


if __name__ == "__main__":
    main()
