# XTMiner - Tari RandomX Miner

A standalone RandomX CPU miner for Tari: pool stratum by default, or direct solo to
a Tari node's xmrig_proxy when you run the node. edgecase is a companion
Cuckaroo29 GPU miner for Tari from the same project.

## Overview

XTMiner mines Tari's RandomXT work on the CPU. Against a pool it
speaks the Monero `login`/`job`/`submit` stratum dialect that Tari RandomX pools
serve (e.g. LuckyPool's Tari port). Against a Tari node you run it speaks the
node's xmrig_proxy JSON-RPC API and mines the node's own template.
Both paths ship in the same binary, and the wizard sets up either.

One engine per run: every enabled pool must share one algorithm. Mining Tari and Monero
at the same time takes two configs and two processes.

## Quick start

Requirements: Linux x86_64 (glibc ≥ 2.28; Ubuntu 20.04+, Debian 11+,
Fedora 34+, Pop!_OS 22.04+, …), Windows x86_64, or macOS on Intel / Apple
Silicon. No CUDA, no GPU; xtminer is a CPU miner.

1. Install to `~/xtminer` (checksum-verified):

   Linux and macOS: one command; it detects your platform (Linux x86_64,
   or macOS on Intel / Apple Silicon), downloads the matching release, verifies
   its checksum, and installs:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/PotR3288/xtminer/main/packaging/bootstrap.sh | bash
   ```

   The installer also places `LICENSE` and `THIRD_PARTY_NOTICES.md` in
   `~/xtminer` beside the binary as every archive carries both.

   To stay on or drop back to a specific release, pin it; re-running without a
   pin always takes the latest:

   ```bash
   XTMINER_VERSION=vX.Y.Z bash -c "$(curl -fsSL https://raw.githubusercontent.com/PotR3288/xtminer/main/packaging/bootstrap.sh)"
   ```

   macOS: release binaries are unsigned. The installer clears the Gatekeeper
   quarantine attribute itself, so a piped install just runs; if you download
   the tarball by hand (extract it and run `./install-macos.sh` inside) and
   macOS still refuses to run it, right-click → Open once, or
   `xattr -d com.apple.quarantine ~/xtminer/xtminer`.

   Windows: releases ship as a `.zip` with its own installer. Download the
   latest `xtminer-vX.Y.Z-windows-x86_64.zip` from the
   [releases page](https://github.com/PotR3288/xtminer/releases), expand it, and
   run the installer (PowerShell) from inside the expanded folder:

   ```powershell
   Expand-Archive .\xtminer-vX.Y.Z-windows-x86_64.zip
   cd xtminer-vX.Y.Z-windows-x86_64
   .\install.cmd
   ```

   `install.cmd` calls `install.ps1` with the execution policy bypassed for that one
   process, because a default Windows box blocks unsigned scripts; `install.ps1`
   directly needs the same (`powershell -ExecutionPolicy Bypass -File .\install.ps1`).

   The zip carries `xtminer.exe`, the MSR driver (`WinRing0x64.sys`) with its
   `WinRing0-LICENSE`, a commented `config-sample.toml`, and the `LICENSE` and
   `THIRD_PARTY_NOTICES.md` files; the installer copies them to
   `%USERPROFILE%\xtminer`. To pin a release, download that tag's zip instead.

2. Configure; the wizard asks only what it must (how you get work, the pool
endpoint, your payout wallet, rig name, and the donation percent) and writes
`config.toml` in the directory where you run it. The first question defaults to a pool, and the
pool endpoint defaults to a live Tari pool, so pressing Enter takes you
there and the wallet is the only answer that requires personal information. At the end it
offers to run the VM-count sweep (below) and to start mining right away;
answering `y` to the last question drops you into a live session
automatically, answering `N` keeps the wizard a pure setup tool. On Linux,
run it with `sudo`: the VM-count sweep is only accurate under production
memory conditions (huge pages need root or pre-reserved pages), and a
hand-off session gets MSR as well:

```bash
cd ~/xtminer && sudo ./xtminer --wizard
```

macOS has no root-gated tuning, so a plain run is fine there; on a machine
you share with other users, reserve the huge pages yourself (`sudo sysctl -w
vm.nr_hugepages=N`) and run the wizard as your user instead. On Windows, run
it elevated for the same reason (large pages); MSR stays off unless you opt
in via `[randomx] wrmsr = true`.

The wizard needs a payout address: a Tari address, which is a long base58
string starting with `12` (or a `tari:` URI). Tari Universe includes a
wallet, and an exchange that lists XTM can withdraw to one. The address is
decoded when you answer, and `--check` decodes it again, so a typo is named
before the first share rather than after a payout that never arrives.
Nothing else in the setup is personal; if you would rather edit a file, copy
`config-sample.toml` to `config.toml` and set `wallet_address` there.

3. Verify the machine is ready:

```bash
~/xtminer/xtminer --check
```

Every ✓ is fine; fix any ✗ (the line below it tells you how). A ! is a
warning: a tuning item costs hashrate, a wallet item means the address will
not pay you.

4. Mine (on Linux with `sudo`): huge pages and MSR need root, and a root run
gets both automatically (the miner raises `vm.nr_hugepages` itself and loads
the `msr` module if needed). What it writes stays owned by your user account,
so later non-root runs keep working:

```bash
cd ~/xtminer && sudo ./xtminer
```

macOS has no root-gated tuning (no huge pages, no MSR), so a plain run is
fine there; on a machine you share with other users, prefer reserving the
huge pages yourself (`sudo sysctl -w vm.nr_hugepages=N`) and running as your
user. On Windows, run elevated (right-click → Run as administrator) for
large pages. Without elevation, mining works but at a lower hashrate. The
non-elevated alternative is granting your account the "Lock pages in memory"
user right (secpol.msc → Local Policies → User Rights Assignment), then
signing in again. Windows allocates large pages on demand; there is no pool
to reserve. MSR is separate on Windows: `wrmsr` defaults to false there
because it loads a ring-0 driver service, so set `[randomx] wrmsr = true` if
you want it (see the MSR section below).

How do I know it's working? Look for three things in the output:

- a connection line naming your pool (failover kicks in automatically if the
  pool dies; you'll see it switch);
- hashrate lines every 10 s (H/s climbing after the first ~30 s while VMs spin up);
- `dataset build 40% (17039356/34078719 items, about 4 s left)` while the
  dataset is built for a new seed: the first start, or a seed the pool pushed.
  Mining begins at 100%, and this is the longest quiet stretch of a first run;
- a `Share accepted!` line; the first one can take 2–20 minutes depending
  on the pool's difficulty. A live hashrate with 0 accepted shares for a few
  minutes is *normal*, not a fault.

Pools pay out when your balance reaches their minimum, so a zero balance
during the first days on a desktop CPU is also normal, not a fault. Check
the pool's minimum payout before you start wondering.

Logs go to `~/xtminer/logs/miner.log`. The xmrig-compatible status API is off
by default; enable it in `[api]` and open `http://127.0.0.1:18088` to watch
live.

Common first-run problems

| Symptom | Cause | Fix |
|---|---|---|
| `✗ work source; ... did not accept a connection` | wrong pool host:port, or the pool blocks you | re-check the endpoint from the pool's site |
| `✗ wallet; pools[0] is a stratum pool with an empty wallet_address` | wizard skipped / config edited | set `wallet_address` in `[[pool]]` or re-run `--wizard` |
| `! wallet; the checksum does not match` | the address was mistyped, truncated, or pasted with a stray character | re-copy it from the wallet; the same row names a wrong network, or a Monero address on a Tari pool |
| hashrate is much lower than expected | not root → no huge pages / no MSR (Linux); not elevated → no large pages (Windows) | run once with `sudo`, or pre-configure huge pages yourself; on Windows run as Administrator or grant the *Lock pages in memory* right; the status line says which it was |
| API port already in use | another xtminer or app on 18088 | stop it or change `api.port` |
| `glibc` error on install | distro too old | upgrade the distro, or build from source |
| `MSR: not applied` / `Huge pages: partial` on a first run | started without root | run with `sudo` for MSR and huge pages; without them mining works at a lower hashrate |

Everything else (NUMA behavior, failover semantics, all config keys) is
documented below and in [`llms.txt`](llms.txt); a plain index of this
documentation written for AI assistants, so you can also just ask your
assistant to read the repo.

## Installation

### From source

```bash
# Clone the repository
git clone https://github.com/PotR3288/xtminer.git
cd xtminer

# Build
cargo build --release

# Install
cargo install --path .
```

### Portable release build (universal glibc floor)

A plain `cargo build --release` bakes the *build host's* glibc version into
the binary; built on Ubuntu 24.04 (glibc 2.39), it fails on older distros with
`GLIBC_2.39 not found`. To produce a binary that runs on any glibc >= 2.28
(Ubuntu 18.04+, Debian 10+, RHEL 8+, any distro new enough to run a current
toolchain):

```bash
pip install cargo-zigbuild ziglang
rustup target add x86_64-unknown-linux-gnu
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.28
# -> target/x86_64-unknown-linux-gnu/release/xtminer
```

This is how the release binaries are built. Verify the floor with
`objdump -T <binary> | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1`.

### Configuration

Create a `config.toml` file in the project directory:

```toml
[[pool]]
url = "http://127.0.0.1:18085"
wallet_address = ""

[mining]
max_randomx_vms = 1

[logging]
level = "info"
```

Every key is listed and commented in `config-sample.toml`; the sections are
described under [Configuration](#configuration) below.

### Usage

```bash
# Run with default config (from the install directory; .\xtminer.exe on Windows)
./xtminer

# Specify custom config file
./xtminer --config /path/to/config.toml

# Enable verbose output (overrides logging.level for this run)
./xtminer --verbose
```

## Configuration

The configuration file follows a logical layout:
the pool chain in `[[pool]]`, mining behavior in `[mining]`, RandomX
memory/power tuning in `[randomx]`, output cadence in `[display]`. Every key
is optional and `config-sample.toml` documents each one.

### Pool entries (`[[pool]]`): the ordered failover chain

Each `[[pool]]` entry is one work source: where you get mining work and
whom it pays. The miner starts on the first enabled entry and fails over
sequentially to later enabled entries when a prior is down; proxy→proxy,
stratum→stratum, AND across types (a proxy chain can fall through to a stratum
pool and back). A failed pool is retried after 60 s so the miner fails BACK
to higher-priority pools on recovery.

Pool-list edits are live; add/remove/enable/disable/reorder entries or
change any entry's url/wallet/work_source without a restart (the chain takes
effect at the next work cycle). Changing the shared algorithm is not live: it
rebuilds the RandomX engine and requires a restart.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `url` | string | *(required)* | Endpoint; proxy URL in proxy mode; pool `host:port` (plain TCP) in stratum mode. Required for every enabled entry. |
| `wallet_address` | string | `""` | Destination (payout) wallet. REQUIRED for stratum; empty in proxy mode means the daemon mines to ITS configured address (you donate to the node operator). |
| `work_source` | string | `"proxy"` | Where xtminer gets work: `"proxy"` (xmrig_proxy HTTP) or `"stratum"` (direct pool, Monero dialect). Pools of both types may be mixed in one chain. |
| `algorithm` | string | `"rx/tari"` | Proof-of-work algorithm to mine (registry name). All ENABLED pools must share one; xtminer runs a single RandomX engine per pool chain, so mining Tari and Monero at the same time takes two configs and two processes; unknown names are a hard startup error. Changing it requires a restart. `"rx/2"` selects RandomX v2 (Monero's post-fork core): it is registered but dormant until Monero announces its activation height; no pool serves rx/2 jobs yet, and rx/2 only accepts Monero-dialect stratum pools (it cannot mine Tari RandomXT blobs, which are RandomX v1). |
| `enabled` | boolean | `true` | Include this pool in the failover chain. Set `false` to keep an entry defined but skip it (a standby pool). Toggling is live. |
| `worker_id` | string | `"XTMiner"` | Rig name; worker part of the stratum login string and the "Miner ID" line in notifications; falls back to `wallet_address`. |
| `worker_separator` | string | `"."` | Stratum: separator between wallet and worker in the login string; per pool, differs by pool (LuckyPool rejects `"/"`). |
| `password` | string | `"x"` | Stratum: login password (xmrig convention). |

Stratum submit nonce width is auto-detected per pool at connect: xtminer
submits one dummy 16-hex-nonce share and reads the pool's error, where a
nonce-parse error means the pool only takes the low u32 (8-hex submits, e.g.
LuckyPool) and anything else means full 64-bit (Kryptex, snipanet). An older
`nonce_width` key is still parsed and ignored.

### `[mining]`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `max_randomx_vms` | integer | `0` (auto: `[tuning]` verdict or all logical cores) | Number of RandomX VMs (parallel mining threads), capped by L3 cache availability |
| `allow_smt` | boolean | `true` | Let VMs land on SMT sibling pairs. Only applies with an explicit `max_randomx_vms >= 1`; auto (`0`) always uses all logical cores. Restart required. |
| `template_poll_interval_secs` | integer | `5` | Background template poll interval; `0` disables the background poller. Restart required. |
| `reconnect_delay_secs` | integer 1-300 | `5` | Pause before re-dialing after a dropped connection, a login failure or a pool switch, shared by every pool in the failover chain. `0` is clamped to `1` (a hot retry loop is how a rig earns a ban). Applies at the next driver re-dispatch, so a hot reload takes effect on the next reconnect. |
| `priority` | integer 0-5 | `0` (unchanged) | Process priority on xmrig's scale: `1` idle, `2` below normal / nice 10, `3` normal, `4` above normal / nice -5, `5` high / nice -10. `--priority` overrides for a run. Negative nice needs root or `CAP_SYS_NICE`; a rejected level warns and mining continues. Restart required. |

The VM count that produces the highest total hashrate is not simply the
number of cores or threads. Every RandomX VM keeps its own ~2 MiB scratchpad
and streams the shared dataset. Once several VMs land on the same L3 cache
slice each one runs measurably slower, so on CPUs with split L3 the peak often
sits well below the thread count. In the other direction, SMT siblings can still
add throughput while the cache is not yet saturated, so the optimum can land above the physical core count. Where the
peak falls depends on the CPU's cache topology and SMT behavior, so xtminer
measures it: `xtminer --bench-sweep SECONDS` benches every VM count twice,
descending (max→1) first, then ascending back up to all logical cores, averaging
each point so thermal bias cancels between the passes, and writes the winning
count plus the full curve into the `[tuning]` section of config.toml, where later runs apply
it automatically (fingerprint-checked; an explicit `max_randomx_vms` overrides).

`xtminer --priority N` sets the process priority on xmrig's 0-5 scale (`0` leaves it
alone, `1` idle, `2` below normal / nice 10, `3` normal, `4` above normal / nice -5,
`5` high / nice -10); `[mining] priority` sets the same thing persistently. Negative
nice levels need root or `CAP_SYS_NICE`; a rejected level is a warning and mining
continues at the previous priority.

`xtminer --threads N` pins the VM count for one run without touching the file:
it outranks `max_randomx_vms`, the stored `[tuning]` verdict and the
L3-cache cap (the override is logged), and it is clamped to the machine's
logical processor count. Use it when a supervisor (Tari Universe, systemd, a
HiveOS wrapper) decides the thread budget and needs the number it asked for.

`xtminer --url URL --user WALLET[.WORKER]` points the miner at one destination
for a whole run, with xmrig's flag names, and replaces the `[[pool]]` failover
chain with that single entry; for a supervisor that already knows where work
comes from and has no interest in a chain. `--user` is the payout address plus
an optional worker suffix (`WALLET`, `WALLET.rig`, `WALLET/rig`); the split is
unambiguous because base58 addresses contain neither `.` nor `/`, and without a
suffix the worker keeps xtminer's default name. `--work-source auto|stratum|proxy`
says how work arrives: the default `auto` treats an `http(s)://` URL as the
xmrig_proxy on a Tari node and anything else as pool stratum. A scheme-less
proxy URL cannot be inferred; `127.0.0.1:18085` looks exactly like a stratum
endpoint, so a supervisor that passes its local proxy that way must add
`--work-source proxy`; xtminer warns when the URL is a local endpoint that
auto resolved to stratum. `--daemon` is the xmrig notation for the same thing
(proxy mode, only valid together with `--url`/`--user`; combining it with
`--work-source stratum` is an error). The pair is re-applied after every config
reload and managed-config push, so a live edit cannot move a supervised miner
somewhere else. Everything the two flags cannot express
(per-pool algorithm, password, a second standby pool) still comes from the
`[[pool]]` chain; use the config file for those.

On the first load of a machine with no matching verdict (and no explicit
VM count), xtminer offers the sweep interactively; a choice of 10, 20 or
30 seconds per point with a total-time estimate, Enter to skip, and, if
accepted, runs the sweep and continues mining on the fresh verdict. The
wizard ends with the same offer plus a second one: *start mining right
away?* (`[y/N]`, default N). Accepting it re-executes xtminer without
`--wizard` (after the sweep, if one was chosen) so the session gets the
full normal startup; MSR, huge pages, notifications, and runs until you
Ctrl+C it. The offer only appears on an interactive terminal: scripted or
piped wizard runs can never start a session, whatever their input says.
Headless/pipe-launched runs never block: they print a one-line tip to run
`xtminer --bench-sweep` manually instead.

> Config keys are version-coupled. xtminer parses its config strictly; an
> unknown section or key is a load error, so a typo cannot silently do nothing.
> The flip side: a config that contains a key an older binary does not know will
> refuse to start on that binary. Deploy the new binary before writing new keys
> into a fleet's config files, or pass them as CLI flags (`--threads`,
> `--priority`, `--randomx-mode`) until every rig is updated.

### `[randomx]`

RandomX-specific memory and power tuning.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `huge_pages` | boolean | `true` | Linux: auto-raise `vm.nr_hugepages` before mining, restore on shutdown (best-effort; requires root). Windows: attempt 2 MB large pages via SeLockMemoryPrivilege; needs elevation or the *Lock pages in memory* right. See [Huge Pages](#huge-pages-recommended-for-full-hashrate) |
| `wrmsr` | boolean | `true` | MSR modulation master switch; apply per-arch power-management writes so sustained RandomX holds higher clocks (like xmrig's `wrmsr`) |
| `rdmsr` | boolean | `true` | Save original register values and restore them on shutdown |
| `msr` | string array | *(unset)* | Custom MSR writes overriding the auto-detected preset, in xmrig's `"0xREG:0xVALUE"` or `"0xREG:0xVALUE:0xMASK"` format |
| `mode` | string | `"auto"` | RandomX memory layout; xmrig's `--randomx-mode` names. `auto` resolves to `fast`; `fast` builds the full ~2 GiB dataset per NUMA node (maximum hashrate); `light` builds no dataset; one shared 256 MiB cache, hashing straight out of it. `--randomx-mode` overrides for a run. RESTART-required. |

`light` is the mode an "Eco" setting actually wants: it is 4-8x slower per
thread, but it costs a fraction of the memory and has nothing to build when the
seed changes. Measured on a 4-core box at 2 VMs: 2.41 GB → 279 MB peak RSS,
638 → 115 H/s. On a 128-thread Windows box at 8 VMs: 1.07 KH/s → 215
H/s. Use it when the machine must stay usable (laptops, desktops, a rig that
shares the CPU).

MSR modulation requires root (or `CAP_SYS_RAWIO`) and the `msr` kernel module
loaded with write access (`modprobe msr allow_writes=on`). Without them xtminer
logs a warning that hashrate will be low and keeps mining; MSR problems
are never fatal.

On Windows the same setting uses the WinRing0x64 ring-0 driver (BSD,
© 2007-2009 OpenLibSys.org; the same driver xmrig ships). xtminer installs it
on demand as a demand-start service from `WinRing0x64.sys` next to the
executable (release zips include it; the installer copies it). Requirements:
Run as Administrator, and Secure Boot / the Microsoft vulnerable-driver
blocklist must not block the driver. The service is stopped and removed again
on clean exit; nothing is configured system-wide otherwise.

### `[display]`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `hashrate_report_secs` | integer | `10` | Seconds between periodic hashrate report lines; `0` disables the report entirely. `--report-secs` overrides for the run. |
| `hashrate_windows` | string array | `["30", "5m", "15m", "1h"]` | Rolling windows shown in each report line (and the periodic report event). Durations: bare seconds or `s`/`m`/`h`/`d` suffix. Sorted narrowest-first; unfilled windows show "Soon". The shortest window feeds the EMA display and hashrate-drop alert. |
| `show_total_hashes` | boolean | `false` | Append the cumulative session hash count to each report line. `--show-total-hashes` overrides for the run. |
| `per_vm_hashrate` | boolean | `false` | Log a per-VM rate breakdown after each report (`vm[N][cCORE] rate`). `--per-vm-hashrate` overrides for the run. |
| `hash_logging_interval` | integer | `50000` | Hashes between per-VM debug log lines; `0` disables progress logging. Restart required; snapshotted into the mining loop at startup. |

### `[logging]`

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `level` | string | `info` | Log level (error, warn, info, debug, trace). Applied at startup and live via config hot-reload; RUST_LOG wins at startup only. |

### `[notifications]`

This section configures when the miner raises alerts and reports, not how
they are delivered. The miner posts unified events to its status API and
event feed; whatever consumes them is up to the operator, so there are no SMTP
or recipient keys here and earlier `[notifications.email]` blocks are rejected
at load time.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `report_interval_secs` | integer | `3600` | Live: seconds between periodic detailed reports; `0` disables them. Re-read by the monitor thread every tick, so edits apply without a restart. |
| `hashrate_drop_threshold` | float | `0.9` | Live: alert when the narrow-window rate falls below this fraction of the EMA baseline; `1.0` disables drop alerts. Re-read by the monitor thread every tick; hot-reload edits apply without a restart. |
| `block_gap_threshold_secs` | integer | `0` | Restart required: seconds of no chain-tip advance before a gap alert fires (`0` = disabled). Snapshotted into the template poller at startup. |
| `block_gap_cooldown_secs` | integer | `3600` | Restart required: minimum seconds between consecutive gap alerts. |
| `block_gap_confirm_secs` | integer | `120` | Restart required: extra stall time required before a gap alert fires (anti-flap); `0` alerts immediately at the threshold. |

### `[api]`

xmrig-compatible HTTP API; local control/metrics surface mirroring the
endpoints Tari Universe and monitoring tools poll on xmrig (`GET /1/summary`,
`/2/summary`, `/api.json`, `/2/backends`, `GET+PUT /1/config` and `/2/config`,
`POST /json_rpc` with pause/resume/stop). Binds loopback only.

`/2/summary` also carries the donation disclosure; `"donation": {"percent":
1.0, "enabled": true}`; read live, so a supervisor showing a donation dial
displays the percentage the miner is actually using after any hot reload or
managed-config push, not the one it was launched with. `0` (and therefore
`enabled: false`) means the operator opted out.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `enabled` | boolean | `false` | Serve the API (like xmrig, off unless enabled). `--api` enables it for the run. |
| `port` | integer | `18088` | Listen port. `--api-port` overrides for the run (does not enable). |
| `token` | string | `""` | Bearer access token; empty = no auth (loopback only). `--api-token` overrides for the run (does not enable). |

## NUMA (multi-socket)

On a multi-socket machine (e.g. dual EPYC), xtminer applies a
per-NUMA-node dataset replica model:

- One full ~2 GiB dataset replica per NUMA node. The replica for a node is
  allocated while the process memory policy is bound to that node, so its
  pages land locally on that socket. The first node's replica is generated
  from the 256 MB cache; every other node's replica is a copy of it (a fast `memcpy` of the generated items).
- Each mining VM is assigned to a node (VMs split across nodes in
  proportion to each node's core count) and pinned to a single core of
  that node. Every dataset read and scratchpad access is then local DRAM,
  nothing crosses the inter-socket link.

The result: hashrate scales with socket count (a second socket adds roughly a
second socket's worth of rate, instead of the near-zero gain an interleaved
shared dataset gives). Single-socket hosts get one shared dataset with pinned
threads.

Windows: the same per-node model applies. Topology comes from
`GetLogicalProcessorInformationEx` and core pinning from
`SetThreadGroupAffinity`, so machines with more than 64 logical processors
(Windows splits them into processor groups) are handled: cores are tracked as
group-aware global ordinals, and each mining VM is pinned exactly, group
boundaries included. Node binding is thread-based (first-touch placement),
Windows has no process memory policy; the dataset replica allocated while the
loader thread is pinned to the node lands locally. 2 MB large pages come via
`SeLockMemoryPrivilege`: xtminer enables that privilege itself at startup and
reports on the status line whether it took (see [Huge Pages](#huge-pages-recommended-for-full-hashrate));
without elevation every allocation falls back to 4 KB pages. The Linux
`vm.nr_hugepages` machinery does not apply.

## Huge pages (recommended for full hashrate)

### Windows

Large pages on Windows are gated by the SeLockMemoryPrivilege ("Lock
pages in memory" right). At startup xtminer enables that privilege for its own
process and probes whether it took, then reports reality on the status line:

- `Huge pages: available; 2048 KB pages via SeLockMemoryPrivilege (RandomX allocator)` (green),
  RandomX will allocate dataset replicas and scratchpads on 2 MB pages.
- `Huge pages: unavailable; run as Administrator or grant the 'Lock pages in memory' right…` (red); every allocation falls back to 4 KB pages;
  mining works, at a lower hashrate.

To get full performance, either run xtminer elevated or grant your user
the *Lock pages in memory* right (`secpol.msc` → Local Policies → User Rights
Assignment, or `lusrmgr.msc` → Users → Properties). `randomx.huge_pages = false` disables large-page allocation
entirely.

#### MSR writes are off by default on Windows

On Linux, xtminer applies per-arch MSR presets by default; it is a `pwrite` to
`/dev/cpu/N/msr` and costs nothing when it fails. Windows has no user-mode MSR
path, so the same tuning means installing and loading a kernel driver
(`WinRing0x64.sys`, the OpenLibSys driver xmrig also ships) as a demand-start
service. That is a different class of action; a ring-0 driver on disk, an
elevated process, and something AV products have opinions about, so the
default is inverted: `wrmsr` is `false` on Windows unless you ask for it, and
the status line says why,

```
SYSTEM TUNING  MSR: off (Windows default; needs an elevated process + WinRing0x64.sys;
               set [randomx] wrmsr = true to opt in)
```

Two things decide whether it will work, and neither is knowable from the CPU
model:

- Elevation. `AddService` needs Administrator; without it the driver install
  fails with access-denied and mining continues untuned.
- Memory Integrity / HVCI (Windows Security → Device security → Core
  isolation). With it on, the driver is refused (`error 577`) and the Microsoft
  vulnerable-driver blocklist flags WinRing0 by name. With it off the driver
  loads normally.

Both outcomes are safe: a driver-load failure is logged and ignored, and
untuned power management costs hashrate, never correctness.

To opt in: the Windows release zip ships `WinRing0x64.sys` next to
`xtminer.exe` (with its BSD licence as `WinRing0-LICENSE`), so a normal
install already has it; a hand-built copy needs the file from
`packaging/winring0/`. Run elevated, set

```toml
[randomx]
wrmsr = true
```

`rdmsr` (default `true`) writes the original register values back on a clean
exit. Either way; with `rdmsr` on or off; the service this process installed
is stopped and removed on the way out, so nothing is left registered on the
machine; a pre-existing service is left alone. A force-quit skips destructors,
and the next run reuses the demand-start service.

The driver is neither signed nor allow-listed by this project: shipping a
ring-0 driver is the operator's call, which is exactly why it is not the
default. If you
distribute xtminer in a managed environment, prefer `wrmsr = false` and let
IT set the blocklist policy deliberately.

### Linux

Two things use 2 MB huge pages (when available):

- the dataset replicas; each ~2 GiB replica wants 1040 free 2 MB
  pages (a dual-socket box needs at least 2080), and
- the per-VM 2 MB scratchpads; one page each. A scratchpad on a single
  2 MiB page is one dTLB entry per thread; the 4 KB alternative costs
  512 and, with many threads per socket, thrashes the shared per-core L2
  TLB so scratchpad lines get evicted out of L3.

So the total footprint is `1040 × node count + thread count` pages (e.g.
2272 for a dual-socket box with 192 threads).

If the host runs short, xtminer detects the allocation failure and
automatically falls back to regular 4 KB pages per object; a dataset
replica or a single VM's scratchpad degrades, mining continues at a lower
hashrate, and a warning is logged with the remediation steps.

To get full performance, reserve enough huge pages before starting xtminer:

```bash
# Dual-socket box: 2 replicas x 1040 pages + 192 scratchpads
sudo sysctl -w vm.nr_hugepages=2272

# Verify there are free pages
grep -i huge /proc/meminfo   # look at HugePages_Free
```

If you start xtminer first and it falls back, you can free the pages and
restart it; the fallback is latched for the life of the process, so a
restart re-attempts huge pages.

## API endpoints

### POST /

#### getblocktemplate
Returns a new block template from xmrig_proxy.

Parameters:
- `id` (optional): Request ID
- `params` (optional): Wallet address for coinbase

Response:
- `blocktemplate_blob`: Mining blob in hex
- `seed_hash`: RandomX seed hash (32 bytes hex)
- `difficulty`: Target difficulty
- `height`: Block height
- `reserved_offset`: Byte offset of the nonce within the blob (35 for RandomXT; required; jobs without it are rejected)
- `min_nonce`: Minimum nonce value
- `max_nonce`: Maximum nonce value

#### submitblock
Submits a found block to xmrig_proxy.

Parameters:
- `id` (optional): Request ID
- `params`: JSON array containing the block blob in hex; `["<blocktemplate_blob>"]`

## Donations

Donations are on by default at 1% of mining units. xtminer donates a
configurable fraction of blocks and sessions, split evenly between two
hard-coded addresses:

- half to the xtminer/edgecase developers,
- half to the Tari development community.

The percentage is the only knob: `[donations] percent = 1` (the default)
donates 1% of mining units, and `0` opts out entirely. Editing `donations.percent`
in `config.toml` hot-reloads into the running miner: proxy-mode templates
pick it up on the next fetch, stratum sessions restart so the next
login carries the new share. `--donation-percent PERCENT` overrides the
file (and hot-reload edits) for the whole run. Recipients are compile-time
constants in the binary, so config decides the amount and never the destination;
a build that alters them is visible in the embedded strings
(`strings xtminer | grep -A1 donation`) or in the source.

## Managed configuration from a fleet service

xtminer can take its configuration from a fleet service. It presents a per-miner
token and receives only its own managed document, which is merged over the local
`config.toml`. Managed values win; explicit CLI flags outrank both, so a managed
update cannot override a flag the operator passed. A change goes through the same
hot-reload pipeline a file edit uses, so it behaves exactly like an operator
editing `config.toml`, including the split between live and restart-required
keys.

The merged result is cached next to `config.toml` with owner-only permissions,
so a miner boots on its managed config while the service is down; with no cache
it runs on the local file alone. A dead service never blocks mining. Fields the
local schema has no equivalent for are ignored.

Keys live in the `[centcom]` section, documented in `config-sample.toml`: the
endpoint, a miner id and a one-time token, plus `poll_secs` (the re-fetch
interval) and `heartbeat_secs` (uptime/version/hashrate reporting). Without that
section none of it runs; the cost of the feature is one idle module. Poll and
heartbeat failures are non-fatal, and managed-config startup notices print to
the console because they precede file-log initialization.

## Mining blob format

Tari's template is 76 bytes:

| Offset | Length | Description |
|--------|--------|-------------|
| 0-2 | 3 bytes | Zero padding |
| 3-34 | 32 bytes | Mining hash |
| 35-42 | 8 bytes | Nonce (big-endian) |
| 43 | 1 byte | pow_algo (2 = RandomXT) |
| 44-75 | 32 bytes | Padding |

> The nonce offset is not hard-coded: it is read from the proxy's
> `reserved_offset` field (35 for RandomXT/Tari) and validated before mining,
> it must be in `1..=68` so the 8-byte nonce fits within the 76-byte blob without
> overwriting the padding or mining-hash region. A missing field (which
> deserializes to `0`) is rejected.

## Mining logic

1. Connect to xmrig_proxy via HTTP
2. Fetch block template via `getblocktemplate`
3. Parse mining blob (76 bytes)
4. Extract seed hash for RandomX VM
5. Iterate nonces in range [min_nonce, max_nonce]
6. Calculate hash using RandomX for each nonce
7. Submit block if solution found
8. Repeat for new templates

## Building

This project depends on the [`randomx-rs`](https://github.com/potr3288/randomx-rs) fork (pinned to a specific commit in `Cargo.toml`), which adds the `Send`/`Sync` bounds needed for a shared RandomX dataset. Cargo fetches it from GitHub automatically; no local checkout or specific directory layout is required.

### Linux

```bash
cargo build --release
```

No extra steps: the Rust toolchain and a C/C++ compiler (gcc or clang) are all the build needs.

### Windows (MSVC)

Prerequisites:

- Visual Studio Build Tools 2022 with the "Desktop development with C++"
  workload (provides `cl.exe`, `ml64.exe`, and the Windows SDK).
- Ninja; `winget install Ninja-build.Ninja`.

Open an x64 Native Tools Command Prompt (so `cl.exe` and the SDK are on
PATH) and run:

```bat
cargo build --release
```

The build compiles the RandomX support layer with clang-cl when LLVM is
installed (`winget install LLVM.LLVM`), otherwise with `cl.exe`. With the
current randomx-rs pin (rev `9d89614`+) the two are within noise of each other
on RandomX; the historical cl.exe slowdown is fixed, so LLVM is optional.
If you install LLVM after a first build, run `cargo clean -p randomx-rs` once
so the cached build picks it up.

To force a specific compiler, set `RANDOMX_MSVC_CXX` to the full path of
`clang-cl.exe`, or to `0`/`cl` to force the stock compiler:

```bat
set "RANDOMX_MSVC_CXX=0" && cargo build --release
```

### Windows (mingw-w64 / MSYS2, GNU toolchain)

`windows-gnu` builds of `xtminer.exe` are supported. In an MSYS2 shell with
`mingw-w64-x86_64-gcc` (16.x tested), `mingw-w64-x86_64-ninja` and
`mingw-w64-x86_64-cmake` installed:

```bash
pacman -S mingw-w64-x86_64-{gcc,ninja,cmake} mingw-w64-x86_64-rust
cargo build --release --target x86_64-pc-windows-gnu
```

The mingw build sets RandomX's `ARCH` CMake flag to `native` (the fork does
this automatically; MSVC builds need no flag). MinGW links `libstdc++` for
RandomX's C++ objects and `advapi32` for its `SeLockMemoryPrivilege` calls.

### macOS (Intel + Apple Silicon)

Prerequisites:

- Xcode Command Line Tools; `xcode-select --install` (provides the
  C/C++ compiler RandomX's support layer builds against).
- Rust toolchain; `curl https://sh.rustup.rs -sSf | sh`.

Then build natively on the Mac:

```bash
git clone https://github.com/PotR3288/xtminer.git
cd xtminer
cargo build --release
# -> target/release/xtminer
```

Works on both Intel (x86_64) and Apple Silicon (aarch64); RandomX's JIT
compiles for the host ISA at runtime. Cross-building from Linux is also
supported; this is how the release binaries are produced:

```bash
pip install cargo-zigbuild ziglang
rustup target add x86_64-apple-darwin aarch64-apple-darwin
cargo zigbuild --release --target x86_64-apple-darwin    # Intel Macs
cargo zigbuild --release --target aarch64-apple-darwin   # Apple Silicon
```

What you lose on macOS: no huge pages, no MSR power modulation, and no
per-core pinning (macOS exposes thread affinity as unordered slots rather
than core bitmasks); `--check` reports these as unavailable rather than
failures. Mining works; expect a lower hashrate than a tuned Linux/Windows
box on the same silicon.

Gatekeeper: release binaries are unsigned. If macOS refuses to run one
downloaded from GitHub, right-click → Open once, or clear the quarantine
attribute: `xattr -d com.apple.quarantine ~/xtminer/xtminer` (the installer
does this automatically).

### RandomX instruction-set selection

`RANDOMX_ARCH` (CMake `ARCH` override) is honored everywhere: on `windows-gnu`
it defaults to `native`; on Linux/MSVC builds it defaults to `default` so
release binaries stay portable across CPUs. Set it explicitly (e.g.
`RANDOMX_ARCH=native cargo build --release`) for a CPU-specific build.

## Acknowledgments

[XMRig](https://github.com/xmrig/xmrig) is the reference CPU miner this project
is built against. Wherever xtminer speaks an "xmrig-compatible" protocol or
follows an "xmrig convention", it is adopting a convention that already works: the
JSON-RPC and HTTP APIs, the pool login string, the MSR presets and the CLI flag
names all come from xmrig. Thanks to its authors and contributors.

## License

BSD-3-Clause. See [LICENSE](LICENSE). Third-party components and the license
text for each are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
