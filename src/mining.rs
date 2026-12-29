// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Mining logic using RandomX with multi-threaded VMs.
//!
//! Each `RandomXVM` is created once at startup and reused across jobs via
//! `reinit_dataset()` on seed change: this avoids the expensive FFI allocation + JIT
//! compilation that would occur if a new VM were created per job.
//!
//! Per-iteration hashing uses the streaming API (`hash_first`/`hash_next`/`hash_last`)
//! which amortizes VM re-initialization across the nonce range. Semantics: `hash_next(input_i)` writes the hash of the PREVIOUS input,
//! so the checked nonce/blob is the pending one, and `hash_last` flushes the tail at
//! the end of the range.
//!
//! Each `RandomXVM` lives behind an `Arc<Mutex<>>` only so the bench path can share a
//! `VmState`; while mining, the owning worker holds the guard for the thread's entire
//! lifetime, so it is uncontended. The shared dataset
//! (the ~2 GB RandomX dataset) is cloned into each VM via Arc, allowing parallel hashing.

use crate::algo::randomxt;
use crate::api;
use crate::http_client::{HttpClient, HttpClientError};
use crate::notifications::{Dispatcher, Event};
use crate::numa::{self, NodeTopology};
use crate::randomx_state::{PrepareStatus, RandomXState, WaitOutcome};
use crate::rate::{prune_samples, window_rate};
use randomx_rs::{RandomXError, RandomXFlag, RandomXVM};
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

/// Backoff before retrying after a skipped job or an unresolved dataset build.
/// Same pacing as the getblocktemplate error path.
pub const JOB_SKIP_BACKOFF: Duration = Duration::from_secs(5);
/// How long to wait for a dataset build before skipping the job (and re-waiting
/// on the next iteration; a timeout is not fatal).
pub const DATASET_WAIT_SECS: u64 = 300;
/// Rolling windows shown in the periodic hashrate report: (seconds, label),
/// narrowest first. The widest window also bounds how long samples are kept.
/// Built from `mining.hashrate_windows` in the config; see
/// `build_report_windows`. The default is 30s / 5m / 15m / 1h.
type ReportWindows = Vec<(u64, String)>;

/// Historical default report windows: 30 s, 5 m, 15 m, 1 h.
const DEFAULT_HASHRATE_WINDOWS: [(u64, &str); 4] =
    [(30, "30s"), (300, "5m"), (900, "15m"), (3600, "1h")];

/// Label for a window of `secs`: `90s`, `5m`, `2h`, `1d` style.
fn window_label(secs: u64) -> String {
    if secs >= 86_400 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs >= 3600 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{}s", secs)
    }
}

/// Build the report windows from the configured `mining.hashrate_windows`
/// entries (durations: `90`, `"90s"`, `"5m"`, `"2h"`, `"1d"`). Unparseable
/// entries are warned about and skipped; if nothing valid remains the
/// ones fall back to the default. The list is sorted narrowest-first (display
/// order and the narrowest-first EMA seeding both depend on it).
fn build_report_windows(entries: &[String]) -> (ReportWindows, Vec<String>) {
    let mut bad = Vec::new();
    let mut windows: Vec<(u64, String)> = Vec::new();
    for e in entries {
        match crate::config::parse_window_secs(e) {
            Some(0) => bad.push(format!("{e} (zero; must be > 0)")),
            Some(secs) => windows.push((secs, window_label(secs))),
            None => bad.push(e.clone()),
        }
    }
    if windows.is_empty() {
        warn!(
            "No valid mining.hashrate_windows entries ({:?}); using the default 30s/5m/15m/1h",
            entries
        );
        windows = DEFAULT_HASHRATE_WINDOWS
            .iter()
            .map(|&(s, l)| (s, l.to_string()))
            .collect();
    } else {
        windows.sort_by_key(|&(s, _)| s);
        windows.dedup_by_key(|&mut (s, _)| s);
    }
    (windows, bad)
}

/// (seconds, label) of the widest configured window; bounds sample retention.
fn widest_window(windows: &ReportWindows) -> u64 {
    windows.last().map(|&(s, _)| s).unwrap_or(3600)
}
/// Bounded retry for block submission. Transport failures and timeouts are
/// transient, but a found block is the entire payoff, so never lose it to a
/// single failed request. `RpcError` (proxy rejected the blob) is final.
const SUBMIT_ATTEMPTS: usize = 3;
const SUBMIT_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Consecutive template-fetch failures required before a ProxyConnectionLost
/// notification fires (and before mining is considered disrupted). A single
/// failed fetch (one timeout, one reset connection) is a normal blip on a
/// long-running miner; alerting (and restoring) per blip is what caused the
/// Lost/Restored alert flapping. Reset to 0 on any successful fetch.
const NOTIFY_AFTER_FETCH_FAILURES: usize = 3;

/// Shared template-fetch-failure accounting for both loop branches (the
/// normal path and the halted recovery path): per-failure file log, failover
/// rotation, and the ProxyConnectionLost latch. Kept in one place so the two
/// branches cannot drift: the recovery branch must not skip the latch
/// entirely, so a sustained outage that set `halted` early could never fire
/// the event. The console line fires once per episode, latched
/// like the notification: file-only error! lines left operators staring at a
/// silent miner during multi-second proxy outages while stratum rejections
/// were bold red on the console.
fn report_template_fetch_failure(
    fetch_failures: &mut usize,
    pools: &crate::pool_failover::PoolManager,
    pool_index: usize,
    notifier: &Dispatcher,
    error: &str,
) {
    error!("Failed to get block template: {}", error);
    *fetch_failures += 1;
    // The threshold hit rotates the selection; the NEXT fetch goes through
    // the new pool. Same-pool retries count up until then.
    match pools.report_failure(pool_index) {
        Some(next) if next != pool_index => {
            info!("Next template fetch will use pool priority {}", next);
        }
        _ => {}
    }
    // The ProxyConnectionLost event fires only when the outage persists
    // across NOTIFY_AFTER_FETCH_FAILURES consecutive fetches. One successful
    // fetch resets the counter, so isolated blips stay silent (they still
    // rotate failover as before).
    if *fetch_failures >= NOTIFY_AFTER_FETCH_FAILURES && !notifier.is_proxy_lost_sent() {
        notifier.mark_proxy_lost_sent();
        // Connection is gone: reset the uptime stamp so the next successful
        // fetch starts a fresh episode.
        notifier.connected_since().store(0, Ordering::Relaxed);
        crate::console::error_red(&format!(
            "Proxy connection lost after {} failed template fetches: {}",
            *fetch_failures, error
        ));
        notifier.send(Event::ProxyConnectionLost {
            error: error.to_string(),
        });
    }
}

// ─── Pretty formatting helpers ───────────────────────────────────────────────

pub fn format_hashrate(rate: f64) -> String {
    if rate >= 1_000_000.0 {
        format!("{:.2} MH/s", rate / 1_000_000.0)
    } else if rate >= 1_000.0 {
        format!("{:.2} KH/s", rate / 1_000.0)
    } else {
        format!("{:.2} H/s", rate)
    }
}

fn format_count(count: u64) -> String {
    if count >= 1_000_000_000 {
        format!("{:.2} GH", count as f64 / 1_000_000_000.0)
    } else if count >= 1_000_000 {
        format!("{:.2} MH", count as f64 / 1_000_000.0)
    } else if count >= 1_000 {
        format!("{:.2} KH", count as f64 / 1_000.0)
    } else {
        format!("{} H", count)
    }
}

/// Assign `max_vms` VMs to NUMA nodes and single cores.
///
/// The VM count is split across nodes proportionally to each node's core
/// count (largest remainder; more cores means more VMs, and the split
/// always sums to exactly `max_vms`), and each node's VMs are distributed
/// round-robin across that node's cores (one VM per core, wrapping if there
/// are more VMs than cores, e.g. SMT siblings).
///
/// PHYSICAL-FIRST: when sibling information is available and `max_vms` fits
/// within the machine's physical core count, only one VM per physical core
/// is assigned (the lowest-numbered logical CPU of each sibling group). Two
/// RandomX VMs on the SMT siblings of one core lose L1/L2/L3 capacity per
/// thread (the classic Zen ~30% per-thread loss), so SMT is engaged only
/// when the VM count exceeds the physical core count (then the full logical
/// list round-robins, spreading VMs across all siblings). Physical-cores-only is the default; SMT-on-top is the deliberate opt-in.
///
/// An empty topology (non-Linux / sysfs unavailable) degrades to the
/// The default: every VM on node 0, unpinned.
fn assign_vms_to_nodes(max_vms: usize, nodes: &[NodeTopology]) -> Vec<(u32, Option<usize>)> {
    if max_vms == 0 {
        return Vec::new();
    }
    if nodes.is_empty() {
        return vec![(0, None); max_vms];
    }

    // Prefer one VM per physical core when the count fits and the platform
    // can identify sibling groups; otherwise round-robin the full logical
    // list (unknown topology or deliberate SMT oversubscription).
    let per_node_reps: Vec<Option<Vec<usize>>> = nodes
        .iter()
        .map(|n| numa::physical_core_representatives(&n.cpus))
        .collect();
    let total_reps: usize = nodes
        .iter()
        .zip(&per_node_reps)
        .map(|(n, r)| r.as_ref().map_or(n.cpus.len(), Vec::len))
        .sum();
    let use_physical = max_vms <= total_reps && total_reps > 0;

    // L3-slice (CCX) awareness: order each node's cpu list so consecutively
    // assigned VMs alternate between L3 instances instead of clustering on
    // one CCX. On single-L3 parts (or missing sysfs info) this is a no-op.
    let ordered: Vec<Vec<usize>> = nodes
        .iter()
        .zip(&per_node_reps)
        .map(|(n, r)| {
            let base = match (use_physical, r) {
                (true, Some(reps)) => reps,
                _ => &n.cpus,
            };
            match numa::l3_groups(base) {
                Some(groups) => numa::interleave_groups(base, &groups),
                None => base.clone(),
            }
        })
        .collect();
    let lists: Vec<(u32, &[usize])> = nodes
        .iter()
        .zip(&ordered)
        .map(|(n, l)| (n.id, l.as_slice()))
        .collect();

    assign_with_lists(max_vms, &lists)
}

/// Core of the assignment: largest-remainder split of `max_vms` across the
/// given node core lists (weighted by list length), then round-robin within
/// each node. Pure so tests can drive it with synthetic topologies.
fn assign_with_lists(max_vms: usize, lists: &[(u32, &[usize])]) -> Vec<(u32, Option<usize>)> {
    // Largest-remainder proportional split, weighted by core count.
    let total_cores: u64 = lists.iter().map(|(_, l)| l.len() as u64).sum();
    let per_node: Vec<usize> = if total_cores > 0 {
        let total_vms = max_vms as u64;
        let mut shares: Vec<u64> = lists
            .iter()
            .map(|(_, l)| total_vms * (l.len() as u64) / total_cores)
            .collect();
        // Give the leftover VMs to the nodes with the largest fractional
        // remainders (ties broken by node position for determinism).
        let mut order: Vec<(u64, usize)> = lists
            .iter()
            .enumerate()
            .map(|(i, (_, l))| (total_vms * (l.len() as u64) % total_cores, i))
            .collect();
        order.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let leftover = (total_vms - shares.iter().sum::<u64>()) as usize;
        for &(_, i) in order.iter().take(leftover) {
            shares[i] += 1;
        }
        shares.iter().map(|s| *s as usize).collect()
    } else {
        // Unknown core counts: split evenly (largest remainder).
        let base = max_vms / lists.len();
        let rem = max_vms % lists.len();
        (0..lists.len())
            .map(|i| base + if i < rem { 1 } else { 0 })
            .collect()
    };

    // Round-robin the cores within each node (VMs are grouped by node, so
    // each node's VMs sit next to each other, so its nonce chunks tile
    // contiguously on that socket).
    let mut out: Vec<(u32, Option<usize>)> = Vec::with_capacity(max_vms);
    for (i, (node_id, list)) in lists.iter().enumerate() {
        for k in 0..per_node[i] {
            let core = if list.is_empty() {
                None
            } else {
                Some(list[k % list.len()])
            };
            out.push((*node_id, core));
        }
    }
    out
}

/// Compute the nonce range assigned to VM `vm_id` (of `max_vms`, `max_vms >= 1`)
/// within the INCLUSIVE range `[min_nonce, max_nonce]`.
///
/// The range is treated as the half-open interval `[min_nonce, max_nonce + 1)`
/// so the mining loop (`for nonce in start..end`) attempts `max_nonce` itself,
/// not just up to `max_nonce - 1`. The first `max_vms - 1` VMs get chunks of
/// `count / max_vms`, and the last VM absorbs the remainder, so the chunks tile
/// the whole inclusive range with no gaps and no duplicates, and the last
/// chunk's half-open end is exactly `max_nonce + 1`.
fn nonce_chunk(min_nonce: u64, max_nonce: u64, vm_id: usize, max_vms: usize) -> (u64, u64) {
    // Number of nonces to attempt: every value in [min_nonce, max_nonce] inclusive.
    let total_nonces = max_nonce.saturating_sub(min_nonce).saturating_add(1);
    let chunk_size = if total_nonces > 0 {
        total_nonces / max_vms as u64
    } else {
        0
    };
    let chunk_start = min_nonce.saturating_add((vm_id as u64) * chunk_size);
    let chunk_end = if vm_id == max_vms - 1 {
        // Last VM reaches the top of the range: the half-open end is max_nonce + 1,
        // so the `start..end` loop includes max_nonce.
        max_nonce.saturating_add(1)
    } else {
        chunk_start.saturating_add(chunk_size)
    };
    (chunk_start, chunk_end)
}

/// Cheap per-instance entropy: process id XOR golden-ratio-mixed wall-clock
/// nanos, then LCG-stirred. Not cryptographic, so uniqueness across this
/// machine's own instances is all that is required (the proxy path uses it
/// for the coinbase extra nonce, the stratum path to seed its nonce cursor
/// at a random offset so multiple instances never sweep the same sequence).
pub fn instance_entropy() -> u64 {
    let mut seed = std::process::id() as u64
        ^ (0x9E37_79B9_7F4A_7C15u64).wrapping_mul(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        );
    for _ in 0..8 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
    }
    seed
}

/// Starting offset for a shared nonce cursor over the INCLUSIVE space
/// `[0, max_nonce]`, derived from instance entropy: the cursor counts
/// sequentially from here and wraps within the space, so two xtminer
/// instances on the same pool start at unrelated points instead of both
/// sweeping from 0 (a real ~50% overlap on 32-bit pools). For a full u64
/// space the entropy is used as-is; otherwise it is masked into the range.
pub fn cursor_seed(max_nonce: u64, entropy: u64) -> u64 {
    if max_nonce == u64::MAX {
        entropy
    } else {
        entropy & max_nonce
    }
}

pub struct Solution {
    pub nonce: u64,
    pub payload: crate::algo::SolutionPayload,
    /// Chain height of the job the solution was found against (0 for
    /// stratum jobs, which carry no height in `mining.notify`). Captured
    /// from the job the worker actually hashed, so a submission that races
    /// a job swap still attributes the right height.
    pub height: u64,
    /// The worker that found this share; the driver prints the SOLUTION
    /// FOUND line on its own thread, so the VM id rides along.
    pub vm_id: usize,
    /// Difficulty achieved by the winning hash; carried for the same
    /// driver-side line.
    pub difficulty: u64,
}

impl Solution {
    /// The operator-facing "SOLUTION FOUND!" line, printed by the DRIVER on
    /// receipt, payload-aware so stratum shares render their hex
    /// nonce and proxy blobs keep the decimal one.
    pub fn found_line(&self) -> String {
        match &self.payload {
            crate::algo::SolutionPayload::StratumShare { nonce_hex, .. } => format!(
                "SOLUTION FOUND! VM={} nonce={nonce_hex} diff={}",
                self.vm_id, self.difficulty
            ),
            _ => format!(
                "SOLUTION FOUND! VM={} nonce={} diff={} height={}",
                self.vm_id, self.nonce, self.difficulty, self.height
            ),
        }
    }
}

/// Per-VM state shared across mining jobs.
///
/// Each worker thread exclusively owns its VM for the whole hashing loop, so
/// the Mutex is uncontended while mining (the worker holds the guard; the
/// bench path is the only other locker and never runs concurrently). The
/// guard also gives `&mut` for `reinit_dataset`, which lets a worker swap
/// datasets inline on a seed change instead of tearing all threads down
/// without the stop-join-`Arc::get_mut`-respawn dance.
pub struct VmState {
    /// The RandomX VM: shared via `Arc<Mutex<>>` so the bench path can reuse
    /// the same `VmState`; while mining the owning worker holds the guard for
    /// the thread's lifetime (uncontended).
    vm: Arc<Mutex<RandomXVM>>,
    /// The NUMA node this VM belongs to; its dataset replica is local to
    /// this node, and its thread is pinned to one of the node's cores.
    node: u32,
    /// The single core the VM's thread is pinned to (`None` = unpinned,
    /// e.g. unknown topology).
    core: Option<usize>,
}

impl std::fmt::Debug for VmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmState").finish()
    }
}

/// Tracks per-job hashrate with an exponential moving average so the "current" rate
/// reflects actual mining performance rather than being diluted by idle time between jobs.
pub struct JobRateTracker {
    /// EMA of per-job hashrates; alpha = 0.3 gives ~2-3 job half-life.
    ema: Arc<Mutex<Option<f64>>>,
}

impl JobRateTracker {
    /// EMA smoothing factor: each new reading contributes 30 %, older history 70 %.
    const EMA_ALPHA: f64 = 0.3;

    pub fn new() -> Self {
        Self {
            ema: Arc::new(Mutex::new(None)),
        }
    }

    /// Record a per-job hashrate and update the EMA.
    pub fn record(&self, rate: f64) {
        let mut ema = self.ema.lock().unwrap_or_else(|p| p.into_inner());
        *ema = Some(match *ema {
            None => rate, // first reading; seed directly
            Some(previous_rate) => Self::EMA_ALPHA * rate + (1.0 - Self::EMA_ALPHA) * previous_rate,
        });
    }

    /// The current EMA hashrate in H/s, or `None` before any data is available.
    pub fn current(&self) -> Option<f64> {
        *self.ema.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Counts every hash across all VM threads on one wall-clock timeline, so the
/// periodic reporter can show a live rate over a fixed time window regardless
/// of job boundaries, so a job may resolve in seconds or run for days.
#[derive(Clone)]
pub struct HashCounter {
    total: Arc<AtomicU64>,
}

impl HashCounter {
    pub fn new() -> Self {
        Self {
            total: Arc::new(AtomicU64::new(0)),
        }
    }

    fn add(&self, n: u64) {
        self.total.fetch_add(n, Ordering::Relaxed);
    }

    /// Hashes since process start (Relaxed suffices: display-only).
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

// ─── Mining loop ──────────────────────────────────────────────────────────────

/// Install the Ctrl+C handler (unix only): the first SIGINT sets `shutdown`
/// so every in-flight section winds down; a second SIGINT force-quits
/// (exit 130). On Windows there is no SIGTERM and no portable sigaction:
/// the console's default Ctrl+C handling terminates the process outright,
/// with no wind-down (hugepage restore is a Linux-only concern anyway).
///
/// The handler runs on a DEDICATED STD THREAD, not a tokio worker. The mining
/// loop blocks tokio workers for long stretches in synchronous sections (the
/// dataset-build wait, the VM thread joins), so a handler that had to run on a
/// worker would be starved for the whole stretch and Ctrl+C would appear dead
/// which was the original bug. signal-hook installs a C sigaction handler
/// (via libc, not the removed std::signal) that only writes to a pipe; this
/// std thread, which mining work never touches, does the real work (logging,
/// flagging, force-quit) in normal thread context. It therefore stays
/// responsive on any runtime, including `current_thread`.
fn install_shutdown_handler(shutdown: Arc<AtomicBool>) {
    #[cfg(unix)]
    {
        use signal_hook::consts::signal::{SIGINT, SIGTERM};
        use signal_hook::iterator::Signals;

        thread::spawn(move || {
            let mut signals = match Signals::new([SIGINT, SIGTERM]) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("xtminer: failed to register signal handlers: {e}");
                    return;
                }
            };
            let mut presses = 0;
            for _ in &mut signals {
                presses += 1;
                if presses == 1 {
                    crate::console::info_dim(
                        "Shutdown requested; winding down (repeat signal to force-quit)...",
                    );
                    shutdown.store(true, Ordering::SeqCst);
                } else {
                    nexus::logging::console_line("xtminer: forced shutdown");
                    // process::exit skips destructors: restore the hugepage
                    // raise here so gigabytes of pinned pages aren't leaked by a
                    // hard force-quit (no-op unless hugepages were raised), and
                    // stop + delete-mark the WinRing0 service this process
                    // installed so it doesn't leave the shared driver service behind for another miner to find until a reboot (no-op on Linux).
                    crate::hugepages::force_quit_restore();
                    crate::msr::release_on_hard_exit();
                    std::process::exit(130);
                }
            }
        });
    }
    #[cfg(windows)]
    {
        use std::sync::atomic::AtomicU32;
        use windows_sys::Win32::System::Console::{
            SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
        };

        // The shutdown flag and a press counter live in statics because a
        // console ctrl handler must be a plain fn pointer (no captures).
        static SHUTDOWN: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
        static PRESSES: AtomicU32 = AtomicU32::new(0);
        let _ = SHUTDOWN.set(shutdown);

        unsafe extern "system" fn handler(ctrl: u32) -> i32 {
            match ctrl {
                CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                    let press = PRESSES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    if press == 1 {
                        // First press: same contract as the Unix path, so flag
                        // the graceful shutdown and keep running. Returning
                        // TRUE marks the event handled (default termination
                        // is suppressed).
                        if let Some(flag) = SHUTDOWN.get() {
                            flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        nexus::logging::console_line(
                            "Shutdown requested; winding down (repeat Ctrl+C to force-quit)...",
                        );
                        1
                    } else {
                        nexus::logging::console_line("xtminer: forced shutdown");
                        // Stop + delete-mark the WinRing0 service this
                        // process installed before dying (no device-handle
                        // close; see release_on_hard_exit).
                        crate::hugepages::force_quit_restore();
                        crate::msr::release_on_hard_exit();
                        std::process::exit(130);
                    }
                }
                // Console window closed / logoff: the process is about to die
                // regardless, so mark the service for deletion and let it unload as
                // the device handle disappears, then chain to the default
                // handler (return FALSE).
                _ => {
                    crate::hugepages::force_quit_restore();
                    crate::msr::release_on_hard_exit();
                    0
                }
            }
        }

        if unsafe { SetConsoleCtrlHandler(Some(handler), 1) } == 0 {
            eprintln!("xtminer: failed to install console ctrl handler");
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = &shutdown; // no signal handler; see doc comment
    }
}

/// RandomX flags for the cache/dataset/VM build: the library-recommended
/// set (JIT + HARD_AES on this build) plus `FLAG_FULL_MEM` (shared dataset
/// per NUMA node), `FLAG_LARGE_PAGES` (2 MB pages for the dataset replicas
/// and the per-VM scratchpads (one dTLB entry per thread),
/// and `FLAG_JIT` (JIT-compiled dataset generation and VM execution).
///
/// Allocation failures never block mining: a dataset replica that cannot
/// get huge pages is retried without the flag (latched), and a VM whose
/// 2 MB scratchpad cannot get a huge page is retried with regular 4 KB
/// pages (`RandomXState::vm_flag_candidates`): lower TLB efficiency, but
/// the VM is created. Either way the user is warned.
fn mining_flags(algo: &'static dyn crate::algo::PoWAlgorithm) -> RandomXFlag {
    // Delegates to the algorithm registry: the active algorithm decides its
    // own flags (rx/2 adds FLAG_V2 on top of the shared RandomX base set).
    algo.flags()
}

/// Mining flags with platform-specific huge-page gating applied.
///
/// On Windows `randomx.huge_pages = false` means "do not attempt large pages"
/// (there is no sysctl pool to manage, so the knob is the only control).
/// On Linux, `false` only controls vm.nr_hugepages auto-management; allocation
/// is guaranteed to be attempted, so a self-managed pool still gets used.
fn effective_mining_flags(
    algo: &'static dyn crate::algo::PoWAlgorithm,
    huge_pages_enabled: bool,
) -> RandomXFlag {
    #[cfg(target_os = "windows")]
    if !huge_pages_enabled {
        return mining_flags(algo).difference(RandomXFlag::FLAG_LARGE_PAGES);
    }
    // Linux: the knob only controls sysctl auto-management; allocation is
    // always attempted so a self-managed pool still gets used.
    #[cfg(not(target_os = "windows"))]
    {
        let _ = algo;
        let _ = huge_pages_enabled;
    }
    mining_flags(algo)
}

#[cfg(test)]
mod huge_page_gating_tests {
    use super::*;

    #[test]
    fn flags_include_large_pages_by_default() {
        assert!(
            mining_flags(crate::algo::default_algorithm()).contains(RandomXFlag::FLAG_LARGE_PAGES)
        );
    }

    #[test]
    fn rx2_engine_adds_the_v2_flag() {
        let v2 = crate::algo::by_name("rx/2").expect("rx/2 registered");
        assert!(v2.flags().contains(RandomXFlag::FLAG_V2));
        // v1 engines must not carry it; FLAG_V2 changes the hash function.
        assert!(!crate::algo::default_algorithm()
            .flags()
            .contains(RandomXFlag::FLAG_V2));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn disabled_huge_pages_strip_the_flag_on_windows() {
        let stripped = effective_mining_flags(crate::algo::default_algorithm(), false);
        assert!(!stripped.contains(RandomXFlag::FLAG_LARGE_PAGES));
        // Everything else is untouched: exactly FLAG_LARGE_PAGES was removed.
        assert_eq!(
            mining_flags(crate::algo::default_algorithm()).difference(stripped),
            RandomXFlag::FLAG_LARGE_PAGES,
            "only FLAG_LARGE_PAGES may be removed"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn enabled_huge_pages_keep_the_flag_on_windows() {
        assert_eq!(
            effective_mining_flags(crate::algo::default_algorithm(), true),
            mining_flags(crate::algo::default_algorithm())
        );
    }

    /// FLAG_V2 must survive the huge-pages/JIT fallback ladder in
    /// RandomXState: a silent v1 fallback would produce uniformly rejected
    /// shares on a post-fork Monero pool.
    #[test]
    fn v2_flag_survives_allocation_fallback_ladder() {
        use crate::randomx_state::RandomXState;
        let base = crate::algo::by_name("rx/2")
            .expect("rx/2 registered")
            .flags();
        for candidate in RandomXState::flag_candidates_for_test(base) {
            assert!(
                candidate.contains(RandomXFlag::FLAG_V2),
                "fallback stripped FLAG_V2: {candidate:?}"
            );
        }
    }
}

pub async fn start_mining(
    live_config: crate::config_watch::SharedConfig,
    pool_manager: Arc<crate::pool_failover::PoolManager>,
    max_vms: usize,
    nodes: Vec<NodeTopology>,
    notifier: Arc<Dispatcher>,
    config_path: Option<String>,
    hash_counter: HashCounter,
) -> Result<(), String> {
    if max_vms < 1 {
        return Err("max_vms must be >= 1".to_string());
    }

    // Startup snapshot: restart-required fields (algorithm, VM count, API
    // bind, MSR) are fixed for the process lifetime, and live-tier fields,
    // including the whole [[pool]] chain, are re-read per tick from
    // `live_config` and applied to the shared pool manager by the watcher.

    let config = live_config.load().clone();
    // Restart-required: the memory layout decides how each VM is created, so
    // it is resolved once here, so a reload cannot reshape live VMs.
    let randomx_mode = config.randomx.mode.resolve();

    // ── Algorithm selection (algorithm registry, src/algo/) ────────────
    // The algorithm is PER-POOL but must be homogeneous across all enabled
    // pools (validated at load: one RandomX engine serves the whole chain).
    // An unknown name is a hard startup error: mining the wrong algorithm
    // would silently produce rejected shares.
    let algo_name = config.active_algorithm().ok_or_else(|| {
        "no enabled pools; set `enabled = true` on at least one [[pool]] entry".to_string()
    })?;
    let algo = crate::algo::resolve(algo_name).ok_or_else(|| {
        let known: Vec<&str> = crate::algo::registry().iter().map(|a| a.name()).collect();
        format!(
            "Unknown algorithm '{algo_name}' (registered: {}, aliases: rx/0, rx/monero)",
            known.join(", ")
        )
    })?;

    // ── Pool failover chain (src/pool_failover.rs) ─────────────────────
    // One ordered list of proxy AND stratum pools, shared with the config
    // watcher (live replace on hot-reload), the mining drivers (per-fetch
    // selection + failover accounting), and the API (active-pool display).
    // Selection is re-read on every work fetch/connection attempt, so live
    // config edits and cross-type failover take effect without a restart.

    crate::console::print_section("MINER STARTING");
    // An alias (rx/0) names the same engine; show both so the banner
    // matches the config without hiding what actually runs.
    let algo_display = if crate::algo::is_alias(algo_name) {
        format!("{algo_name} (engine {})", algo.name())
    } else {
        algo.name().to_string()
    };
    crate::console::print_info("Algorithm", &algo_display);
    for (i, p) in config.enabled_pools().iter().enumerate() {
        let label = if i == 0 {
            "Primary pool"
        } else {
            "Failover pool"
        };
        crate::console::print_info(&format!("{label} [{}]", p.work_source), &p.url);
    }

    // On Windows, randomx.huge_pages=false strips FLAG_LARGE_PAGES; on Linux
    // the knob only controls sysctl auto-management (see effective_mining_flags).
    let flags = effective_mining_flags(algo, config.randomx.huge_pages);

    // NUMA placement detail: with two or more nodes every
    // dataset read and scratchpad access is local DRAM; with one (or an
    // unknown topology) this is the single-dataset behavior. The
    // user-facing status line belongs to SYSTEM TUNING, which keeps exactly one NUMA
    // statement at startup, so these per-node CPU ranges are debug-only.
    if nodes.len() >= 2 {
        for n in &nodes {
            let cpu_range = match (n.cpus.first(), n.cpus.last()) {
                (Some(first), Some(last)) => format!("[{}..{}]", first, last),
                _ => String::new(),
            };
            tracing::debug!(
                "NUMA: node {}: {} logical CPUs {}",
                n.id,
                n.cpus.len(),
                cpu_range
            );
        }
    }

    // Persistent RandomX state: manages cache+dataset lifecycle across jobs.
    // The primary dataset is generated by workers pinned to the PRIMARY node's
    // CPUs (a one-shot ~1 s burst), independent of the mining VM count; other
    // nodes get copies, not parallel builds. This value is a REQUESTED ceiling:
    // build_replicas caps it at the primary node's core count so multi-socket
    // boxes don't oversubscribe node 0. Mining itself uses `max_vms`.
    let init_threads = numa::total_logical_processors().max(1);
    let rx_state = Arc::new(RandomXState::new(
        flags,
        init_threads,
        nodes.clone(),
        randomx_mode,
    ));
    // Which node + core each mining VM gets (proportional to node core
    // counts, one VM per core).
    let vm_assignment = assign_vms_to_nodes(max_vms, &nodes);

    // ── Per-job hashrate tracker (EMA) ───────────────────────────────────
    // Tracks actual mining performance by averaging per-job rates, avoiding
    // dilution from idle time between jobs.
    let job_rate_tracker = Arc::new(JobRateTracker::new());

    // ── Live hash counter (passed in from main) ───────────────────────────
    // Wall-clock total across all VM threads; the periodic reporter derives
    // its live window rate from this, independent of job boundaries. Created
    // in main so the CentCom heartbeat thread can share the same
    // instance and report an honest fleet hashrate.

    // ── Per-VM hash counters ─────────────────────────────────────────────
    // One cumulative counter per VM, indexed by vm_id (< max_vms). Workers
    // flush their delta into both this and the global counter at the same
    // cadence (every 256 hashes); the monitor thread derives each VM's rate
    // over the report interval from these when display.per_vm_hashrate is on.
    let per_vm_counters: Vec<Arc<AtomicU64>> =
        (0..max_vms).map(|_| Arc::new(AtomicU64::new(0))).collect();

    // ── Graceful shutdown ──────────────────────────────────────────────
    // Ctrl+C sets this flag; the mining loop, the dataset wait, and the
    // per-VM hot loops all observe it and wind down cleanly. A second
    // Ctrl+C force-quits (exit 130) in case the clean path is stuck.
    //
    // The handler runs on a dedicated std thread (signal-hook), independent of
    // the tokio runtime; see install_shutdown_handler. No free worker needed.
    let shutdown = Arc::new(AtomicBool::new(false));
    install_shutdown_handler(Arc::clone(&shutdown));

    // ── Mining enable/disable (API pause/resume) ───────────────────────
    // The json_rpc "pause"/"resume" methods flip this flag; VM threads and
    // the job loop check it at the same points as `shutdown`. It never turns
    // shutdown into pause: the shutdown flag is checked first everywhere.
    let enabled = Arc::new(AtomicBool::new(true));

    // ── Share accounting for the API (xmrig's results block) ───────────
    let shares_good = Arc::new(AtomicU64::new(0));
    let shares_bad = Arc::new(AtomicU64::new(0));

    // ── xmrig-compatible HTTP API ──────────────────────────────────────
    // Started before the mining loop so /2/summary answers (with zeroed
    // counters) even during dataset build; Tari Universe treats an HTTP
    // failure as "not mining", and the summary must therefore never 5xx.
    let config_json = serde_json::to_value(&*config).unwrap_or(serde_json::json!({}));
    {
        // Mask every secret before it can leave the process over loopback:
        // pool login passwords, the API token and the CentCom token (see
        // api::mask_secrets for the full surface).
        let mut masked = config_json.clone();
        api::mask_secrets(&mut masked);
        // The API reports the ACTIVE pool live (it changes on failover), so it
        // holds a handle to the shared pool manager rather than a static url.
        // GET /config likewise re-reads `live_config` per request, so values
        // applied by PUT /config show up without a restart.
        let api_state = Arc::new(
            api::ApiState::new(
                api::ApiResources {
                    started: Instant::now(),
                    hash_counter: hash_counter.clone(),
                    enabled: Arc::clone(&enabled),
                    shutdown: Arc::clone(&shutdown),
                    max_vms,
                    num_nodes: nodes.len(),
                    algo_name: algo.name(),
                    pools: Arc::clone(&pool_manager),
                    shares_good: Arc::clone(&shares_good),
                    shares_bad: Arc::clone(&shares_bad),
                    connected_since_ms: Arc::clone(notifier.connected_since()),
                },
                api::ConfigSnapshot {
                    config_json: masked,
                    config_path: config_path.clone(),
                },
            )
            .with_live_config(Arc::clone(&live_config))
            .with_event_log(notifier.event_log()),
        );
        api::spawn_server(&config.api, api_state);
    }

    // ── Monitor thread (hashrate reports + alerts) ───────────────────
    // The monitor always runs: it is the sole generator of HashrateDrop
    // alerts and PeriodicReport events, and the only per-tick EMA feeder.
    // display.hashrate_report_secs gates only the console report line; 0
    // suppresses the line (and slows ticks to the narrowest window's period)
    // but alerts and periodic reports keep flowing. The interval is re-read
    // from the live config per tick, so it can be toggled off AND back on
    // without a restart. show_total_hashes / windows are likewise
    // re-read per tick; only the initial report_secs seeds the spinner here.
    let report_secs = config.display.hashrate_report_secs;
    // Report windows from the config (validated, sorted narrowest-first).
    let (report_windows, bad_windows) = build_report_windows(&config.display.hashrate_windows);
    for entry in &bad_windows {
        warn!(
            "Ignoring invalid display.hashrate_windows entry '{}' (use 90, \"90s\", \"5m\", \"2h\", \"1d\")",
            entry
        );
    }
    info!(
        "Hashrate report windows: {}",
        report_windows
            .iter()
            .map(|(_, l)| l.clone())
            .collect::<Vec<_>>()
            .join(" / ")
    );
    let monitor_done = Arc::new(AtomicBool::new(false));
    // Shared block counter for both monitor thread (periodic reports) and mining loop.
    let blocks_found = Arc::new(std::sync::atomic::AtomicU64::new(0));

    // While no rate window has fully elapsed AND console reporting is on,
    // the monitor stays silent; cover that gap with a console spinner
    // (TTY-only; no-op when piped). The monitor retires it permanently on
    // the first tick carrying real data, or immediately if reporting is
    // hot-reloaded off. Reporting disabled at startup → no spinner to begin
    // with (there are no report lines for it to cover).
    if report_secs > 0 {
        nexus::spinner::start("collecting hashrate data");
    }
    // The monitor thread gets its own clones; the originals are still used
    // by the mining loop below and the post-shutdown report (a shadowing
    // rebind here would move them out of scope for that code).
    let monitor_job_rate_tracker = Arc::clone(&job_rate_tracker);
    let monitor_hash_counter = hash_counter.clone();
    let done = Arc::clone(&monitor_done);
    let _blocks_found_monitor = Arc::clone(&blocks_found);
    // The monitor thread gets its own Arc to the dispatcher.
    let monitor_notifier = Arc::clone(&notifier);
    let monitor_windows = std::sync::Mutex::new(report_windows.clone());
    // Live config handle: report interval / windows / totals are re-read
    // per tick so config edits apply without a restart.
    let monitor_live_config = Arc::clone(&live_config);
    // The monitor thread needs its own handle to the shutdown flag: it
    // checks it to suppress the hashrate-drop alert during a Ctrl+C stop,
    // while the original Arc is later moved into the mining loop.
    let monitor_shutdown = Arc::clone(&shutdown);
    // The pool currently in use: read live each tick so failovers show
    // up in the hashrate line as soon as they happen.
    let monitor_pool_manager = Arc::clone(&pool_manager);
    // Per-VM rate breakdown state (display.per_vm_hashrate), the
    // counters are cumulative, so the thread keeps the previous
    // snapshot and divides the delta by the elapsed tick time.
    let monitor_per_vm_counters = per_vm_counters.clone();
    let monitor_vm_assignment = vm_assignment.clone();
    let monitor_handle: thread::JoinHandle<()> = thread::spawn(move || {
        // One (time, cumulative total) sample per tick anchors the
        // rolling-window rates; pruned to the widest window's horizon.
        let mut samples: VecDeque<(Instant, u64)> = VecDeque::new();
        let started = std::time::Instant::now();
        // Mutable live values: refreshed at the top of each tick before
        // first use, so the seeds here are never read.
        let mut interval;
        let mut show_total;
        let mut per_vm_enabled;
        let mut keep_secs =
            widest_window(&monitor_windows.lock().unwrap_or_else(|p| p.into_inner()));
        let mut narrow_window_secs = monitor_windows.lock().unwrap_or_else(|p| p.into_inner())[0].0;
        // Console reporting on/off at thread start; seeds the transition
        // log so a hot-reload to 0 (or back) is announced exactly once.
        let mut was_reporting = report_secs > 0;
        // HashrateDrop episode latch: see the alert block below.
        let mut drop_alert_sent = false;
        let mut next_tick = std::time::Instant::now();
        // Previous per-VM counter snapshot for the optional per-VM
        // breakdown (display.per_vm_hashrate): None while disabled.
        let mut per_vm_prev: Option<(std::time::Instant, Vec<u64>)> = None;
        // True once any tick has carried real (positive) rate data; the
        // main-line and per-VM gates share it so both retire together.
        let mut seen_real = false;
        loop {
            if done.load(Ordering::Relaxed) {
                break;
            }
            let now = std::time::Instant::now();
            if now >= next_tick {
                // ── Refresh live-tier config (reloaded without restart) ──
                let cfg = monitor_live_config.load();
                let report_secs_now = cfg.display.hashrate_report_secs;
                // Console reporting toggled off: retire the pre-data spinner
                // (if still running). The thread itself keeps ticking: at
                // the narrowest window's period, which is all drop detection
                // and the EMA feed need, so alerts and periodic reports
                // survive a disabled report line, and re-enabling
                // the key live resumes the lines without a restart.
                if report_secs_now == 0 && was_reporting {
                    nexus::spinner::stop();
                    info!(
                            "Hashrate reporting disabled by config (display.hashrate_report_secs = 0); alerts and periodic reports continue"
                        );
                    was_reporting = false;
                } else if report_secs_now > 0 && !was_reporting {
                    // Re-enabled live: the pre-data spinner only covers
                    // startup, so there is nothing to restart here, but
                    // announce it (symmetric with the off-transition above)
                    // so a config edit gets visible confirmation.
                    info!(
                        "Hashrate reporting re-enabled by config (display.hashrate_report_secs = {report_secs_now})"
                    );
                    was_reporting = true;
                }
                let tick_secs = if report_secs_now > 0 {
                    report_secs_now
                } else {
                    narrow_window_secs.max(1)
                };
                interval = Duration::from_secs(tick_secs);
                show_total = cfg.display.show_total_hashes;
                per_vm_enabled = cfg.display.per_vm_hashrate;
                // Rebuild report windows when their entries changed; on
                // invalid entries keep the current windows (the watcher
                // already warned).
                let (new_windows, _) = build_report_windows(&cfg.display.hashrate_windows);
                let windows_changed =
                    new_windows != *monitor_windows.lock().unwrap_or_else(|p| p.into_inner());
                if windows_changed {
                    info!(
                        "Hashrate report windows updated: {}",
                        new_windows
                            .iter()
                            .map(|(_, l)| l.clone())
                            .collect::<Vec<_>>()
                            .join(" / ")
                    );
                    keep_secs = widest_window(&new_windows);
                    narrow_window_secs = new_windows[0].0;
                    // Sample retention anchors on the widest window: when
                    // it grew, so history older than the new horizon is gone forever; the
                    // new widest window reports Soon until
                    // it fills (honest, no backfilling).
                    *monitor_windows.lock().unwrap_or_else(|p| p.into_inner()) = new_windows;
                }
                let report_interval_secs = cfg.notifications.report_interval_secs;
                // Hashrate-drop threshold: live per tick, so a
                // hot-reload edit reaches the running detector without a
                // restart; it is not snapshotted into the Dispatcher.
                let drop_threshold = cfg.notifications.hashrate_drop_threshold;
                drop(cfg);

                next_tick = now + interval;
                let cur_total = monitor_hash_counter.total();
                samples.push_back((now, cur_total));
                prune_samples(&mut samples, now, tick_secs, keep_secs);

                if let Some(narrow_rate) =
                    window_rate(&samples, started, now, cur_total, narrow_window_secs)
                {
                    // Feed the EMA from the narrow window each tick (populates without waiting for a job boundary).
                    monitor_job_rate_tracker.record(narrow_rate);
                }

                // Console report line, gated on the live hashrate_report_secs:
                // 0 suppresses these lines, but the thread keeps feeding the
                // EMA, checking for drops, and emitting periodic reports.
                if report_secs_now > 0 {
                    // Compute each window's rate once; the suppression gate
                    // and the formatting share it (no double lookup).
                    let windows_snapshot = monitor_windows
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let window_rates: Vec<Option<f64>> = windows_snapshot
                        .iter()
                        .map(|&(secs, _)| window_rate(&samples, started, now, cur_total, secs))
                        .collect();
                    let ema_rate_now = monitor_job_rate_tracker.current();
                    // Real data = any POSITIVE rate (window or EMA). Fully-
                    // elapsed windows at 0.0 are honest but meaningless while
                    // the VMs haven't hashed yet; those ticks stay suppressed
                    // and the spinner keeps covering the gap. Once real data
                    // has shown, every later line prints: a stalled miner must
                    // stay visible, not vanish behind the spinner again.
                    let is_real = window_rates
                        .iter()
                        .any(|r| matches!(r, Some(x) if *x > 0.0))
                        || ema_rate_now.is_some_and(|e| e > 0.0);
                    if seen_real || is_real {
                        if !seen_real {
                            // First tick carrying real rate data: retire the
                            // pre-data spinner permanently (idempotent when it
                            // never ran, e.g. non-tty or report-disabled runs).
                            seen_real = true;
                            nexus::spinner::stop();
                        }
                        let windows: Vec<String> = windows_snapshot
                            .iter()
                            .zip(&window_rates)
                            .map(|((_, ref label), rate)| match rate {
                                Some(r) => format!("{} ({label})", format_hashrate(*r)),
                                None => format!("Soon ({label})"),
                            })
                            .collect();
                        // The cumulative count is opt-in (config or CLI).
                        let total_tail = if show_total {
                            format!(" | {} hashed", format_count(cur_total))
                        } else {
                            String::new()
                        };
                        let ema_display = match ema_rate_now {
                            Some(rate) => format_hashrate(rate),
                            None => ", ".to_string(),
                        };
                        let line = format!(
                            "Hashrate: {} | {} (current EMA){} | pool: {}",
                            windows.join(" | "),
                            ema_display,
                            total_tail,
                            match monitor_pool_manager.active_pool() {
                                Some(p) => format!("{} ({})", p.url, p.work_source),
                                None => "none".to_string(),
                            }
                        );
                        crate::console::info_dim(&line);
                    }
                }

                // ── Optional per-VM breakdown (display.per_vm_hashrate) ──
                // Rate per VM over the elapsed tick, tagged with the core
                // the VM is pinned to. Reset the anchor while disabled so
                // re-enabling doesn't report a rate over the whole gap;
                // "disabled" includes console reporting being off (the
                // breakdown is part of the report line).
                if per_vm_enabled && report_secs_now > 0 {
                    let cur: Vec<u64> = monitor_per_vm_counters
                        .iter()
                        .map(|c| c.load(Ordering::Relaxed))
                        .collect();
                    if let Some((t, prev)) = per_vm_prev.as_ref() {
                        let dt = now.duration_since(*t).as_secs_f64();
                        if dt > 0.0 {
                            // Raw tick-interval rate per VM, shared by the
                            // suppression gate and the formatting (same
                            // pattern as the main line above).
                            let rates: Vec<f64> = cur
                                .iter()
                                .enumerate()
                                .map(|(i, &c)| {
                                    c.saturating_sub(prev.get(i).copied().unwrap_or(0)) as f64 / dt
                                })
                                .collect();
                            let has_positive = rates.iter().any(|r| *r > 0.0);
                            if !seen_real && has_positive {
                                // Per-VM tick-interval rates are real rate data;
                                // retire the pre-data spinner permanently (same
                                // as the main line above).
                                seen_real = true;
                                nexus::spinner::stop();
                            }
                            // Same gate as the main line: no positive rate
                            // anywhere yet → stay silent, spinner keeps
                            // covering the gap. Once real data has shown,
                            // every later tick prints (stalled VMs must
                            // stay visible).
                            if seen_real || has_positive {
                                let parts: Vec<String> = cur
                                    .iter()
                                    .enumerate()
                                    .map(|(i, _)| {
                                        let core = monitor_vm_assignment
                                            .get(i)
                                            .and_then(|(_, core)| *core);
                                        match core {
                                            Some(core) => format!(
                                                "vm{}[c{}] {}",
                                                i,
                                                core,
                                                format_hashrate(rates[i])
                                            ),
                                            None => {
                                                format!("vm{}[-] {}", i, format_hashrate(rates[i]))
                                            }
                                        }
                                    })
                                    .collect();
                                crate::console::info_dim(&format!("Per-VM: {}", parts.join(" | ")));
                            }
                        }
                    }
                    per_vm_prev = Some((now, cur));
                } else {
                    per_vm_prev = None;
                }

                // ── Notify: hashrate drop below threshold of EMA ───────
                // Suppressed once shutdown is requested: an intentional
                // Ctrl+C stop is not a hashrate incident, and the
                // winding-down rate would only trigger a spurious alert
                // before the MinerStopped email lands.
                // Latched per episode: one alert per sustained
                // drop, re-armed when the rate recovers above the threshold;
                // mirrors proxy_lost_sent. Without it a thermal throttle
                // would emit an event every tick (~360/hour into the ring
                // and on to CentCom).
                if !monitor_shutdown.load(Ordering::Relaxed) {
                    if let Some(ema_rate) = monitor_job_rate_tracker.current() {
                        if let Some(narrow_rate) =
                            window_rate(&samples, started, now, cur_total, narrow_window_secs)
                        {
                            // Live threshold: re-read from the
                            // config every tick above; a hot-reload edit
                            // applies at the next tick, no restart.
                            if narrow_rate < ema_rate * drop_threshold && drop_threshold < 1.0 {
                                if !drop_alert_sent {
                                    drop_alert_sent = true;
                                    let drop_pct = ((1.0 - narrow_rate / ema_rate) * 100.0).round();
                                    monitor_notifier.send(Event::HashrateDrop {
                                        current_rate: narrow_rate,
                                        ema_baseline: ema_rate,
                                        drop_percent: drop_pct,
                                    });
                                }
                            } else {
                                // Recovery above the threshold re-arms the
                                // alert for the next episode.
                                drop_alert_sent = false;
                            }
                        }
                    }
                }
                // Period detailed report -- gated by notifications.report_interval_secs.
                // 0 disables periodic reports: without the > 0 guard both
                // comparisons below are always true and a PeriodicReport event would
                // be emitted every monitor tick instead of never.
                static LAST_REPORT_SECS: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let interval_secs = report_interval_secs;
                if interval_secs > 0 && now.duration_since(started).as_secs() >= interval_secs {
                    let elapsed = now.duration_since(started).as_secs();
                    if LAST_REPORT_SECS.load(std::sync::atomic::Ordering::Relaxed) == 0
                        || elapsed - LAST_REPORT_SECS.load(std::sync::atomic::Ordering::Relaxed)
                            >= interval_secs
                    {
                        LAST_REPORT_SECS.store(elapsed, std::sync::atomic::Ordering::Relaxed);

                        // Send periodic detailed report
                        {
                            let notifier = Arc::clone(&monitor_notifier);
                            let windows_snapshot = monitor_windows
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .clone();
                            notifier.send(Event::PeriodicReport {
                                windows: windows_snapshot
                                    .iter()
                                    .filter_map(|&(secs, ref label)| {
                                        window_rate(
                                            &samples,
                                            started,
                                            now,
                                            monitor_hash_counter.total(),
                                            secs,
                                        )
                                        .map(|rate| (rate, secs, label.clone()))
                                    })
                                    .collect(),
                                ema_rate: monitor_job_rate_tracker.current().unwrap_or(0.0),
                                total_hashes: monitor_hash_counter.total(),
                                blocks_found: _blocks_found_monitor
                                    .load(std::sync::atomic::Ordering::Relaxed),
                                uptime_secs: now.duration_since(started).as_secs(),
                            });
                        }
                    }
                }
            }
            thread::sleep(std::time::Duration::from_millis(100));
        }
    });

    // Clone notifier & hash_counter for use after shutdown (Arc clone
    // is just a cheap pointer copy).
    let notifier_post_shutdown = Arc::clone(&notifier);
    let hash_counter_post_shutdown = hash_counter.clone();

    // ── Driver supervision (proxy ↔ stratum failover in one chain) ─────
    // Everything above (API server, hashrate monitor, dataset/VM state) is
    // shared by both work sources; only the job fetch/submit driver differs.
    // The supervisor dispatches to whichever driver matches the CURRENTLY
    // SELECTED pool's work source. A driver returns WORK_SOURCE_SWITCH when
    // selection moves across a type boundary (proxy→stratum or back); the
    // loop re-dispatches without touching the RandomX engine, so cross-type
    // failover costs one driver swap, not a restart. Selection is live: it
    // tracks hot-reloaded pool lists and per-pool cooldowns.
    // The VM workers are owned here, not by a driver: each driver
    // would otherwise spawn its own set on first job and drop it on exit, so every
    // cross-type switch tore down all worker threads and rebuilt the VMs one
    // spawn+join at a time (~0.5-1 s of zero hashing per respawn). Now they
    // persist across drivers; the incoming driver adopts them via the
    // JobFeed (workers hot-swap jobs inline, including seed changes), and
    // are dropped once, at process exit.
    let mut vm_workers: Option<VmWorkers> = None;
    let result = loop {
        if shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }

        // Which work source does the chain point at right now?
        let work_source = match pool_manager.select() {
            Some(sel) => sel.pool.work_source.clone(),
            None => {
                // No enabled pool (all disabled/removed by a hot-reload).
                // Idle until one reappears.
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        let driver_result = if work_source == "stratum" {
            crate::stratum::run_stratum_mining(
                Arc::clone(&pool_manager),
                VmMiningCtx {
                    rx_state: Arc::clone(&rx_state),
                    algo,
                    vm_assignment: vm_assignment.clone(),
                    max_vms,
                    hash_logging_interval: config.display.hash_logging_interval,
                    hash_counter: hash_counter.clone(),
                    per_vm_counters: per_vm_counters.clone(),
                    job_rate_tracker: Arc::clone(&job_rate_tracker),
                    notifier: Arc::clone(&notifier),
                    shutdown: Arc::clone(&shutdown),
                    enabled: Arc::clone(&enabled),
                    shares_good: Arc::clone(&shares_good),
                    shares_bad: Arc::clone(&shares_bad),
                    // Live per dispatch: a hot-reloaded fallback pool URL
                    // applies at the next driver re-dispatch.
                    donation_pool_url: live_config.load().donations.fallback_pool_url.clone(),
                    reconnect_delay: live_config.load().network.reconnect_delay(),
                },
                Arc::clone(&blocks_found),
                &mut vm_workers,
            )
            .await
        } else {
            // "proxy" (the default), the xmrig_proxy HTTP path.
            run_mining_loop(
                MiningLoopCtx {
                    rx_state: Arc::clone(&rx_state),
                    max_vms,
                    algo,
                    pools: Arc::clone(&pool_manager),
                    vm_assignment: vm_assignment.clone(),
                    job_rate_tracker: Arc::clone(&job_rate_tracker),
                    hash_counter: hash_counter.clone(),
                    per_vm_counters: per_vm_counters.clone(),
                    hash_logging_interval: config.display.hash_logging_interval,
                    template_poll_interval_secs: config.mining.template_poll_interval_secs,
                    shutdown: Arc::clone(&shutdown),
                    enabled: Arc::clone(&enabled),
                    shares_good: Arc::clone(&shares_good),
                    shares_bad: Arc::clone(&shares_bad),
                    notifier: Arc::clone(&notifier),
                    miner_id: config.miner_identity(),
                    blocks_found: Arc::clone(&blocks_found),
                    num_nodes: nodes.len(),
                    halted: Arc::new(AtomicBool::new(false)),
                    gap_threshold_secs: config.notifications.block_gap_threshold_secs,
                    gap_cooldown_secs: config.notifications.block_gap_cooldown_secs,
                    gap_confirm_secs: config.notifications.block_gap_confirm_secs,
                },
                &mut vm_workers,
            )
            .await
        };

        match driver_result {
            Ok(()) => break Ok(()), // shutdown while mining
            Err(e) if e == crate::stratum::WORK_SOURCE_SWITCH => {
                info!("Work source switched to '{work_source}'; re-dispatching driver");
                continue; // selection moved across a type boundary
            }
            Err(e) => break Err(e),
        }
    };

    // ── Send MinerStopped notification before cleanup ──────────────────
    // BLOCKING send on the current thread: main.rs calls process::exit right
    // after start_mining returns, so a detached dispatch task would be killed
    // before the event is flushed to the nexus event log (the reason this
    // event rarely arrived).
    {
        let notifier = Arc::clone(&notifier_post_shutdown);
        let total_hashes = hash_counter_post_shutdown.total();
        let bf = blocks_found.load(std::sync::atomic::Ordering::Relaxed);
        notifier.send_blocking(Event::MinerStopped {
            total_hashes,
            blocks_found: bf,
        });
    }

    // ── Shutdown monitor thread ────────────────────────────────────────
    monitor_done.store(true, Ordering::Relaxed);
    let _ = monitor_handle.join();
    // Retire any in-flight pre-data spinner (e.g. a stop that landed before
    // the first window elapsed) so no dangling frame follows the final lines.
    nexus::spinner::stop();

    result
}

/// Create all mining VMs (one per slot in `vm_assignment`).
///
/// Each VM is created on a thread pinned to its core, so its scratchpad and
/// JIT buffer, placed at creation, land locally on the VM's node. VMs are
/// tried with
/// `FLAG_LARGE_PAGES` first: a 2 MB scratchpad on a single 2 MiB huge page
/// is one dTLB entry per thread (the 4 KB alternative costs 512 and, with
/// many threads per socket, thrashes the shared L2 TLB; see
/// `RandomXState::vm_flag_candidates`). A VM whose huge-page scratchpad
/// cannot be allocated falls back per-VM to regular 4 KB pages, so a tight
/// huge-page pool degrades that VM's TLB efficiency instead of failing
/// creation.
///
/// Returns the VM states plus the number of VMs that needed the 4 KB
/// scratchpad fallback.
fn create_vms(
    rx_state: &RandomXState,
    vm_assignment: &[(u32, Option<usize>)],
    max_vms: usize,
) -> Result<(Vec<VmState>, usize), String> {
    if rx_state.node_ids().is_empty() {
        // No dataset and no live loader to build one: unrecoverable.
        return Err("No RandomX dataset available; the dataset loader is not running".to_string());
    }
    let candidates = rx_state.vm_flag_candidates();
    // Light mode: every VM is bound to the single shared cache and hashes out
    // of it (no dataset).
    //
    // RandomXCache is neither `Send` nor `Sync` (the crate marks only the VM
    // and the dataset), so a cache-bound VM cannot be created on a spawned
    // thread the way the dataset path does it. Create them sequentially on
    // THIS thread instead, pinning this thread per VM so the huge-page
    // scratchpad still lands on the intended node; the finished VMs are `Send`
    // and move to their workers as usual. The cost is serial VM creation
    // (~ms each), paid once per driver start.
    if let Some(cache) = if rx_state.is_light() {
        Some(rx_state.cache().ok_or_else(|| {
            "Light mode: no RandomX cache ready; the cache loader is not running".to_string()
        })?)
    } else {
        None
    } {
        let mut vms: Vec<VmState> = Vec::with_capacity(max_vms);
        let mut scratchpad_fallbacks = 0usize;
        for &(node, core) in vm_assignment.iter().take(max_vms) {
            if let Some(core) = core {
                let _ = numa::set_thread_affinity(&[core]);
            }
            let mut last_error: Option<RandomXError> = None;
            let mut made: Option<(RandomXVM, bool)> = None;
            for (candidate_index, flags) in candidates.iter().enumerate() {
                match RandomXVM::new(*flags, Some(cache.clone()), None) {
                    Ok(vm) => {
                        made = Some((vm, candidate_index > 0));
                        break;
                    }
                    Err(e) => last_error = Some(e),
                }
            }
            match made {
                Some((vm, fell_back)) => {
                    scratchpad_fallbacks += fell_back as usize;
                    vms.push(VmState {
                        vm: Arc::new(Mutex::new(vm)),
                        node,
                        core,
                    });
                }
                None => {
                    return Err(format!(
                        "Light mode: failed to create a RandomX VM bound to the cache: {}",
                        last_error
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "no flag candidate attempted".to_string())
                    ));
                }
            }
        }
        return Ok((vms, scratchpad_fallbacks));
    }
    let mut vms: Vec<VmState> = Vec::with_capacity(max_vms);
    let mut scratchpad_fallbacks = 0usize;
    for (vm_id, &(node, core)) in vm_assignment.iter().enumerate().take(max_vms) {
        let dataset = rx_state.dataset_for_node(node).ok_or_else(|| {
            "No dataset for VM node; the dataset loader is not running".to_string()
        })?;
        // (Ok(vm), fell_back), where fell_back is true when a non-first flag
        // candidate succeeded, i.e. the huge-page scratchpad was unavailable.
        let (created_tx, created_rx) =
            std::sync::mpsc::channel::<(Result<RandomXVM, RandomXError>, bool)>();
        let flag_candidates = candidates.clone();
        let handle = thread::spawn(move || {
            // Pin FIRST: the scratchpad's huge page is placed (MAP_POPULATE)
            // on the node of the faulting CPU, which is this core.
            if let Some(core) = core {
                let _ = numa::set_thread_affinity(&[core]);
            }
            let mut last_error: Option<RandomXError> = None;
            let mut sent = false;
            for (candidate_index, flags) in flag_candidates.iter().enumerate() {
                let created = RandomXVM::new(*flags, None, Some(dataset.clone()));
                match created {
                    Ok(vm) => {
                        sent = created_tx.send((Ok(vm), candidate_index > 0)).is_ok();
                        break;
                    }
                    Err(e) => last_error = Some(e),
                }
            }
            if !sent {
                let _ =
                    created_tx.send((Err(last_error.expect("no flag candidate attempted")), false));
            }
        });
        // A panic in the creation thread (inside RandomXVM::new or a driver
        // call) must not abort the miner through the panic hook; the caller
        // treats an Err as "retry in 5 s" on every dispatch, not just at
        // startup. Report it like any other creation failure.
        if let Err(payload) = handle.join() {
            let msg = payload
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            error!("[VM {}] VM creation thread panicked: {}", vm_id, msg);
            return Err(format!("Failed to create VM #{}", vm_id));
        }
        match created_rx.recv() {
            Ok((Ok(vm), fell_back)) => {
                scratchpad_fallbacks += fell_back as usize;
                vms.push(VmState {
                    vm: Arc::new(Mutex::new(vm)),
                    node,
                    core,
                });
            }
            Ok((Err(e), _)) => {
                error!(
                    "[VM {}] Failed to create RandomX VM (node {}): {}",
                    vm_id, node, e
                );
                return Err(format!("Failed to create VM #{}", vm_id));
            }
            // Unreachable when join succeeded; the thread always sends before
            // exiting, but a closed channel must still be a retryable Err.
            Err(_) => {
                error!(
                    "[VM {}] VM creation channel closed without a result (node {})",
                    vm_id, node
                );
                return Err(format!("Failed to create VM #{}", vm_id));
            }
        }
    }
    Ok((vms, scratchpad_fallbacks))
}

/// Hashrate benchmark: builds the exact same VM/dataset setup as mining
/// (same flags, per-NUMA-node dataset replicas, per-core pinning) and runs
/// the hot loop against a fixed seed for `seconds`, with no proxy involved.
///
/// This is the deterministic way to A/B mining-path changes: real jobs only "complete" when a block is found,
/// which is too slow and too variable to benchmark against.
pub fn bench(
    max_vms: usize,
    seconds: u64,
    huge_pages_enabled: bool,
    randomx_mode: crate::config::RandomXMode,
) -> Result<(), String> {
    let rate = bench_rate(max_vms, seconds, huge_pages_enabled, randomx_mode)?;
    let _ = rate; // bench_rate already printed the summary line
    Ok(())
}

/// Shared setup for benches: one `RandomXState` (dataset built and cached
/// once) plus the discovered node topology. `--bench-sweep` reuses this
/// across every point of the VM-count curve, rebuilding the dataset per
/// point would dominate the sweep wall clock.
pub fn bench_setup(
    huge_pages_enabled: bool,
    randomx_mode: crate::config::RandomXMode,
) -> Result<(Arc<RandomXState>, Vec<NodeTopology>), String> {
    let nodes = numa::topology();
    let init_threads = numa::total_logical_processors().max(1);
    // Same huge-page gating as live mining (see effective_mining_flags).
    // The bench exercises the default engine (rx/tari); it is a Tari
    // dataset bench, not an algorithm switch.
    let rx_state = Arc::new(RandomXState::new(
        effective_mining_flags(crate::algo::default_algorithm(), huge_pages_enabled),
        init_threads,
        nodes.clone(),
        randomx_mode,
    ));
    prepare_bench_dataset(&rx_state)?;
    Ok((rx_state, nodes))
}

/// Like `bench`, but returns the measured total hashrate (H/s) so a caller
/// can score candidates (the `--bench-sweep` verdict). The BENCH summary
/// line is printed here; `bench` is a thin wrapper.
///
/// Why a sweep is needed at all: the total-hashrate optimum is not the core
/// count. Each VM owns a ~2 MiB scratchpad and streams the shared dataset,
/// so VMs sharing one L3 slice slow each other down (peak below thread count
/// on split-L3 CPUs), while unsaturated-cache SMT siblings can still add
/// throughput (peak above physical cores). Topology-dependent, so measured,
/// not guessed.
pub fn bench_rate(
    max_vms: usize,
    seconds: u64,
    huge_pages_enabled: bool,
    randomx_mode: crate::config::RandomXMode,
) -> Result<f64, String> {
    let (rx_state, nodes) = bench_setup(huge_pages_enabled, randomx_mode)?;
    bench_rate_on_state(&rx_state, &nodes, max_vms, seconds, huge_pages_enabled)
}

/// [`bench_rate`] against a shared bench state, the `--bench-sweep` curve
/// calls this once per VM count so the dataset is built exactly once.
pub fn bench_rate_on_state(
    rx_state: &Arc<RandomXState>,
    nodes: &[NodeTopology],
    max_vms: usize,
    seconds: u64,
    huge_pages_enabled: bool,
) -> Result<f64, String> {
    if max_vms < 1 {
        return Err("max_vms must be >= 1".to_string());
    }
    if seconds < 1 {
        return Err("bench seconds must be >= 1".to_string());
    }
    let _ = huge_pages_enabled; // folded into the shared state's flags

    let vm_assignment = assign_vms_to_nodes(max_vms, nodes);
    let line = format!("Creating {} RandomX VM(s) for the benchmark...", max_vms);
    crate::console::info_dim(&line);
    let (vms, scratchpad_fallbacks) = create_vms(rx_state, &vm_assignment, max_vms)?;
    if scratchpad_fallbacks > 0 {
        warn!(
            "{} of {} bench VM(s) fell back to 4 KB scratchpads (huge pages unavailable)",
            scratchpad_fallbacks, max_vms
        );
    }

    let total_hashes = run_bench_workers(&vms, seconds);
    let rate = total_hashes as f64 / seconds as f64;
    crate::console::info_bold(&format!(
        "BENCH {}s: {} VM(s); {} total, {} per VM ({} scratchpad fallback(s))",
        seconds,
        max_vms,
        format_hashrate(rate),
        format_hashrate(rate / max_vms as f64),
        scratchpad_fallbacks,
    ));
    Ok(rate)
}

/// Build (or wait for) the benchmark's dataset from a fixed all-0x5a seed,
/// any 32-byte value works; the benchmark only needs a valid dataset, not a
/// mineable template.
fn prepare_bench_dataset(rx_state: &Arc<RandomXState>) -> Result<(), String> {
    let seed = [0x5au8; 32];
    match rx_state.prepare(&seed) {
        PrepareStatus::Ready => Ok(()),
        PrepareStatus::Loading(generation) => {
            match rx_state.wait_for_ready(generation, DATASET_WAIT_SECS, None) {
                WaitOutcome::Completed => Ok(()),
                WaitOutcome::Failed => Err("dataset build failed".to_string()),
                WaitOutcome::TimedOut => Err("dataset build timed out".to_string()),
                WaitOutcome::Cancelled => unreachable!("no shutdown flag passed"),
            }
        }
        PrepareStatus::LoaderDead => Err("dataset loader died; cannot build dataset".to_string()),
    }
}

/// Stamp a per-iteration nonce into the bench blob's Tari nonce window
/// (bytes 35..43, big-endian) exactly the way live mining varies its input
/// every hash. A FIXED input regenerates the identical RandomX program each
/// call (programs are derived from the input), leaving caches and the branch
/// predictor warm in a way live mining never is, which measured as a 7-12%
/// inflated bench rate. Live-mine the blob instead.
fn stamp_bench_nonce(blob: &mut [u8], iteration: u64) {
    blob[35..43].copy_from_slice(&iteration.to_be_bytes());
}

/// Hash a 76-byte blob (the real Tari blob length: same blake2, init,
/// superscalar and dataset/scratchpad access pattern as mining) on one thread
/// per VM until the shared deadline; the blob's nonce field changes every
/// iteration so the executed RandomX program varies per hash, like live
/// mining. Returns the summed hash count.
fn run_bench_workers(vms: &[VmState], seconds: u64) -> u64 {
    let blob = vec![0u8; 76];
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut handles = Vec::with_capacity(vms.len());
    for (vm_id, vm_state) in vms.iter().enumerate() {
        let vm = Arc::clone(&vm_state.vm);
        let core = vm_state.core;
        let mut blob = blob.clone();
        handles.push(
            thread::Builder::new()
                .name(format!("bench-vm{}", vm_id))
                .spawn(move || {
                    if let Some(core) = core {
                        let _ = numa::set_thread_affinity(&[core]);
                    }
                    let mut count = 0u64;
                    loop {
                        if Instant::now() >= deadline {
                            break;
                        }
                        stamp_bench_nonce(&mut blob, count);
                        match vm
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .calculate_hash(&blob)
                        {
                            Ok(_hash) => count += 1,
                            Err(e) => {
                                error!("[bench VM {}] calculate_hash failed: {}", vm_id, e);
                                break;
                            }
                        }
                    }
                    count
                })
                .expect("failed to spawn bench thread"),
        );
    }

    let mut total = 0u64;
    for handle in handles {
        total += handle.join().expect("bench thread panicked");
    }
    total
}

/// Everything the core mining loop needs, gathered so the loop takes one
/// parameter instead of nine.
struct MiningLoopCtx {
    rx_state: Arc<RandomXState>,
    max_vms: usize,
    /// The active proof-of-work algorithm (algorithm registry, src/algo/).
    algo: &'static dyn crate::algo::PoWAlgorithm,
    /// Pool failover chain: selection is re-read on every fetch so live
    /// config edits and cross-type failover take effect without a restart.
    pools: Arc<crate::pool_failover::PoolManager>,
    /// Per-VM (NUMA node, core): the dataset replica the VM hashes against
    /// is local to that node, and the VM's thread is pinned to that core.
    vm_assignment: Vec<(u32, Option<usize>)>,
    job_rate_tracker: Arc<JobRateTracker>,
    hash_counter: HashCounter,
    /// Per-VM cumulative hash counters (indexed by vm_id), the monitor
    /// thread's optional per-VM hashrate breakdown reads these; the stratum
    /// driver passes them through to worker spawn.
    per_vm_counters: Vec<Arc<AtomicU64>>,
    hash_logging_interval: u64,
    /// Seconds between background template polls (0 = disabled).
    template_poll_interval_secs: u64,
    shutdown: Arc<AtomicBool>,
    /// Mining enable flag, API pause/resume flips this. While false, no
    /// new hashing work is started (in-flight VMs finish their nonces then
    /// the loop waits). Shutdown takes precedence everywhere.
    enabled: Arc<AtomicBool>,
    /// API share counters (xmrig results block).
    shares_good: Arc<AtomicU64>,
    shares_bad: Arc<AtomicU64>,
    /// Event dispatcher for mining events (unified stream, the nexus event
    /// log / CentCom).
    notifier: Arc<Dispatcher>,
    /// Miner identity (first enabled pool's worker_id, else its wallet),
    /// used in the MiningStarted notification body.
    miner_id: String,
    /// Count of blocks found during this mining session (for periodic reports).
    blocks_found: Arc<std::sync::atomic::AtomicU64>,
    /// Number of NUMA nodes VMs are spread across.
    num_nodes: usize,
    /// Whether mining should halt due to a proxy connection failure detected
    /// via the lightweight height poll. Set by the background poller; cleared
    /// when the main loop successfully reaches get_block_template or failover
    /// occurs.
    halted: Arc<AtomicBool>,
    /// Gap-threshold in seconds for block-gap detection alerts.
    gap_threshold_secs: u64,
    /// Cooldown between consecutive gap-alert events (seconds).
    gap_cooldown_secs: u64,
    /// Confirmation window (seconds): the gap must persist this long past
    /// the threshold before the alert fires, which prevents flapping.
    gap_confirm_secs: u64,
}

/// Per-pool HTTP client cache: one reqwest client per distinct proxy URL in
/// the chain (built lazily on first use). Failover between proxies then costs
/// a map lookup instead of a client build, and clients survive across jobs so
/// connection pooling works. Keyed by URL, so a hot-reload that changes a pool's
/// url simply gets its own entry; stale entries are harmless (bounded by the
/// number of distinct urls ever configured).
struct ClientCache {
    map: Mutex<HashMap<String, Arc<HttpClient>>>,
}

impl ClientCache {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// The client for `url`, building it on first use. A build failure is a
    /// hard error (an unparseable proxy URL), surfaced to the caller, which
    /// treats it like any other fetch failure and fails over.
    fn get(&self, url: &str) -> Result<Arc<HttpClient>, String> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = map.get(url) {
            return Ok(Arc::clone(c));
        }
        let client = HttpClient::new(url).map_err(|e| format!("build client for {url}: {e}"))?;
        let arc = Arc::new(client);
        map.insert(url.to_string(), Arc::clone(&arc));
        Ok(arc)
    }
}

/// Core mining loop: runs continuously fetching blocks and mining them.
async fn run_mining_loop(
    MiningLoopCtx {
        rx_state,
        max_vms,
        algo,
        pools,
        vm_assignment,
        job_rate_tracker,
        hash_counter,
        per_vm_counters,
        hash_logging_interval,
        template_poll_interval_secs,
        shutdown,
        enabled,
        shares_good,
        shares_bad,
        notifier,
        miner_id,
        blocks_found,
        num_nodes,
        halted,
        gap_threshold_secs,
        gap_cooldown_secs,
        gap_confirm_secs,
    }: MiningLoopCtx,
    // Shared across driver invocations; see start_mining.
    vm_workers: &mut Option<VmWorkers>,
) -> Result<(), String> {
    let mut request_id = 0i64;
    // Consecutive template-fetch failures, gates the ProxyConnectionLost
    // notification (see NOTIFY_AFTER_FETCH_FAILURES). Reset on any success.
    let mut fetch_failures: usize = 0;
    // One-shot MiningStarted flag, explicit instead of "request_id == 0",
    // which was false by the time the first VMs finished whenever a chain
    // advance or recovery fetch had already bumped request_id (the reason
    // this notification almost never arrived). VM creation itself retries with
    // request_id still 0, so a gate on request_id alone races in both directions.
    let mut started_notified = false;
    // ── Pool-selection change detector ───────────────────────────────────
    // A live config edit or a failover rotation that moves selection away
    // from the pool this job came from must end the in-flight job window;
    // otherwise the VMs keep hashing stale work on an abandoned pool forever
    // (an unconstrained nonce range never exhausts, and with template polling
    // off nothing else would ever stop them). The watcher thread compares
    // PoolManager::select() against `job_pool_url` every 500 ms; the flag is
    // a hot-loop stop flag AND consumed after each job window. Tracked by
    // URL (not index), since a hot-reload can re-index the chain mid-job.
    let selection_changed = Arc::new(AtomicBool::new(false));
    let job_pool_url: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let selection_watcher = crate::pool_failover::PoolManager::spawn_selection_watcher(
        Arc::clone(&pools),
        Arc::clone(&job_pool_url),
        Arc::clone(&selection_changed),
        Arc::clone(&shutdown),
    );

    // ── Instance-unique extra nonce ─────────────────────────────────────
    // Sent with every getblocktemplate; proxies that use it embed it in the
    // coinbase, so N miners on the same proxy never work on identical
    // templates (proxies use it for template dedup). Proxies that
    // ignore the field are unaffected. Generated per fetch, so freshness costs
    // nothing and strictly widens the divergence.
    let extra_nonce = || {
        let mut bytes = [0u8; 8];
        let mut seed = instance_entropy();
        for b in bytes.iter_mut() {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (seed >> 33) as u8;
        }
        hex::encode(bytes)
    };

    // ── Background template poller ───────────────────────────────────────
    // Polls get_block_template every `template_poll_interval_secs` seconds.
    // When it detects a seed_hash change (chain advanced), sets
    // `template_changed` so VM threads can stop mid-job and the main loop
    // fetches a fresh template. Disabled when interval is 0.
    let template_changed = Arc::new(AtomicBool::new(false));
    // Per-pool HTTP clients (shared with the main loop): one reqwest client per
    // distinct proxy URL, built lazily. The poller and the fetch/submit paths
    // all draw from this cache so failover is a map lookup, not a rebuild.
    let client_cache = Arc::new(ClientCache::new());
    let poller_handle = if template_poll_interval_secs == 0 {
        None
    } else {
        let poller_pools = Arc::clone(&pools);
        let poller_clients = Arc::clone(&client_cache);
        let poller_shutdown = Arc::clone(&shutdown);
        let poll_interval = Duration::from_secs(template_poll_interval_secs);
        // Clone for the poller thread so the original stays in scope.
        let poller_template_changed = Arc::clone(&template_changed);
        let poller_halted = Arc::clone(&halted);
        let poller_notifier = Arc::clone(&notifier);

        Some(thread::spawn(move || {
            let mut last_known_height: Option<u64> = None;
            let mut last_seen_seed: Option<[u8; 32]> = None;
            // Track the template height from get_blocktemplate, even when seed_hash
            // stays constant (same ~2048-block epoch), each new block has a different
            // blob, and VMs must switch to it before submitting stale work.
            let mut prev_template_height: Option<u64> = None;
            // Adaptive tip-poll backoff: fast cadence for
            // FAST_WINDOW after every OBSERVED tip advance, so the burst
            // window where another advance is most likely and the driver
            // most needs a fresh template fast, then decay back to the
            // configured base interval while the chain is quiet. A flat
            // 5 s interval paid up to 5 s of stale-template hashing on
            // every advance while burning 5x the necessary polls in
            // quiet time.
            const FAST_POLL: Duration = Duration::from_millis(500);
            const FAST_WINDOW: Duration = Duration::from_secs(30);
            // One runtime for the poller thread's whole life: a fresh
            // current_thread runtime per tick would cost epoll fd creation, timer
            // wheel and allocator churn, every interval, for a process that
            // runs forever.
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    warn!("Poller runtime build failed; tip polling disabled: {e}");
                    return;
                }
            };
            // Block-gap detection: timestamp of the last chain-tip advance.
            let mut last_tip_advance: Option<Instant> = None;
            // Cooldown: when the next gap alert is allowed to fire (prevents flooding).
            let mut next_allowed_alert: Instant = Instant::now();
            // Latest known height (updated on every successful poll, not just advances),
            // needed for the gap-alert payload.
            let mut latest_known_height: u64 = 0;
            // Consecutive poll failures: only notify after N ticks so transient
            // startup hiccups don't flood the operator with alerts.
            const NOTIFY_AFTER_FAILURES: usize = 3;
            let mut consecutive_failures: usize = 0;
            // Confirmation clock for gap alerts: armed when the gap first
            // crosses the threshold, cleared when the tip advances again.
            let mut pending_gap_since: Option<Instant> = None;
            // Which pool URL this tip state belongs to. All the prev_* state
            // above is per-network: heights, seed epochs and tip cadence from
            // one pool are meaningless against another (esmeralda vs mainnet
            // heights differ in both directions, so a stale baseline either
            // suppresses template refreshes or fires a bogus "chain advanced").
            let mut prev_pool_url: Option<String> = None;
            loop {
                if poller_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                // Adaptive interval: FAST_POLL while inside
                // the burst window after a tip advance, else the configured
                // base. Failures always use the base, so never fast-retry a
                // dead proxy.
                let since_advance = last_tip_advance
                    .map(|t| t.elapsed())
                    .unwrap_or(Duration::MAX);
                let interval = if consecutive_failures > 0 || since_advance >= FAST_WINDOW {
                    poll_interval.max(FAST_POLL)
                } else {
                    FAST_POLL.min(poll_interval)
                };
                // Sleep in small slices so shutdown is picked up quickly.
                let slice = Duration::from_millis(500);
                let total_slices = interval.as_millis() / slice.as_millis();
                for _ in 0..total_slices.max(1) {
                    if poller_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(slice);
                }

                // Select the pool for this tick; the poller follows failover
                // (a stale pinned client was a latent bug: after the main loop
                // failed over, the poller kept hammering the dead proxy). A
                // non-proxy selection means the chain has moved to another work
                // source; skip this tick.
                let sel = match poller_pools.select() {
                    Some(s) if s.pool.work_source == "proxy" => s,
                    _ => continue,
                };
                // If the active pool changed (hot-reload edit or failover
                // rotation), drop all per-network tip state and re-baseline on
                // the next successful poll from the new source.
                if prev_pool_url.as_deref() != Some(sel.pool.url.as_str()) {
                    debug!(
                        "Poller tip state reset for new pool: {} (was {:?})",
                        sel.pool.url, prev_pool_url
                    );
                    prev_pool_url = Some(sel.pool.url.clone());
                    last_known_height = None;
                    last_seen_seed = None;
                    prev_template_height = None;
                    last_tip_advance = Some(Instant::now());
                    pending_gap_since = None;
                    consecutive_failures = 0;
                }
                let poller_client = match poller_clients.get(&sel.pool.url) {
                    Ok(c) => c,
                    Err(e) => {
                        debug!("Poller client build failed: {e}");
                        continue;
                    }
                };

                // The HTTP client is async; reuse the runtime built once
                // above the loop, keeping the existing block body.
                // if-let nesting (and its closing brace) so `rt` here is a
                // `&Runtime`; block_on takes &self.
                {
                    let rt = &rt;
                    // Lightweight height check first; avoids the heavy
                    // get_block_template call when the chain hasn't moved.
                    match rt.block_on(poller_client.get_height()) {
                        Ok(current_height) => {
                            // Track the latest known height for gap-alert payloads.
                            latest_known_height = current_height;
                            // Successful poll: the failure counter restarts, and
                            // the pool's cooldown clears (failback works).
                            consecutive_failures = 0;
                            poller_pools.report_success(sel.index);
                            if let Some(known_height) = last_known_height {
                                if current_height > known_height {
                                    // Chain advanced: fetch the full template
                                    // to get the new seed_hash. The "Chain
                                    // advanced" message after the template
                                    // fetch is the single per-block log line;
                                    // no separate Height print here.
                                    last_known_height = Some(current_height);
                                    last_tip_advance = Some(Instant::now());
                                    // Tip moved, so any pending gap alert is moot.
                                    pending_gap_since = None;
                                    let wallet_opt = None::<String>;
                                    match rt.block_on(poller_client.get_block_template(
                                        request_id,
                                        wallet_opt,
                                        Some(extra_nonce()),
                                    )) {
                                        Ok(template) => {
                                            if let Ok(seed_bytes) = hex::decode(&template.seed_hash)
                                            {
                                                if seed_bytes.len() == 32 {
                                                    // safe by construction: len checked above
                                                    let current_seed: [u8; 32] = seed_bytes
                                                        .try_into()
                                                        .expect("len checked == 32");
                                                    match last_seen_seed {
                                                        Some(previous_seed)
                                                            if previous_seed != current_seed =>
                                                        {
                                                            // Chain advanced: signal all VMs to stop.
                                                            poller_template_changed
                                                                .store(true, Ordering::SeqCst);
                                                            let line = format!("Chain advanced (seed_hash changed) at height {}", template.height);
                                                            crate::console::info_dim(&line);
                                                        }
                                                        _ => {} // seed unchanged despite height bump.
                                                    }
                                                    // Update last_seen_seed so future comparisons use the latest state.
                                                    last_seen_seed = Some(current_seed);

                                                    // Also compare the template height from getblocktemplate:
                                                    // when it advances within an epoch (same seed_hash),
                                                    // the blob has changed and VMs must switch to avoid
                                                    // submitting work on a stale template.
                                                    if let Some(prev_th) = prev_template_height {
                                                        if template.height > prev_th
                                                            && !poller_template_changed
                                                                .load(Ordering::SeqCst)
                                                        {
                                                            poller_template_changed
                                                                .store(true, Ordering::SeqCst);
                                                            crate::console::info_dim(&format!("Chain advanced (blob updated) at height {}", template.height));
                                                        }
                                                    }
                                                    prev_template_height = Some(template.height);
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            debug!(
                                                "Template poller error after height advance: {}",
                                                e
                                            );
                                        }
                                    }
                                }
                            } else {
                                // First poll: record baseline height, seed, and timestamp.
                                // (Height goes to the debug log only; the console
                                // shows it via the first "BLOCK #" section header.)
                                last_known_height = Some(current_height);
                                debug!("Height: {}", current_height);
                                last_tip_advance = Some(Instant::now());
                                let wallet_opt = None::<String>;
                                if let Ok(template) = rt.block_on(poller_client.get_block_template(
                                    request_id,
                                    wallet_opt,
                                    Some(extra_nonce()),
                                )) {
                                    if let Ok(seed_bytes) = hex::decode(&template.seed_hash) {
                                        if seed_bytes.len() == 32 {
                                            // safe by construction: len checked above
                                            last_seen_seed = Some(
                                                seed_bytes.try_into().expect("len checked == 32"),
                                            );
                                            prev_template_height = Some(template.height);
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            debug!("Height poller error: {}", e);
                            consecutive_failures += 1;
                            // Feed the shared failover state too, so a dead proxy
                            // trips failover from here as well (faster than
                            // waiting for the main loop's next fetch). Successes
                            // reset it, so only sustained failure rotates.
                            poller_pools.report_failure(sel.index);
                            // Height-poll failure: after N consecutive
                            // failures, halt mining and notify. Transient
                            // errors only bump the counter.
                            if consecutive_failures >= NOTIFY_AFTER_FAILURES {
                                warn!("Height poll failed ({}), halting mining", e);
                                poller_halted.store(true, Ordering::SeqCst);
                                poller_notifier.send(Event::ProxyHeightPollFailed {
                                    error: format!("{}", e),
                                });
                            }
                            // Don't break on transient errors; keep trying.
                        }
                    }

                    // ── Block-gap detection ───────────────────────────────
                    // Timer is driven entirely by the height checks above:
                    // `last_tip_advance` updates only when the tip actually
                    // moves; no separate polling loop. A gap alert fires only
                    // after the stall has persisted for `gap_confirm_secs`
                    // beyond the threshold (confirmation window) so slow
                    // blocks or a single missed poll can't flap an alert.
                    if gap_threshold_secs > 0 {
                        if let Some(last) = last_tip_advance {
                            let elapsed = last.elapsed().as_secs();
                            if elapsed >= gap_threshold_secs {
                                // Arm the confirmation clock on first crossing.
                                if pending_gap_since.is_none() {
                                    pending_gap_since = Some(Instant::now());
                                }
                                let confirmed_for = pending_gap_since
                                    .map(|t| t.elapsed().as_secs())
                                    .unwrap_or(0);
                                if confirmed_for >= gap_confirm_secs
                                    && Instant::now() >= next_allowed_alert
                                {
                                    debug!(
                                        "Chain tip gap detected: {}s since last advance at height {} (confirmed {}s)",
                                        elapsed, latest_known_height, confirmed_for
                                    );
                                    poller_notifier.send(Event::BlockGapDetected {
                                        block_height: latest_known_height,
                                        seconds_since_advance: elapsed,
                                        proxy_url: sel.pool.url.clone(),
                                    });
                                    next_allowed_alert =
                                        Instant::now() + Duration::from_secs(gap_cooldown_secs);
                                }
                            } else {
                                // Tip moved (or window shrank) below threshold, so
                                // disarm the confirmation clock.
                                pending_gap_since = None;
                            }
                        }
                    }
                }
            }
        }))
    };

    // Long-running loop iterations; drives the donation-slot rotation (50/50
    // across donation templates). This advances on every iteration,
    // including skipped, paused, and failed-fetch ones; donation slots
    // rotate per attempt, not per successful template.
    let mut fetch_rotation: u64 = 0;
    loop {
        // Donation-slot rotation for proxy fetches: one unit per template
        // fetch; when a slot is open the template's coinbase pays a
        // hard-coded donation address (50/50 across slots).
        fetch_rotation += 1;
        // Shutdown takes precedence over everything; even a halted state must
        // yield so Ctrl+C can exit promptly rather than spinning forever.
        if shutdown.load(Ordering::Relaxed) {
            crate::console::info_dim("Shutdown; miner stopped.");
            break;
        }

        // Graceful shutdown: stop starting new jobs.
        // Check if mining is halted due to height-poll failure.
        // When halted, attempt template fetches anyway; a successful fetch
        // clears the halt flag and resumes mining (the poller can only set
        // halted, never clear it). This prevents permanent lockout when the
        // proxy recovers but the main loop is stuck in this continue loop.
        if halted.load(Ordering::SeqCst) {
            debug!("Mining halted; attempting recovery via template fetch...");

            let sel = match pools.select() {
                Some(s) => s,
                None => {
                    tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                    continue;
                }
            };
            if sel.pool.work_source != "proxy" {
                // The chain has moved to another work source; the supervisor
                // switches drivers (cross-type failover in one pool list).
                return Err(crate::stratum::WORK_SOURCE_SWITCH.to_string());
            }
            let recovery_client = match client_cache.get(&sel.pool.url) {
                Ok(c) => c,
                Err(e) => {
                    debug!("Recovery fetch: {}", e);
                    tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                    continue;
                }
            };

            match recovery_client
                .get_block_template(request_id, None, Some(extra_nonce()))
                .await
            {
                Ok(template) => {
                    if halted.swap(false, Ordering::SeqCst) {
                        info!("Proxy connection restored via recovery fetch; resuming mining");
                        notifier.send(Event::ProxyConnectionRestored);
                    }
                    fetch_failures = 0;
                    template_changed.store(false, Ordering::SeqCst);
                    pools.report_success(sel.index);
                    // Stamp connection uptime only on the FIRST success of an
                    // episode (startup or post-loss). A new template
                    // is not a reconnect, so later fetches must not reset it;
                    // compare_exchange(0) makes the stamp idempotent.
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let _ = notifier.connected_since().compare_exchange(
                        0,
                        now_ms,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                    if shutdown.load(Ordering::Relaxed) {
                        crate::console::info_dim("Shutdown; miner stopped.");
                        break;
                    }
                    crate::console::print_section(&format!(
                        "BLOCK #{}; difficulty {}",
                        template.height, template.difficulty
                    ));
                    // Notify proxy restored (if poller also flagged it lost).
                    if notifier.is_proxy_lost_sent() {
                        notifier.mark_proxy_restored();
                        notifier.send(Event::ProxyConnectionRestored);
                    }
                    request_id += 1;
                    continue;
                }
                Err(e) => {
                    // Same accounting as the normal path, including the
                    // ProxyConnectionLost latch that a transient branch would otherwise
                    // skip.
                    let err = e.to_string();
                    report_template_fetch_failure(
                        &mut fetch_failures,
                        pools.as_ref(),
                        sel.index,
                        notifier.as_ref(),
                        &err,
                    );
                    tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                    continue;
                }
            }
        }

        // API pause: idle without fetching templates while paused, but stay
        // responsive to shutdown and resume.
        if !enabled.load(Ordering::Relaxed) {
            debug!("Mining paused via API; idling");
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }

        // ── Pool selection + template fetch ─────────────────────────────
        // Each fetch selects the best pool (highest priority enabled, not on
        // cooldown); failures count toward failover, successes reset it. The
        // wallet is PER-POOL: each entry's destination pays for its work.
        let sel = match pools.select() {
            Some(s) => s,
            None => {
                // No enabled pool (all disabled/removed by a hot-reload).
                tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                continue;
            }
        };
        if sel.pool.work_source != "proxy" {
            // The selected pool is another work source; the supervisor
            // switches drivers (cross-type failover in one pool list).
            return Err(crate::stratum::WORK_SOURCE_SWITCH.to_string());
        }
        let fetch_client = match client_cache.get(&sel.pool.url) {
            Ok(c) => c,
            Err(e) => {
                error!("Failed to build proxy client for {}: {}", sel.pool.url, e);
                pools.report_failure(sel.index);
                tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                continue;
            }
        };

        // Generate the fetch's extra nonce once: sent to the proxy AND used
        // as the nonce-counter start offset for unconstrained ranges, so the
        // dedup holds even when the proxy ignores the param.
        let this_extra_nonce = extra_nonce();
        // Per-pool destination wallet (empty = the daemon mines to ITS address),
        // unless this fetch is a donation slot: a donation template pays a
        // hard-coded donation address even when the pool wallet is empty.
        // Reads the entry's stamped percent, so a config.toml percent edit
        // hot-reloads into the very next template.
        let wallet_address_opt = match crate::config::Config::donation_wallet_for(
            sel.pool.donation_percent,
            fetch_rotation,
        ) {
            Some(w) => {
                info!("Donation template: this block is donated to {w}");
                Some(w)
            }
            None if sel.pool.wallet_address.is_empty() => None,
            None => Some(sel.pool.wallet_address.clone()),
        };

        match fetch_client
            .get_block_template(
                request_id,
                wallet_address_opt,
                Some(this_extra_nonce.clone()),
            )
            .await
        {
            Ok(template) => {
                // Clear the halted flag: proxy is reachable again.
                if halted.swap(false, Ordering::SeqCst) {
                    info!("Proxy connection restored via main loop; resuming mining");
                    notifier.send(Event::ProxyConnectionRestored);
                }
                fetch_failures = 0;
                // Clear template_changed so it only signals a *subsequent* advance
                // during mining (the poller sets it when it detects the height bump,
                // so the fetch happens on that fresh template
                template_changed.store(false, Ordering::SeqCst);
                pools.report_success(sel.index);
                // Stamp connection uptime only on the FIRST success of an
                // episode (startup or post-loss). A new template is
                // not a reconnect, so later fetches must not reset it;
                // compare_exchange(0) makes the stamp idempotent.
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let _ = notifier.connected_since().compare_exchange(
                    0,
                    now_ms,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                // Shutdown may have landed while the template was awaited: stop
                // before starting a new job.
                if shutdown.load(Ordering::Relaxed) {
                    crate::console::info_dim("Shutdown; miner stopped.");
                    break;
                }
                crate::console::print_section(&format!(
                    "BLOCK #{}; difficulty {}",
                    template.height, template.difficulty
                ));

                // ── Notify: proxy connection restored (if it was lost) ─
                if notifier.is_proxy_lost_sent() {
                    notifier.mark_proxy_restored();
                    notifier.send(Event::ProxyConnectionRestored);
                }

                // Malformed templates (proxy hiccups, wrong algorithm, ...) are
                // skipped with a backoff: one bad job must not kill a long-running
                // miner. Reserve hard-exit for genuinely unrecoverable state.
                // All algorithm-specific validation (blob layout, nonce offset,
                // pow-algo byte, seed, difficulty, nonce range) lives in the
                // algorithm registry, see src/algo/.
                let source = crate::algo::JobSource::GetBlockTemplate {
                    blocktemplate_blob: match hex::decode(&template.blocktemplate_blob) {
                        Ok(b) => b,
                        Err(e) => {
                            warn!("Malformed blocktemplate_blob hex ({}); skipping job", e);
                            tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                            continue;
                        }
                    },
                    seed_hash_hex: template.seed_hash.clone(),
                    difficulty: template.difficulty,
                    reserved_offset: template.reserved_offset,
                    min_nonce: template.min_nonce,
                    max_nonce: template.max_nonce,
                    extra_nonce_hex: Some(this_extra_nonce.clone()),
                    height: template.height,
                };

                let job = match algo.prepare_job(&source) {
                    Ok(j) => j,
                    Err(e) => {
                        warn!("{}; skipping job", e);
                        tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                        continue;
                    }
                };

                crate::console::print_section("MINING JOB");
                crate::console::print_info("Algorithm", algo.name());
                crate::console::print_info("Hash", &hex::encode(&job.blob_base[3..35]));
                crate::console::print_info("Seed", &hex::encode(job.seed));

                // ── Persistent RandomX state (cache + dataset) ────────────
                let seed_changed = rx_state.current_seed() != job.seed;
                if seed_changed {
                    crate::console::info_dim("Seed hash changed, preparing dataset...");
                }

                match rx_state.prepare(&job.seed) {
                    PrepareStatus::Ready => {
                        // A dataset for this seed is ready (initial build done, or seed
                        // unchanged).
                        if seed_changed {
                            let line = format!(
                                "Dataset ready for seed {}..",
                                hex::encode(&job.seed[..job.seed.len().min(8)])
                            );
                            crate::console::info_dim(&line);
                        }
                    }
                    PrepareStatus::Loading(gen) => {
                        // A build for this seed is in progress (new seed, first build,
                        // retry after a failed build, or a re-wait after a timeout).
                        // The build (gen) must finish before mining,
                        // otherwise the new template would be mined with the stale
                        // old-seed dataset.
                        let line = format!(
                            "Dataset build (gen {}) in progress, waiting before mining...",
                            gen
                        );
                        crate::console::info_dim(&line);
                        match rx_state.wait_for_ready(gen, DATASET_WAIT_SECS, Some(&shutdown)) {
                            WaitOutcome::Completed => {}
                            WaitOutcome::Failed => {
                                // The loader gave up on this build (e.g. OOM). Skip the
                                // job; the next prepare() requests a retry.
                                warn!("Dataset build (gen {}) failed; skipping this job", gen);
                                tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                                continue;
                            }
                            WaitOutcome::TimedOut => {
                                // The build is still running. Skip this job and re-wait
                                // next iteration; prepare() reports it as in flight.
                                warn!(
                                    "Dataset build (gen {}) still running after {}s; skipping this job",
                                    gen, DATASET_WAIT_SECS
                                );
                                tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                                continue;
                            }
                            WaitOutcome::Cancelled => {
                                // Shutdown was requested while waiting for the dataset.
                                crate::console::info_dim(
                                    "Shutdown; miner stopped (dataset wait interrupted).",
                                );
                                break;
                            }
                        }
                    }
                    PrepareStatus::LoaderDead => {
                        // The loader thread is gone: no dataset can ever be
                        // built for this seed, and any old-seed replicas have
                        // been cleared. Stop with a clear error rather than
                        // retrying forever or mining stale work.
                        return Err(
                            "Dataset loader died; cannot build datasets; restart required"
                                .to_string(),
                        );
                    }
                }

                // The dataset is ready; report any build fallbacks (huge pages / JIT)
                // once per process; the stratum driver calls the same function, so a
                // proxy↔stratum switch can't re-print them.
                report_dataset_fallbacks(&rx_state);

                // ── Spawn VM workers once (first job); they persist across jobs ──
                // Gated on vm_workers, not request_id: a recovery fetch bumps
                // request_id before any VM exists, and the old `== 0` gate then
                // skipped creation forever (same racy-gate class as
                // started_notified above).
                if vm_workers.is_none() {
                    let line = format!("Creating {} RandomX VM(s)...", max_vms);
                    crate::console::info_dim(&line);
                    match VmWorkers::spawn(
                        &rx_state,
                        &vm_assignment,
                        max_vms,
                        hash_logging_interval,
                        &hash_counter,
                        &per_vm_counters,
                        Arc::clone(&enabled),
                        Arc::clone(&shutdown),
                    ) {
                        Ok(w) => {
                            *vm_workers = Some(w);
                            let line = format!(
                                "VMs ready: {} node(s); dataset replica local to each VM's node",
                                rx_state.node_ids().len()
                            );
                            crate::console::info_dim(&line);

                            // Notify on first start only, not on every reinit. The
                            // active pool is reported live (it changes on failover).
                            if !started_notified {
                                started_notified = true;
                                let active = pools.active_pool();
                                notifier.send(Event::MiningStarted {
                                    proxy_url: active
                                        .as_ref()
                                        .map(|p| p.url.clone())
                                        .unwrap_or_default(),
                                    wallet_address: active
                                        .as_ref()
                                        .map(|p| p.wallet_address.clone())
                                        .filter(|w| !w.is_empty())
                                        .unwrap_or_else(|| miner_id.clone()),
                                    max_vms,
                                    num_nodes,
                                });
                            }
                        }
                        Err(e) => {
                            // Skip the job and back off; vm_workers is still
                            // None, so VM creation is retried on the next
                            // iteration.
                            warn!("{}; skipping this job, will retry VM creation", e);
                            tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                            continue;
                        }
                    }
                }
                // Invariant: the block above either found pre-existing workers or just
                // inserted them (the Err arm continues), so this is Some.
                let workers = vm_workers
                    .as_mut()
                    .expect("workers created above or pre-existing");

                // Selection-watcher bookkeeping: the watcher compares the
                // the current selection against the pool this job came from,
                // set it before publishing so a mid-job pool move (live
                // config edit or failover) still ends the segment.
                selection_changed.store(false, Ordering::SeqCst);
                *job_pool_url.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(crate::pool_failover::pool_identity(&sel.pool));

                // ── Publish the job ─────────────────────────────────────
                // Workers adopt it within one hash: a same-seed job change
                // costs a blob copy; a seed change costs one inline dataset
                // reinit per worker (a pointer swap between hashes). No
                // thread teardown, no VM recreation. Dataset readiness was
                // confirmed above (prepare/wait), so the workers' inline
                // reinit always finds the replica ready.
                workers.publish(&job, None);

                // Segment snapshot: the proxy path "window" now runs from
                // publish to the next loop-top (share, chain advance, pool
                // change, or worker idle). EMA semantics are unchanged,
                // per-job-segment rate.
                let seg_start = Instant::now();
                let seg_hashes0 = hash_counter.total();
                // Idle detection: if no VM produces a hash for this long, the
                // chunks are exhausted (or every VM is broken); end the
                // segment and re-fetch the template, the same as a window end.
                const WORKER_IDLE_SECS: u64 = 10;
                // Grace before an all-parked segment ends:
                // absorbs the adoption race right after publish, so workers
                // unpark within one hash (~ms), so a tick or two of
                // all-parked right after publish is expected and must not
                // end the segment.
                const ALL_PARKED_GRACE: Duration = Duration::from_secs(1);
                let mut last_hash_total = seg_hashes0;
                let mut last_hash_change = Instant::now();
                // When all workers first reported idle-parked (chunk done /
                // broken / no job); the segment ends once this has held
                // for ALL_PARKED_GRACE instead of waiting out the 10 s
                // hash-freeze fallback.
                let mut all_parked_since: Option<Instant> = None;

                // ── Wait for shares / chain advance / pool change ────────
                // Hashing continues in the workers while the loop waits here,
                // instead of tearing down all 32 threads on every one of these
                // events and relaunching from scratch.
                'wait: loop {
                    if shutdown.load(Ordering::Relaxed) {
                        break 'wait;
                    }
                    if template_changed.load(Ordering::SeqCst)
                        || selection_changed.load(Ordering::SeqCst)
                    {
                        break 'wait;
                    }
                    match tokio::time::timeout(
                        Duration::from_millis(100),
                        workers.solution_rx().recv(),
                    )
                    .await
                    {
                        Ok(Some(sol)) => {
                            // The VM thread found this share; print it HERE on
                            // the driver thread: console I/O must
                            // not run on a hashing thread.
                            crate::console::info_bold(&sol.found_line());
                            // A share found for a template the loop has moved past is
                            // dropped; ending the window before submission on a chain
                            // advance or pool change keeps nothing stale from being submitted.
                            // change, so nothing stale is ever submitted.
                            if template_changed.load(Ordering::SeqCst)
                                || selection_changed.load(Ordering::SeqCst)
                            {
                                debug!("Dropping solution: chain advanced or pool changed");
                                continue 'wait;
                            }
                            // ── Submit this solution ────────────────────
                            // The block was mined against a template fetched
                            // from this iteration's selected pool; submit it
                            // back to that same pool (a stale pinned client
                            // after failover would send the block to the
                            // wrong proxy). Drawn from the shared cache.
                            let crate::algo::SolutionPayload::BlobHex(blob_hex) = &sol.payload
                            else {
                                continue 'wait; // stratum shares go via the stratum driver
                            };
                            let submit_client = match client_cache.get(&sel.pool.url) {
                                Ok(c) => c,
                                Err(e) => {
                                    error!(
                                        "Failed to build submit client for {}: {}",
                                        sel.pool.url, e
                                    );
                                    continue 'wait;
                                }
                            };
                            let submit_id = request_id + 1000;
                            let mut submitted = false;
                            let mut rejected = false;
                            for attempt in 1..=SUBMIT_ATTEMPTS {
                                if shutdown.load(Ordering::Relaxed) {
                                    break;
                                }
                                match submit_client
                                    .submit_block_with_blob(submit_id, blob_hex.clone())
                                    .await
                                {
                                    Ok(resp) => {
                                        let line = format!(
                                            "Block submitted! nonce={} height={} status=\"{}\"",
                                            sol.nonce, sol.height, resp.status
                                        );
                                        crate::console::info_highlight(&line, "1;32");
                                        submitted = true;
                                        blocks_found
                                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        shares_good.fetch_add(1, Ordering::Relaxed);
                                        // An accepted block proves the pool's validation
                                        // path works, so reset its rejection streak.
                                        pools.clear_share_rejections(sel.index);

                                        // ── Notify: solution found ───────────────
                                        notifier.send(Event::SolutionFound {
                                            nonce: sol.nonce,
                                            blob_hex_len: blob_hex.len() / 2,
                                            status: resp.status.clone(),
                                            height: Some(sol.height),
                                        });

                                        break;
                                    }
                                    Err(HttpClientError::RpcError(e)) => {
                                        crate::console::warn_red(&format!(
                                            "Block rejected by proxy ({}): {}",
                                            e.code, e.message
                                        ));
                                        rejected = true;
                                        shares_bad.fetch_add(1, Ordering::Relaxed);
                                        // Stale-template verdict: the proxy does not
                                        // holds this template (already submitted, or
                                        // its upstream stalled). That says nothing
                                        // about the pool's validation health; it is
                                        // the template being old. Counting it as a
                                        // share-rejection strike made the proxy pools
                                        // 'fail' within seconds during the 2026-11-03
                                        // Internet outage, and the revert rule pulled
                                        // selection back to the down stratum pool: a
                                        // ~5-minute stratum<->proxy flap-fest for the
                                        // whole outage. The next loop iteration fetches
                                        // a FRESH template, so just drop this submit.
                                        let stale_template =
                                            e.message.contains("template not found")
                                                || e.message.contains("already submitted");
                                        if stale_template {
                                            break;
                                        }
                                        // Consecutive-rejection failover: the template
                                        // fetches keep succeeding (the connection is
                                        // alive), so only this counter can catch a pool
                                        // whose validation backend is broken. At
                                        // REJECT_THRESHOLD it rotates selection; the
                                        // next iteration's fetch goes to the new pool,
                                        // and the selection watcher stops any in-flight
                                        // window on the abandoned one.
                                        pools.report_share_rejection(sel.index);
                                        break;
                                    }
                                    Err(e) => {
                                        error!(
                                            "Failed to submit block (attempt {}/{}): {}",
                                            attempt, SUBMIT_ATTEMPTS, e
                                        );
                                        if attempt == SUBMIT_ATTEMPTS
                                            || shutdown.load(Ordering::Relaxed)
                                        {
                                            break;
                                        }
                                        tokio::time::sleep(SUBMIT_RETRY_DELAY).await;
                                    }
                                }
                            }
                            if !submitted && !rejected {
                                error!(
                                    "Dropping solution nonce={} after {} failed attempts",
                                    sol.nonce, SUBMIT_ATTEMPTS
                                );
                            }
                        }
                        Ok(None) => {
                            // All worker senders dropped, expected during
                            // shutdown teardown, fatal otherwise.
                            if shutdown.load(Ordering::Relaxed) {
                                crate::console::info_dim("Shutdown; miner stopped.");
                                break 'wait;
                            }
                            return Err("VM worker threads exited unexpectedly".to_string());
                        }
                        Err(_elapsed) => {
                            // No share this tick; idle detection below.
                        }
                    }
                    let now_total = hash_counter.total();
                    if now_total != last_hash_total {
                        last_hash_total = now_total;
                        last_hash_change = Instant::now();
                    } else if last_hash_change.elapsed() >= Duration::from_secs(WORKER_IDLE_SECS) {
                        debug!(
                            "Workers idle for {}s (chunks exhausted or all VMs broken); re-fetching template",
                            WORKER_IDLE_SECS
                        );
                        break 'wait;
                    }

                    // All-parked fast path: the workers
                    // signal chunk exhaustion/broken/no-job through the
                    // shared counter, so the segment can end after ~1 s of
                    // grace instead of a 10 s total-freeze inference, up to
                    // 9 s of dead time between nonce chunks recovered. The
                    // 10 s freeze timer above stays as the catch-all for
                    // mixed states the counter cannot express (e.g. API
                    // pause, where `enabled=false` workers do not count).
                    if workers.idle_parked() == max_vms {
                        match all_parked_since {
                            None => all_parked_since = Some(Instant::now()),
                            Some(t) if t.elapsed() >= ALL_PARKED_GRACE => {
                                debug!(
                                    "All {} workers idle-parked (chunks exhausted or broken); re-fetching template",
                                    max_vms
                                );
                                break 'wait;
                            }
                            Some(_) => {}
                        }
                    } else {
                        all_parked_since = None;
                    }
                }

                // Graceful shutdown: wind down now, and don't report a partial job as
                // complete or submit a stale block.
                if shutdown.load(Ordering::Relaxed) {
                    crate::console::info_dim("Shutdown; miner stopped.");
                    break;
                }

                // Chain advanced while mining: skip submission and fetch a fresh
                // template with the new seed_hash instead of wasting time on stale work.
                if template_changed.swap(false, Ordering::SeqCst) {
                    crate::console::info_dim(
                        "Chain advanced during job; skipping submission, fetching new template",
                    );
                    request_id += 1;
                    continue;
                }

                // The pool selection moved away from this job's pool mid-job (a
                // live config edit switched pools, or failover rotated). The
                // work belongs to an abandoned pool; submitting it would send
                // a block to the wrong proxy. Skip submission and re-fetch:
                // the next iteration selects whatever the chain points at now
                // (the previously working pool, per PoolManager's revert rule).
                if selection_changed.swap(false, Ordering::SeqCst) {
                    crate::console::info_dim(
                        "Pool changed during job; skipping submission, fetching from the new selection",
                    );
                    request_id += 1;
                    continue;
                }

                // Segment rate → EMA + debug line (per-job stats stay at debug
                // level: job durations range from seconds to days, so a per-job
                // rate is not meaningful; steady-state reporting is the
                // periodic monitor line instead).
                let seg_hashes = hash_counter.total().saturating_sub(seg_hashes0);
                let seg_secs = seg_start.elapsed().as_secs_f64();
                let hashrate = if seg_secs > 0.0 {
                    seg_hashes as f64 / seg_secs
                } else {
                    0.0
                };
                job_rate_tracker.record(hashrate);
                debug!(
                    "Job segment: {} hashes / {:.1}s / {}",
                    seg_hashes,
                    seg_secs,
                    format_hashrate(hashrate)
                );

                request_id += 1;
            }
            Err(e) => {
                let err = e.to_string();
                report_template_fetch_failure(
                    &mut fetch_failures,
                    pools.as_ref(),
                    sel.index,
                    notifier.as_ref(),
                    &err,
                );

                tokio::time::sleep(JOB_SKIP_BACKOFF).await;
                continue;
            }
        }
    }

    // ── Shutdown background poller thread ────────────────────────────────
    if let Some(handle) = poller_handle {
        handle.join().unwrap_or(());
    }
    // The selection watcher exits on the shutdown flag; join it so no stray
    // thread outlives the mining loop.
    if let Some(w) = selection_watcher {
        w.join().unwrap_or(());
    }

    Ok(())
}

/// Platform-appropriate remediation advice for the no-huge-pages warning.
/// Linux manages a sysctl pool; Windows has no sysctl, so large pages need the
/// SeLockMemoryPrivilege ("Lock pages in memory" user right), which the
/// RandomX C allocator obtains per-process when elevated. macOS (and other
/// platforms without a large-page mechanism) never get this warning at all;
/// huge pages can't work there, so remediation text would be noise; the
/// startup banner already reports "unavailable".
#[cfg(any(target_os = "linux", target_os = "windows"))]
#[allow(clippy::needless_return)] // named cfg helper fns, not a cfg'd closure
pub fn huge_pages_tip(replicas: usize) -> String {
    #[cfg(target_os = "windows")]
    fn tip(_replicas: usize) -> String {
        return "To enable: run xtminer elevated as Administrator so the \
                SeLockMemoryPrivilege is granted (the startup banner shows the \
                probe result); if it still reports unavailable, grant the \
                'Lock pages in memory' user right (secpol.msc → Local \
                Policies → User Rights Assignment) to your account and sign \
                in again. Windows allocates large pages out of physical \
                memory on demand; there is no sysctl pool to reserve."
            .to_string();
    }
    #[cfg(not(target_os = "windows"))]
    fn tip(replicas: usize) -> String {
        let pages = 1040 * replicas;
        return format!(
            "To enable: reserve at least {pages} free 2 MB pages \
             ({replicas} replicas x 1040 pages, plus one page per VM \
             for the 2 MB scratchpads), e.g. \
             `sudo sysctl -w vm.nr_hugepages={pages}`, then restart \
             xtminer. Check state with `grep -i huge /proc/meminfo`."
        );
    }
    tip(replicas)
}

/// Shared headline for the no-huge-pages warning, one source of truth so
/// the console line and its file mirror can't drift. Each sink appends
/// what it needs: the console gets the single most useful fix, the log gets
/// the full remediation text. Linux/Windows only; see `huge_pages_tip` for
/// why other platforms never emit this warning.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub fn huge_pages_warning_headline() -> String {
    "Running WITHOUT 2 MB huge pages for at least one dataset replica; \
     hashrate will be LOWER"
        .to_string()
}

/// One-line console mirror of the no-huge-pages warning (amber on the
/// terminal). The full remediation text stays in logs/miner.log via
/// `huge_pages_tip`; a miner staring at the console only gets the headline
/// plus the single most useful fix. Linux/Windows only; see `huge_pages_tip`.
#[cfg(any(target_os = "linux", target_os = "windows"))]
#[allow(clippy::needless_return)] // named cfg helper fns, not a cfg'd closure
pub fn huge_pages_console_warning(replicas: usize) -> String {
    #[cfg(target_os = "windows")]
    fn warning(_replicas: usize) -> String {
        return format!(
            "WARNING: {}. Fix: run xtminer elevated as Administrator (or \
             grant the 'Lock pages in memory' user right), then restart \
             (full details in logs/miner.log)",
            huge_pages_warning_headline()
        );
    }
    #[cfg(not(target_os = "windows"))]
    fn warning(replicas: usize) -> String {
        let pages = 1040 * replicas;
        return format!(
            "WARNING: {}. Fix: sudo sysctl -w vm.nr_hugepages={pages}, \
             then restart xtminer (full details in logs/miner.log)",
            huge_pages_warning_headline()
        );
    }
    warning(replicas)
}

/// Report dataset-build fallbacks (huge pages / JIT) once per process,
/// shared by the proxy and stratum drivers so both surfaces the same
/// hashrate warnings. `reported` flags are process-latched via OnceLock.
pub fn report_dataset_fallbacks(rx_state: &RandomXState) {
    // The no-huge-pages warning is Linux/Windows only: on platforms without
    // a large-page mechanism (e.g. macOS) huge pages can never work, so the
    // remediation text would be noise; the startup banner already reports
    // "unavailable" there.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        static REPORTED_NO_HUGE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        if rx_state.large_pages_fallback() && REPORTED_NO_HUGE.get().is_none() {
            REPORTED_NO_HUGE.set(()).ok();
            // Console line in the degraded-state tier, the same class as the
            // startup "Huge pages:" status line: visible amber, not the red
            // reserved for mining failure events.
            nexus::logging::stderr_colored(
                &huge_pages_console_warning(rx_state.node_ids().len().max(1)),
                "1;33",
            );
            warn!(
                "{}. {}",
                huge_pages_warning_headline(),
                huge_pages_tip(rx_state.node_ids().len().max(1))
            );
        }
    }
    static REPORTED_NO_JIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if rx_state.jit_fallback() && REPORTED_NO_JIT.get().is_none() {
        REPORTED_NO_JIT.set(()).ok();
        warn!(
            "Running WITHOUT JIT; dataset generation and VM execution \
             use the (slower) interpreted path because the JIT code \
             buffer could not be allocated (e.g. RWX mmap denied). \
             This is normal on hosts that block executable memory."
        );
    }
}

/// VM-mining context shared by both drivers (proxy and stratum) and the
/// job-execution core: everything that stays constant across jobs and
/// connections, grouped so long signatures stop repeating ten positional
/// args where a swapped pair would compile silently.
pub struct VmMiningCtx {
    pub rx_state: Arc<RandomXState>,
    /// The active engine (algorithm registry); the stratum driver needs it
    /// to parse jobs under the right PoW variant (rx/2 rejects Tari-shaped
    /// blobs; rx/tari/rx/0 accept both layouts).
    pub algo: &'static dyn crate::algo::PoWAlgorithm,
    /// Per-VM (NUMA node, core): the dataset replica the VM hashes against
    /// is local to that node, and the VM's thread is pinned to that core.
    pub vm_assignment: Vec<(u32, Option<usize>)>,
    pub max_vms: usize,
    pub hash_logging_interval: u64,
    pub hash_counter: HashCounter,
    /// Per-VM cumulative hash counters (indexed by vm_id), passed through
    /// to worker spawn so the monitor's optional per-VM breakdown works on
    /// the stratum path too.
    pub per_vm_counters: Vec<Arc<AtomicU64>>,
    pub job_rate_tracker: Arc<JobRateTracker>,
    pub notifier: Arc<Dispatcher>,
    pub shutdown: Arc<AtomicBool>,
    /// Mining enable flag, API pause/resume flips this. While false, no
    /// new hashing work is started.
    pub enabled: Arc<AtomicBool>,
    /// Pause between reconnect attempts (`[network] reconnect_delay_secs`).
    /// Captured per dispatch, so a hot-reloaded value applies on the next
    /// driver restart rather than mid-session.
    pub reconnect_delay: std::time::Duration,
    /// API share counters (xmrig results block).
    pub shares_good: Arc<AtomicU64>,
    pub shares_bad: Arc<AtomicU64>,
    /// `donations.fallback_pool_url`: the stratum pool a donation session
    /// runs on when the selected pool cannot take the Tari donation login
    /// and the chain has no XTM entry (see stratum::donation_session_pool).
    /// Read live from the shared config at each driver dispatch, so a
    /// hot-reload edit applies at the next proxy↔stratum re-dispatch.
    pub donation_pool_url: String,
}
/// One publication in the [`JobFeed`]: a job plus the nonce source the
/// worker threads should consume for it.
pub struct PublishedJob {
    /// Monotonic publication counter; workers compare this against the
    /// generation they last adopted to detect a swap.
    pub generation: u64,
    pub job: Arc<crate::algo::PreparedJob>,
    /// Shared nonce cursor for stratum-path jobs (continuous mining across
    /// shares; the cursor lives as long as the publication). `None` for the
    /// proxy path, where each worker consumes a static chunk per job.
    pub cursor: Option<Arc<AtomicU64>>,
}

/// Hot-swap job slot. Drivers publish new jobs here; worker threads poll the
/// generation counter per hash (one relaxed atomic load) and adopt a new job
/// by copying its blob: no thread teardown, no dataset reinit for a
/// same-seed job change.
#[derive(Default)]
pub struct JobFeed {
    slot: Mutex<Option<Arc<PublishedJob>>>,
    generation: AtomicU64,
}

impl JobFeed {
    fn new() -> Self {
        Self {
            slot: Mutex::new(None),
            generation: AtomicU64::new(0),
        }
    }

    fn publish(&self, job: &crate::algo::PreparedJob, cursor: Option<Arc<AtomicU64>>) {
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(PublishedJob {
            generation,
            job: Arc::new(job.clone()),
            cursor,
        }));
    }

    fn load(&self) -> Option<Arc<PublishedJob>> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// Persistent VM worker threads. Spawned once per connection, they hash
/// continuously and adopt job publications from the [`JobFeed`] inline.
/// Shares are streamed out on a channel, so hashing never stops while the
/// driver submits a solution or fetches the next job.
pub struct VmWorkers {
    feed: Arc<JobFeed>,
    solution_rx: tokio::sync::mpsc::UnboundedReceiver<Solution>,
    // Retained sender so the driver can re-queue shares it must keep while
    // draining superseded ones (drain_superseded).
    solution_tx: tokio::sync::mpsc::UnboundedSender<Solution>,
    handles: Vec<thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    // Idle-parked worker count; see WorkerArgs::idle_parked.
    idle_parked: Arc<AtomicUsize>,
}

impl VmWorkers {
    /// Create the VMs and spawn one worker thread per VM. Call only after
    /// `rx_state.prepare()` reports the seed's dataset ready, so VM creation
    /// needs the dataset present.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        rx_state: &Arc<RandomXState>,
        vm_assignment: &[(u32, Option<usize>)],
        max_vms: usize,
        hash_logging_interval: u64,
        hash_counter: &HashCounter,
        per_vm_counters: &[Arc<AtomicU64>],
        enabled: Arc<AtomicBool>,
        halt: Arc<AtomicBool>,
    ) -> Result<VmWorkers, String> {
        let (vms, scratchpad_fallbacks) = create_vms(rx_state, vm_assignment, max_vms)?;
        if scratchpad_fallbacks > 0 {
            warn!(
                "Scratchpad fallback on {}/{} VMs; hashing continues with reduced speed",
                scratchpad_fallbacks, max_vms
            );
        }
        let feed = Arc::new(JobFeed::new());
        let (solution_tx, solution_rx) = tokio::sync::mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let idle_parked = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(vms.len());
        for (vm_id, vm_state) in vms.into_iter().enumerate() {
            let args = WorkerArgs {
                vm_id,
                max_vms,
                vm: vm_state.vm,
                node: vm_state.node,
                core: vm_state.core,
                rx_state: Arc::clone(rx_state),
                feed: Arc::clone(&feed),
                stop: Arc::clone(&stop),
                halt: Arc::clone(&halt),
                enabled: Arc::clone(&enabled),
                hash_counter: hash_counter.clone(),
                per_vm_counter: Arc::clone(&per_vm_counters[vm_id]),
                solution_tx: solution_tx.clone(),
                hash_logging_interval,
                idle_parked: Arc::clone(&idle_parked),
            };
            handles.push(thread::spawn(move || vm_worker_loop(args)));
        }
        crate::console::info_dim(&format!(
            "LAUNCHED {} VM worker(s); threads persist; jobs hot-swap in-loop",
            max_vms
        ));
        Ok(VmWorkers {
            feed,
            solution_rx,
            solution_tx,
            handles,
            stop,
            idle_parked,
        })
    }

    /// Current count of idle-parked workers. The driver
    /// compares it against `max_vms` to end an all-parked segment
    /// immediately instead of waiting out the hash-freeze timer.
    pub fn idle_parked(&self) -> usize {
        self.idle_parked.load(Ordering::Relaxed)
    }

    /// Publish a job for the workers to adopt. Workers pick it up within
    /// one hash (~a few ms), so hashing continues on the earlier job until then,
    /// which is harmless: stale work only produces shares that the driver
    /// drops at submission time.
    pub fn publish(&self, job: &crate::algo::PreparedJob, cursor: Option<Arc<AtomicU64>>) {
        self.feed.publish(job, cursor);
    }

    /// The share-receiving end for driver-side consumption.
    pub fn solution_rx(&mut self) -> &mut tokio::sync::mpsc::UnboundedReceiver<Solution> {
        &mut self.solution_rx
    }

    /// Drop queued shares that belong to a job the workers do not mine.
    ///
    /// When a new job is published, shares found against the outgoing job
    /// may still sit in the channel; the serial submit loop would send them
    /// seconds AFTER the pool moved on, and low-difficulty work sources
    /// (donation sessions run ~26x the operator difficulty's share rate)
    /// can queue enough of them to produce a burst of "Stale share"
    /// rejections. Shares for the current job are re-queued untouched;
    /// payload shapes without a job id (proxy blobs) are kept as-is; the
    /// proxy path gates its own submissions against template changes.
    /// Returns the number of dropped shares.
    pub fn drain_superseded(&mut self, current_job_id: &str) -> usize {
        let tx = self.solution_tx.clone();
        let rx = &mut self.solution_rx;
        let mut dropped = 0usize;
        while let Ok(sol) = rx.try_recv() {
            let superseded = match &sol.payload {
                crate::algo::SolutionPayload::StratumShare { job_id, .. } => {
                    job_id != current_job_id
                }
                crate::algo::SolutionPayload::BlobHex(_) => false,
            };
            if superseded {
                dropped += 1;
            } else {
                let _ = tx.send(sol);
            }
        }
        dropped
    }
}

impl Drop for VmWorkers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Workers poll `stop` between hashes and wake from sleeps within
        // ~50 ms, so this joins promptly even if a share submission is in
        // flight; hashing threads never block on the channel.
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

struct WorkerArgs {
    vm_id: usize,
    max_vms: usize,
    vm: Arc<Mutex<RandomXVM>>,
    node: u32,
    core: Option<usize>,
    rx_state: Arc<RandomXState>,
    feed: Arc<JobFeed>,
    stop: Arc<AtomicBool>,
    halt: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    hash_counter: HashCounter,
    /// This VM's cumulative hash counter; the monitor thread derives the
    /// per-VM hashrate breakdown from it (display.per_vm_hashrate).
    per_vm_counter: Arc<AtomicU64>,
    solution_tx: tokio::sync::mpsc::UnboundedSender<Solution>,
    hash_logging_interval: u64,
    /// Shared count of workers currently idle-parked (no job, chunk
    /// exhausted, or broken); the driver ends a segment the moment all
    /// workers are parked instead of inferring it from a 10 s hash-total
    /// freeze. API pause (`enabled=false`) deliberately
    /// does not count: the driver must not spin re-fetching templates
    /// while paused.
    idle_parked: Arc<AtomicUsize>,
}

/// Store the pending (nonce, blob) pair for the streaming hash pipeline.
/// `pending_blob` is a persistent buffer reused across iterations: within one
/// job only the nonce field changes between stores, so after the initial full
/// copy each store patches just the nonce bytes instead of cloning the whole
/// template, no malloc/free per hash in the hot loop. A length mismatch (the
/// first store after `pending_blob.clear()` on a job change) triggers the one
/// full copy for that job; `clear()` keeps capacity, so even that is usually
/// realloc-free across jobs of similar size.
fn store_pending(
    pending_nonce: &mut Option<u64>,
    pending_blob: &mut Vec<u8>,
    blob: &[u8],
    nonce_offset: usize,
    nonce_format: crate::algo::NonceFormat,
    nonce: u64,
) {
    if pending_blob.len() != blob.len() {
        // First store for this job (or template size changed): full copy once.
        // resize reuses the existing allocation when capacity suffices.
        pending_blob.resize(blob.len(), 0);
        pending_blob.copy_from_slice(blob);
    } else {
        // Same job: everything except the nonce field is already identical.
        randomxt::write_nonce_fmt(pending_blob, nonce_offset, nonce_format, nonce);
    }
    *pending_nonce = Some(nonce);
}

/// Persistent per-VM worker loop. Never tears the VM down on a job change:
/// it re-adopts the published job (blob copy) inline, and on a seed change
/// re-points its own dataset via `reinit_dataset`: a pointer swap done
/// between hashes, with no other thread involved.
/// Encode a found solution and hand it to the driver; no console I/O on
/// the VM thread, because `stderr_colored` takes nexus's console lock, so
/// a blocked stderr (paused pager, stalled journal pipe) would stall that VM.
/// The driver prints the SOLUTION FOUND line when it receives the share;
/// [`Solution::found_line`] keeps the output identical. One helper for both
/// find sites also fixes the streaming-tail site printing a decimal nonce for
/// the VM thread, and it must render stratum shares.
fn emit_solution(
    solution_tx: &tokio::sync::mpsc::UnboundedSender<Solution>,
    template: Option<&crate::algo::PreparedJob>,
    pending_blob: &[u8],
    hash_buf: &[u8; 32],
    nonce: u64,
    vm_id: usize,
) {
    let job = template.expect("template set when hashing");
    let payload = randomxt::encode_solution_for(job, pending_blob, hash_buf);
    let _ = solution_tx.send(Solution {
        nonce,
        payload,
        height: job.height,
        vm_id,
        difficulty: randomxt::hash_difficulty(hash_buf),
    });
}

fn vm_worker_loop(args: WorkerArgs) {
    let WorkerArgs {
        vm_id,
        max_vms,
        vm,
        node,
        core,
        rx_state,
        feed,
        stop,
        halt,
        enabled,
        hash_counter,
        per_vm_counter,
        solution_tx,
        hash_logging_interval,
        idle_parked,
    } = args;

    // Pin to this VM's core FIRST (best-effort): any page this thread
    // faults from here on (scratchpad, JIT buffer) must land locally on
    // the VM's node.
    if let Some(core) = core {
        match numa::set_thread_affinity(&[core]) {
            Ok(()) => {
                debug!(
                    "[VM {}] pinned to core {} (affinity: {:?})",
                    vm_id,
                    core,
                    numa::get_thread_affinity()
                );
            }
            Err(e) => {
                warn!(
                    "[VM {}] could not pin to core {} ({}): mining unpinned",
                    vm_id, core, e
                );
            }
        }
    }

    // Held for the thread's whole lifetime. Uncontended: this worker is the
    // only locker while mining (the bench path never runs concurrently).
    let mut vm_guard = match vm.lock() {
        Ok(g) => g,
        Err(_) => {
            error!("[VM {}] VM mutex poisoned; worker exiting", vm_id);
            return;
        }
    };

    let mut last_generation: u64 = 0;
    let mut current: Option<Arc<PublishedJob>> = None;
    // Adopted-job state (repopulated on every publication).
    let mut blob: Vec<u8> = Vec::new();
    let mut job_difficulty: u64 = 0;
    let mut nonce_offset: usize = 0;
    let mut nonce_format = crate::algo::NonceFormat::Be64;
    let mut template: Option<Arc<crate::algo::PreparedJob>> = None;
    let mut cursor: Option<Arc<AtomicU64>> = None;
    let mut job_max_is_u32 = false;
    let mut chunk: (u64, u64) = (0, 0);
    let mut static_nonce: u64 = 0;
    let mut my_seed: Option<[u8; 32]> = None;
    // Set when the chunk for the current publication is exhausted (proxy
    // path); park until the next publication instead of spinning.
    let mut chunk_done = false;
    // Set when calculate_hash failed for this VM: it cannot progress until
    // the next publication re-arms it (the same as an earlier
    // errored VM stopped hashing, but without stopping the others).
    let mut broken = false;
    // Idle-park transition tracking: the worker updates the
    // shared counter only when its parked state CHANGES, so the hot loop
    // pays nothing. `enabled=false` (API pause) is deliberately excluded;
    // see WorkerArgs::idle_parked.
    let mut was_idle = false;
    let mut local_hashes: u64 = 0;
    // Portion of local_hashes already flushed to the live-report counter.
    let mut flushed: u64 = 0;
    // Streaming-hash state: `hash_first`/`hash_next`/`hash_last` amortize VM
    // re-init across the nonce range. Upstream semantics: hash_next(input_i)
    // writes the hash of the previous input, so the loop keeps the pending
    // (nonce, blob) and check its hash when the next call lands. The blob is
    // a persistent buffer: within one job only the nonce field changes between
    // stores, so after a single full copy per job each iteration patches just
    // the nonce bytes instead of cloning the whole template (a malloc+free
    // per hash in the hot loop).
    let mut pending_nonce: Option<u64> = None;
    let mut pending_blob: Vec<u8> = Vec::new();
    let mut streaming = false;

    'outer: loop {
        if stop.load(Ordering::Relaxed) || halt.load(Ordering::Relaxed) {
            // Leaving the loop: clear any parked contribution so the
            // counter never leaks a stale +1 past teardown.
            if was_idle {
                idle_parked.fetch_sub(1, Ordering::Relaxed);
            }
            break 'outer;
        }

        let gen_now = feed.generation();
        if gen_now != last_generation {
            let snap = feed.load();
            // Take the generation FROM the snapshot so a publication that
            // lands between the atomic read and the slot read cannot be
            // skipped.
            last_generation = snap.as_ref().map(|p| p.generation).unwrap_or(gen_now);
            match snap {
                Some(pj) => {
                    // Seed change: re-point this VM's dataset inline. The
                    // driver only publishes once the build is ready, so the
                    // replica is normally present already.
                    if my_seed.is_some() && my_seed != Some(pj.job.seed) {
                        match worker_reinit_dataset(
                            vm_id,
                            node,
                            &pj.job.seed,
                            &rx_state,
                            &mut vm_guard,
                        ) {
                            Ok(()) => {
                                my_seed = Some(pj.job.seed);
                            }
                            Err(e) => {
                                error!("[VM {}] dataset reinit failed: {}", vm_id, e);
                                // Park until the next publication; the
                                // driver either retries the build or has
                                // already given up on this seed.
                                broken = true;
                            }
                        }
                    }
                    if !broken {
                        if my_seed.is_none() {
                            my_seed = Some(pj.job.seed);
                        }
                        blob = pj.job.blob_base.clone();
                        // New blob/stream: drop any half-finished streaming state
                        // (also covers the dataset-reinit path above: a re-pointed
                        // VM stream must be re-primed with hash_first).
                        streaming = false;
                        pending_nonce = None;
                        // Invalidate the reusable buffer so the first store of
                        // this job does a full copy; same-length templates from
                        // different jobs would otherwise get only a nonce patch
                        // on stale bytes. clear() keeps capacity, so no realloc.
                        pending_blob.clear();
                        job_difficulty = pj.job.difficulty;
                        nonce_offset = pj.job.nonce_offset;
                        nonce_format = pj.job.nonce_format;
                        job_max_is_u32 = pj.job.max_nonce <= u32::MAX as u64;
                        template = Some(Arc::clone(&pj.job));
                        cursor = pj.cursor.clone();
                        chunk = nonce_chunk(pj.job.min_nonce, pj.job.max_nonce, vm_id, max_vms);
                        static_nonce = chunk.0;
                        chunk_done = false;
                        current = Some(pj);
                    }
                }
                None => {
                    current = None;
                    chunk_done = false;
                }
            }
        }

        // Idle-park transition tracking, evaluated after
        // the adoption block has refreshed `current`/`broken`/`chunk_done`,
        // so the counter reflects this iteration's parked state exactly.
        // Only transitions touch the shared atomic; the hashing hot loop
        // never increments (it stays unparked for the job's lifetime).
        // API pause (`enabled=false`) is excluded on purpose: the driver
        // must not treat a paused fleet as "chunks exhausted".
        {
            let idle_now = current.is_none() || broken || chunk_done;
            if idle_now != was_idle {
                if idle_now {
                    idle_parked.fetch_add(1, Ordering::Relaxed);
                } else {
                    idle_parked.fetch_sub(1, Ordering::Relaxed);
                }
                was_idle = idle_now;
            }
        }

        let Some(_pj) = current.as_ref() else {
            thread::sleep(Duration::from_millis(50));
            continue 'outer;
        };
        if broken || chunk_done || !enabled.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(50));
            continue 'outer;
        }

        // Proxy path: iterate the VM's static chunk per job. Stratum path:
        // pull nonces from the publication's shared cursor (continuous
        // across shares: no window boundaries, no repeated work). Shares
        // are sent and hashing CONTINUES; nothing breaks the loop except
        // a new publication, a pause, chunk exhaustion, or stop.
        //
        // Cursor nonces are taken in batches of NONCE_BATCH: one relaxed
        // fetch_add per batch instead of one RMW per hash. Without this,
        // every VM hammers the same cache line once per hash; on 12+ VMs
        // that RMW serializes across cores (L5). Batches
        // are purely local state, so a batch never spans a publication: the
        // generation check above breaks out of the hot loop before any
        // leftover batch nonces are used.
        // Cursor batching state (L5): local chunk of nonces pulled from the
        // shared cursor, refilled with one relaxed fetch_add per NONCE_BATCH.
        const NONCE_BATCH: u64 = 64;
        let mut batch_nonce: u64 = 0;
        let mut batch_left: usize = 0;

        'hot: loop {
            if stop.load(Ordering::Relaxed) || halt.load(Ordering::Relaxed) {
                break 'outer;
            }
            if feed.generation() != last_generation {
                break 'hot; // adopt the newly published job
            }
            if !enabled.load(Ordering::Relaxed) {
                break 'hot; // API pause; park
            }

            let nonce = match cursor.as_ref() {
                Some(c) => {
                    if batch_left == 0 {
                        // 32-bit pools (auto-detected at connect) clamp the
                        // nonce space to the low u32; the cursor wraps there
                        // (4.29B nonces ≈ 18h at 66 kH/s, longer than any
                        // job's lifetime). A batch never crosses the wrap.
                        let start = c.fetch_add(NONCE_BATCH, Ordering::Relaxed);
                        if job_max_is_u32 {
                            let low = start & 0xFFFF_FFFF;
                            batch_nonce = low;
                            batch_left = NONCE_BATCH.min(u32::MAX as u64 - low + 1) as usize;
                        } else {
                            batch_nonce = start;
                            batch_left = NONCE_BATCH as usize;
                        }
                    }
                    batch_left -= 1;
                    let n = batch_nonce;
                    batch_nonce += 1;
                    n
                }
                None => {
                    if static_nonce >= chunk.1 {
                        chunk_done = true;
                        break 'hot; // this job's chunk is done
                    }
                    let n = static_nonce;
                    static_nonce += 1;
                    n
                }
            };

            randomxt::write_nonce_fmt(&mut blob, nonce_offset, nonce_format, nonce);

            if !streaming {
                // First hash of this run: prime the stream. This input's
                // hash arrives via hash_next/hash_last.
                match vm_guard.hash_first(&blob) {
                    Ok(()) => {
                        streaming = true;
                        store_pending(
                            &mut pending_nonce,
                            &mut pending_blob,
                            &blob,
                            nonce_offset,
                            nonce_format,
                            nonce,
                        );
                    }
                    Err(e) => {
                        error!(
                            "[VM {}] hash_first failed at nonce {}; VM idling: {}",
                            vm_id, nonce, e
                        );
                        broken = true;
                        break 'hot;
                    }
                }
                continue 'hot;
            }

            // ── Streaming hot loop: hash_next per nonce ──
            // Upstream semantics: hash_next(input_i) writes the hash of the
            // PREVIOUS input, so the checked nonce/blob is the pending one.
            let mut hash_buf = [0u8; 32];
            match vm_guard.hash_next(&blob, &mut hash_buf) {
                Ok(()) => {
                    let Some(p_nonce) = pending_nonce else {
                        error!("[VM {}] streaming state lost; VM idling", vm_id);
                        broken = true;
                        break 'hot;
                    };
                    local_hashes += 1;
                    // Flush the live-report counter every 256 hashes;
                    // one contended atomic per ~256 RandomX hashes is
                    // noise in the hot loop.
                    if local_hashes & 0xff == 0 {
                        let delta = local_hashes - flushed;
                        hash_counter.add(delta);
                        per_vm_counter.fetch_add(delta, Ordering::Relaxed);
                        flushed = local_hashes;
                    }

                    if randomxt::hash_difficulty_is_target(&hash_buf, job_difficulty) {
                        // Stream the share out and keep hashing; the earlier
                        // code stopped every VM here; the driver now submits
                        // concurrently and publishes the next job when it
                        // arrives. The SOLUTION FOUND line is printed by the
                        // driver prints it on receipt.
                        emit_solution(
                            &solution_tx,
                            template.as_deref(),
                            &pending_blob,
                            &hash_buf,
                            p_nonce,
                            vm_id,
                        );
                    }

                    if hash_logging_interval > 0
                        && local_hashes.is_multiple_of(hash_logging_interval)
                    {
                        debug!("[VM {}] Hashed {} times", vm_id, local_hashes);
                    }

                    store_pending(
                        &mut pending_nonce,
                        &mut pending_blob,
                        &blob,
                        nonce_offset,
                        nonce_format,
                        nonce,
                    );
                }
                Err(e) => {
                    error!(
                        "[VM {}] hash_next failed at nonce {}; VM idling: {}",
                        vm_id, nonce, e
                    );
                    broken = true;
                    break 'hot;
                }
            }
        }

        // Streaming tail: the last pending nonce's hash hasn't been checked
        // yet. hash_last finalizes the stream and returns it.
        if streaming {
            streaming = false;
            if let Some(p_nonce) = pending_nonce {
                let mut hash_buf = [0u8; 32];
                match vm_guard.hash_last(&mut hash_buf) {
                    Ok(()) => {
                        local_hashes += 1;
                        if randomxt::hash_difficulty_is_target(&hash_buf, job_difficulty) {
                            emit_solution(
                                &solution_tx,
                                template.as_deref(),
                                &pending_blob,
                                &hash_buf,
                                p_nonce,
                                vm_id,
                            );
                        }
                    }
                    Err(e) => {
                        error!("[VM {}] hash_last failed; VM idling: {}", vm_id, e);
                        broken = true;
                    }
                }
            }
        }
    }
    // Final flush covers the sub-256-hash tail (and short jobs).
    let delta = local_hashes - flushed;
    hash_counter.add(delta);
    per_vm_counter.fetch_add(delta, Ordering::Relaxed);
}

/// Re-point one VM's dataset at the replica for `seed`. The loader refills
/// replica buffers in place, so this is a pointer swap between hashes;
/// the whole point of persistent workers: no stop/join/respawn, no
/// `Arc::get_mut` gymnastics. Call only when the driver has confirmed the
/// seed's build is `Ready`.
fn worker_reinit_dataset(
    vm_id: usize,
    node: u32,
    seed: &[u8; 32],
    rx_state: &Arc<RandomXState>,
    vm: &mut RandomXVM,
) -> Result<(), String> {
    let tag = hex::encode(&seed[..8]);
    if rx_state.is_light() {
        // Light mode: same idea, one cache for the machine; no per-node
        // replica to look up.
        let cache = rx_state
            .cache()
            .ok_or_else(|| "no light-mode cache ready".to_string())?;
        vm.reinit_cache(cache)
            .map_err(|e| format!("reinit_cache: {}", e))?;
        debug!(
            "[VM {}] light-mode cache reinitialized for seed {}..",
            vm_id, tag
        );
        return Ok(());
    }
    let dataset = rx_state
        .dataset_for_node(node)
        .ok_or_else(|| "no dataset replica ready for this node".to_string())?;
    vm.reinit_dataset(dataset)
        .map_err(|e| format!("reinit_dataset: {}", e))?;
    debug!(
        "[VM {}] dataset reinitialized in place for seed {}..",
        vm_id, tag
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_nonce_stamp_varies_input_like_live_mining() {
        // The bench hot loop must hash a varying blob: a fixed all-zero blob
        // makes the RandomX program (derived from the input) identical every
        // call, so caches and the predictor stay warm in a way live mining
        // never is, inflating --bench-sweep's rate vs live mining.
        let mut blob = vec![0u8; 76];
        stamp_bench_nonce(&mut blob, 0);
        assert_eq!(blob, vec![0u8; 76], "nonce 0 is the zero blob's state");
        stamp_bench_nonce(&mut blob, 1);
        assert_ne!(blob[35..43], [0u8; 8]);
        assert_eq!(&blob[35..43], &1u64.to_be_bytes(), "BE u64 at 35..43");
        // Only the nonce window changes; the blob length and the rest stay.
        assert_eq!(blob.len(), 76);
        assert!(blob[..35].iter().all(|&b| b == 0));
        assert!(blob[43..].iter().all(|&b| b == 0));
    }

    #[test]
    fn store_pending_keeps_nonce_field_consistent_with_hash_input() {
        // The same-job path of store_pending must use the layout's own nonce
        // width. For a Monero job (4-byte nonce at 39..43, u32 nonce space),
        // writing the winning u32 as a BE64 at 39..47 zeroes bytes 39..43 (the
        // high half of the BE u64), so the share's nonce reads back as
        // 00000000 and the pool rejects it, while the hash had been computed
        // over a blob stamped with the 4-byte field. The same-job store must
        // match the hash input byte-for-byte.
        for format in [
            crate::algo::NonceFormat::Be64,
            crate::algo::NonceFormat::Be32,
        ] {
            let nonce_offset = match format {
                crate::algo::NonceFormat::Be64 => 35,
                crate::algo::NonceFormat::Be32 => 39,
            };
            // Real flow: pending starts EMPTY (cleared on job adoption), so
            // the first store takes the full-copy path; the second store
            // with the same length exercises the same-job patch path. The
            // hot loop stamps `blob` with the nonce BEFORE hashing/calling
            // store_pending, so mirror that here.
            let mut pending_blob: Vec<u8> = Vec::new();
            let mut pending_nonce: Option<u64> = None;

            let blob = vec![0xAAu8; 76];
            let nonce = 0x0102_0304u64; // u32-sized, Monero-style
            let mut stamped = blob.clone();
            randomxt::write_nonce_fmt(&mut stamped, nonce_offset, format, nonce);
            store_pending(
                &mut pending_nonce,
                &mut pending_blob,
                &stamped,
                nonce_offset,
                format,
                nonce,
            );
            assert_eq!(pending_nonce, Some(nonce));
            assert_eq!(
                pending_blob, stamped,
                "full-copy store must match the hash input for {format:?}"
            );

            // Same-job store with a new nonce: only the nonce field may
            // change relative to the stored blob.
            let nonce2 = 0x0A0B_0C0Du64;
            let mut stamped2 = blob.clone();
            randomxt::write_nonce_fmt(&mut stamped2, nonce_offset, format, nonce2);
            store_pending(
                &mut pending_nonce,
                &mut pending_blob,
                &stamped2,
                nonce_offset,
                format,
                nonce2,
            );
            assert_eq!(pending_nonce, Some(nonce2));
            assert_eq!(
                pending_blob, stamped2,
                "same-job store must match the hash input for {format:?}"
            );
            // The share's nonce field must not read back as zero.
            let field_len = match format {
                crate::algo::NonceFormat::Be64 => 8,
                crate::algo::NonceFormat::Be32 => 4,
            };
            let field = &pending_blob[nonce_offset..nonce_offset + field_len];
            assert!(
                field.iter().any(|&b| b != 0),
                "nonce field must not read back as zero for {format:?}"
            );
        }
    }

    #[test]
    fn cursor_seed_is_in_space_and_varies() {
        // 64-bit space: full entropy is usable.
        let e = instance_entropy();
        assert_eq!(cursor_seed(u64::MAX, e), e);
        // 32-bit space: seed must land inside [0, u32::MAX].
        for _ in 0..64 {
            let s = cursor_seed(u32::MAX as u64, instance_entropy());
            assert!(s <= u32::MAX as u64);
        }
        // Arbitrary (non-power-of-two) ranges also stay in range.
        for _ in 0..64 {
            let s = cursor_seed(10_000, instance_entropy());
            assert!(s <= 10_000);
        }
        // Entropy is not constant: two draws differ and are not all-zero.
        let a = instance_entropy();
        let b = instance_entropy();
        assert_ne!(a, 0);
        assert_ne!(a, b, "entropy draws must differ");
    }

    #[test]
    fn vm_assignment_splits_proportionally_by_cores() {
        let nodes = vec![
            NodeTopology {
                id: 0,
                cpus: (0..96).collect(),
            },
            NodeTopology {
                id: 1,
                cpus: (96..192).collect(),
            },
        ];
        // Equal core counts: a 50/50 split of 192 VMs, one VM per core.
        let a = assign_vms_to_nodes(192, &nodes);
        assert_eq!(a.len(), 192);
        let node0: Vec<usize> = a
            .iter()
            .filter_map(|(n, c)| if *n == 0 { *c } else { None })
            .collect();
        let node1: Vec<usize> = a
            .iter()
            .filter_map(|(n, c)| if *n == 1 { *c } else { None })
            .collect();
        // Set equality (not sequence): on hosts where these CPU indices exist
        // in sysfs, L3-slice interleaving reorders the assignment; coverage
        // and split are what matter, not order.
        assert_eq!(node0.len(), 96);
        assert_eq!(node1.len(), 96);
        let want0: std::collections::HashSet<usize> = (0..96).collect();
        let want1: std::collections::HashSet<usize> = (96..192).collect();
        assert_eq!(
            node0
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            want0
        );
        assert_eq!(
            node1
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>(),
            want1
        );
    }

    #[test]
    fn vm_assignment_unbalanced_topology() {
        let nodes = vec![
            NodeTopology {
                id: 0,
                cpus: (0..10).collect(),
            },
            NodeTopology {
                id: 1,
                cpus: (10..30).collect(),
            },
        ];
        // 10:20 cores → 10 / 20 of the 30 VMs.
        let a = assign_vms_to_nodes(30, &nodes);
        assert_eq!(a.len(), 30);
        assert_eq!(a.iter().filter(|(n, _)| *n == 0).count(), 10);
        assert_eq!(a.iter().filter(|(n, _)| *n == 1).count(), 20);
    }

    #[test]
    fn vm_assignment_sum_always_matches_max_vms() {
        let nodes = vec![
            NodeTopology {
                id: 0,
                cpus: (0..7).collect(),
            },
            NodeTopology {
                id: 1,
                cpus: (7..11).collect(),
            },
        ];
        // 7:4 cores is awkward for many VM counts; the split must still sum
        // to exactly max_vms.
        for vms in 1..=40 {
            let a = assign_vms_to_nodes(vms, &nodes);
            assert_eq!(a.len(), vms);
            let sum: usize = a.iter().filter(|(n, _)| *n == 0).count()
                + a.iter().filter(|(n, _)| *n == 1).count();
            assert_eq!(sum, vms);
        }
    }

    #[test]
    fn vm_assignment_wraps_cores_when_more_vms_than_cores() {
        let nodes = vec![NodeTopology {
            id: 0,
            cpus: vec![3, 7],
        }];
        // 5 VMs on 2 cores: each core gets a VM, the extras wrap around.
        let a = assign_vms_to_nodes(5, &nodes);
        assert_eq!(a.len(), 5);
        let cores: Vec<usize> = a.iter().filter_map(|(_, c)| *c).collect();
        assert_eq!(cores, vec![3, 7, 3, 7, 3]);
    }

    #[test]
    fn assign_with_lists_splits_proportionally_and_roundrobins() {
        // Pure core of the assignment: synthetic lists, no sysfs involved.
        // 6 VMs over node0=[0,1,2,3] + node1=[8,9] → 4:2 split.
        let n0 = [0usize, 1, 2, 3];
        let n1 = [8usize, 9];
        let lists = [(0u32, &n0[..]), (1u32, &n1[..])];
        let a = assign_with_lists(6, &lists);
        assert_eq!(
            a.iter().filter(|(n, _)| *n == 0).count(),
            4,
            "4/6 of the VMs to node 0"
        );
        assert_eq!(
            a.iter().filter(|(n, _)| *n == 1).count(),
            2,
            "2/6 of the VMs to node 1"
        );
        // Round-robin within a node: node 0's four VMs sit on 0,1,2,3.
        let node0_cores: Vec<usize> = a
            .iter()
            .filter(|(n, _)| *n == 0)
            .filter_map(|(_, c)| *c)
            .collect();
        assert_eq!(node0_cores, vec![0, 1, 2, 3]);
        // VMs are grouped by node.
        let node_ids: Vec<u32> = a.iter().map(|(n, _)| *n).collect();
        assert_eq!(node_ids, vec![0, 0, 0, 0, 1, 1]);
    }

    #[test]
    fn assign_with_lists_oversubscribes_with_wraparound() {
        // More VMs than cores: round-robin wrap, deterministic order.
        let n0 = [5usize, 9];
        let lists = [(0u32, &n0[..])];
        let a = assign_with_lists(5, &lists);
        let cores: Vec<usize> = a.iter().filter_map(|(_, c)| *c).collect();
        assert_eq!(cores, vec![5, 9, 5, 9, 5]);
    }

    #[test]
    fn vm_assignment_empty_topology_degrades_to_unpinned() {
        // Non-Linux / unknown topology: the single-node behavior.
        assert_eq!(assign_vms_to_nodes(4, &[]), vec![(0, None); 4]);
        // A node with an unreadable cpulist: still assigned, but unpinned.
        let nodes = vec![NodeTopology {
            id: 0,
            cpus: Vec::new(),
        }];
        assert_eq!(assign_vms_to_nodes(3, &nodes), vec![(0, None); 3]);
    }

    /// Chunks must tile the INCLUSIVE range [min_nonce, max_nonce] with no gaps
    /// and no duplicates: each chunk starts where the previous one ended, and
    /// the last chunk's half-open end is exactly max_nonce + 1 (so max_nonce is
    /// included).
    #[test]
    fn nonce_chunks_tile_the_range_without_gaps_or_overlaps() {
        let ranges = [(0u64, 100u64), (10, 1000), (100, 10_000), (5, 8), (42, 42)];
        for max_vms in 1..=8usize {
            for &(min_nonce, max_nonce) in &ranges {
                let mut prev_end = min_nonce;
                for vm_id in 0..max_vms {
                    let (start, end) = nonce_chunk(min_nonce, max_nonce, vm_id, max_vms);
                    assert!(
                        start <= end,
                        "chunk for VM {vm_id} is inverted ({start}..{end})"
                    );
                    assert_eq!(
                        start, prev_end,
                        "gap or overlap before VM {vm_id} (max_vms={max_vms}, range=[{min_nonce}, {max_nonce}])"
                    );
                    prev_end = end;
                }
                assert_eq!(
                    prev_end, max_nonce + 1,
                    "last chunk must end at max_nonce + 1 so max_nonce is included (max_vms={max_vms}, range=[{min_nonce}, {max_nonce}])"
                );
            }
        }
    }

    /// The live-report counter must aggregate concurrent flushes exactly,
    /// lost or double-counted hashes would skew the reported rate.
    #[test]
    fn hash_counter_sums_concurrent_adds_exactly() {
        let counter = HashCounter::new();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let c = counter.clone();
                thread::spawn(move || {
                    for _ in 0..10_000u64 {
                        c.add(3);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(counter.total(), 8 * 10_000 * 3);
    }

    #[test]
    fn window_rate_needs_an_elapsed_window_and_anchors_on_the_boundary() {
        let now = Instant::now();
        // A miner up for 120s ticks every 10s: samples at ages 120..0
        // (fixture shows three of them).
        let started = now - Duration::from_secs(120);
        let samples: VecDeque<(Instant, u64)> = vec![
            (now - Duration::from_secs(100), 500),
            (now - Duration::from_secs(40), 1_000),
            (now - Duration::from_secs(10), 5_000),
        ]
        .into();
        // 90s window: newest sample at/before the boundary (age 100) anchors:
        // (6000-500)/100 = 55.
        assert_eq!(window_rate(&samples, started, now, 6_000, 90), Some(55.0));
        // Boundary exactly on a sample: (6000-5000)/10 = 100.
        assert_eq!(window_rate(&samples, started, now, 6_000, 10), Some(100.0));
        // Window wider than the miner's uptime: Soon even though samples
        // exist; no ramp-up average masquerading as the window rate.
        assert_eq!(window_rate(&samples, started, now, 6_000, 300), None);
        // Samples that don't reach the boundary (sampling began late) are
        // also Soon rather than a short-span fake rate.
        let late: VecDeque<(Instant, u64)> = vec![
            (now - Duration::from_secs(40), 1_000),
            (now - Duration::from_secs(10), 5_000),
        ]
        .into();
        assert_eq!(window_rate(&late, started, now, 6_000, 90), None);
        // Fresh start (first tick): everything is Soon.
        assert_eq!(window_rate(&samples, now, now, 6_000, 60), None);
        // Elapsed window but no samples at all: Soon, not a division.
        assert_eq!(window_rate(&VecDeque::new(), started, now, 6_000, 60), None);
    }

    #[test]
    fn ema_is_none_until_the_first_job_completes() {
        let tracker = JobRateTracker::new();
        assert_eq!(tracker.current(), None);
        tracker.record(100.0);
        assert_eq!(tracker.current(), Some(100.0));
        tracker.record(200.0);
        assert_eq!(tracker.current(), Some(0.3 * 200.0 + 0.7 * 100.0));
        // A legitimate 0 H/s reading still counts as data, and a 0.0
        // sentinel re-seeded forever and masked every later job.
        let fresh = JobRateTracker::new();
        fresh.record(0.0);
        assert_eq!(fresh.current(), Some(0.0));
        fresh.record(50.0);
        assert_eq!(fresh.current(), Some(15.0));
    }

    #[test]
    fn window_entries_parse_and_sort_narrowest_first() {
        // Mixed formats, entered out of order: parser + sort + dedup.
        let entries = vec![
            "2h".to_string(),
            "90".to_string(),
            "1h".to_string(),
            "45s".to_string(),
            "1d".to_string(),
        ];
        let (windows, bad) = build_report_windows(&entries);
        assert!(bad.is_empty(), "bad: {bad:?}");
        let secs: Vec<u64> = windows.iter().map(|&(s, _)| s).collect();
        assert_eq!(secs, vec![45, 90, 3600, 7200, 86_400]);
        let labels: Vec<String> = windows.iter().map(|(_, l)| l.clone()).collect();
        assert_eq!(labels, vec!["45s", "90s", "1h", "2h", "1d"]);
    }

    #[test]
    fn invalid_window_entries_are_reported_and_skipped() {
        let entries = vec![
            "5m".to_string(),
            "bogus".to_string(),
            "0".to_string(),
            "5x".to_string(),
            "".to_string(),
        ];
        let (windows, bad) = build_report_windows(&entries);
        // Only the valid 5m survives.
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0], (300, "5m".to_string()));
        assert_eq!(bad, vec!["bogus", "0 (zero; must be > 0)", "5x", ""]);
    }

    #[test]
    fn no_valid_windows_falls_back_to_defaults() {
        let entries = vec!["garbage".to_string(), "xyz".to_string()];
        let (windows, bad) = build_report_windows(&entries);
        assert_eq!(bad.len(), 2);
        assert_eq!(windows.len(), 4);
        assert_eq!(widest_window(&windows), 3600);
        assert_eq!(windows[0].0, 30);
    }

    #[test]
    fn parse_window_secs_formats() {
        assert_eq!(crate::config::parse_window_secs("90"), Some(90));
        assert_eq!(crate::config::parse_window_secs("90s"), Some(90));
        assert_eq!(crate::config::parse_window_secs("5m"), Some(300));
        assert_eq!(crate::config::parse_window_secs("2h"), Some(7200));
        assert_eq!(crate::config::parse_window_secs("1d"), Some(86_400));
        assert_eq!(crate::config::parse_window_secs(" 5m "), Some(300));
        // Overflow must not wrap into a silently huge window.
        assert_eq!(
            crate::config::parse_window_secs("99999999999999999999d"),
            None
        );
        assert_eq!(crate::config::parse_window_secs("m"), None);
        assert_eq!(crate::config::parse_window_secs(""), None);
        assert_eq!(crate::config::parse_window_secs("5x"), None);
    }

    #[test]
    fn prune_samples_keeps_only_the_widest_windows_history() {
        let now = Instant::now();
        let mut samples: VecDeque<(Instant, u64)> = vec![
            (now - Duration::from_secs(7200), 1),
            (now - Duration::from_secs(3700), 2),
            (now - Duration::from_secs(3000), 3),
            (now, 4),
        ]
        .into();
        prune_samples(&mut samples, now, 10, 3600);
        // keep = 3600 + one tick = 3610: both the 7200s and 3700s samples
        // exceed it and go.
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].1, 3);
        assert_eq!(samples[1].1, 4);

        // A sample inside the margin survives as the boundary anchor even
        // though it is past the window itself.
        let mut marginal: VecDeque<(Instant, u64)> = vec![
            (now - Duration::from_secs(7200), 1),
            (now - Duration::from_secs(3605), 2),
            (now, 3),
        ]
        .into();
        prune_samples(&mut marginal, now, 10, 3600);
        assert_eq!(marginal.len(), 2);
        assert_eq!(marginal[0].1, 2);

        // Past the margin even the boundary anchor goes.
        let mut stale: VecDeque<(Instant, u64)> = vec![
            (now - Duration::from_secs(7200), 1),
            (now - Duration::from_secs(3700), 2),
            (now, 3),
        ]
        .into();
        prune_samples(&mut stale, now, 10, 3600);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].1, 3);

        // One sample is always kept regardless of age.
        let mut lone: VecDeque<(Instant, u64)> = vec![(now - Duration::from_secs(9999), 7)].into();
        prune_samples(&mut lone, now, 10, 3600);
        assert_eq!(lone.len(), 1);
    }

    /// The JobFeed publication protocol: every publish bumps a monotonic
    /// generation, snapshots always carry their own generation (so a
    /// publication landing between a worker's atomic read and slot read
    /// cannot be skipped), and a clear() parks workers.
    #[test]
    fn job_feed_publications_are_monotonic_and_snapshot_consistent() {
        let feed = JobFeed::new();
        assert_eq!(feed.generation(), 0);
        assert!(feed.load().is_none());

        let job = |id: &str| crate::algo::PreparedJob {
            job_id: id.to_string(),
            blob_base: Vec::new(),
            nonce_offset: 0,
            min_nonce: 0,
            max_nonce: 0,
            difficulty: 1,
            seed: [0u8; 32],
            height: 0,
            nonce_format: crate::algo::NonceFormat::Be64,
        };

        feed.publish(&job("a"), None);
        let first = feed.load().expect("first publication");
        assert_eq!(first.generation, 1);
        assert_eq!(first.job.job_id, "a");

        feed.publish(&job("b"), None);
        let second = feed.load().expect("second publication");
        assert_eq!(second.generation, 2, "generation strictly increases");
        assert_eq!(second.job.job_id, "b");
        assert_eq!(feed.generation(), 2);

        // A snapshot's generation always matches a slot read at-or-after
        // the atomic read; the adopt loop keys on this.
        assert!(second.generation >= first.generation);
    }

    /// A panic while holding the job slot must not take the miner down
    /// through the panic hook: workers recover from the poisoned lock and
    /// keep adopting publications.
    #[test]
    fn job_feed_recovers_from_a_poisoned_slot() {
        let feed = JobFeed::new();

        // Poison the slot: hold it on a thread that panics. Joining swallows
        // the child's panic (an unjoined scoped child would re-panic at scope
        // exit) and proves the lock was actually poisoned.
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                let _guard = feed.slot.lock().unwrap_or_else(|p| p.into_inner());
                panic!("poison the job slot");
            });
            assert!(
                h.join().is_err(),
                "child must have panicked to poison the lock"
            );
        });

        // load() and publish() must recover instead of aborting.
        assert!(feed.load().is_none(), "recovered lock still holds no job");
        let job = crate::algo::PreparedJob {
            job_id: "after-poison".to_string(),
            blob_base: Vec::new(),
            nonce_offset: 0,
            min_nonce: 0,
            max_nonce: 0,
            difficulty: 1,
            seed: [0u8; 32],
            height: 0,
            nonce_format: crate::algo::NonceFormat::Be64,
        };
        feed.publish(&job, None);
        let loaded = feed.load().expect("publication after poisoning");
        assert_eq!(loaded.job.job_id, "after-poison");
    }

    #[test]
    fn solution_found_line_is_payload_aware() {
        // The driver prints this line on receipt. Stratum
        // shares must render their hex nonce (the streaming-tail site
        // printed the decimal nonce for them); proxy blobs keep the decimal
        // nonce plus height.
        let share = Solution {
            nonce: 12345,
            payload: crate::algo::SolutionPayload::StratumShare {
                job_id: "abc".to_string(),
                nonce_hex: "0000000000003039".to_string(),
                result_hex: "deadbeef".to_string(),
            },
            height: 0,
            vm_id: 7,
            difficulty: 42,
        };
        assert_eq!(
            share.found_line(),
            "SOLUTION FOUND! VM=7 nonce=0000000000003039 diff=42"
        );

        let blob = Solution {
            nonce: 12345,
            payload: crate::algo::SolutionPayload::BlobHex("aa".to_string()),
            height: 940635,
            vm_id: 7,
            difficulty: 42,
        };
        assert_eq!(
            blob.found_line(),
            "SOLUTION FOUND! VM=7 nonce=12345 diff=42 height=940635"
        );
    }
}
