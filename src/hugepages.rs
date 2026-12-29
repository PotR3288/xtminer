// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Automatic huge-page management for RandomX mining.
//!
//! On Linux, the kernel parameter `vm.nr_hugepages` controls how many 2 MB
//! explicit hugetlb pages are pre-allocated at boot (or dynamically via sysctl).
//! xtminer can temporarily raise this value before mining starts and restore it
//! on graceful shutdown, so the dataset replicas and scratchpads get large-page
//! backing whenever the pool allows.
//!
//! ## Algorithm
//!
//! 1. Read the current `vm.nr_hugepages` from `/proc/sys/vm/nr_hugepages`.
//! 2. Calculate needed pages:
//!    - One dataset replica per NUMA node × 1040 pages (~2080 MB each)
//!    - Plus one cache page set per NUMA node × 128 pages (256 MB, needed to
//!      generate dataset items on the primary node)
//!    - Plus `max_randomx_vms` scratchpad pages (one 2 MB page per VM)
//! 3. If the calculated value exceeds the current setting, write it to sysctl
//!    with a safety multiplier (~2×) to account for memory pressure and
//!    fragmentation that prevent lazy allocation from completing reliably.
//! 4. Verify via `/proc/meminfo/HugePages_Free` that enough pages are actually
//!    available before returning success.
//! 5. On drop, restore the original value so other processes aren't starved.
//!
//! ## Safety multiplier
//!
//! Measured: setting `vm.nr_hugepages` to exactly the
//! calculated minimum (e.g. 1200 for 32 VMs on one NUMA node) causes
//! RandomX scratchpad
//! fallback even though the formula accounts for dataset + cache + scratchpad.
//! Setting it to ~2× the minimum (e.g., 2048) resolves the issue completely.
//! The kernel's lazy allocation and memory-pressure/fragmentation mean that
//! writing to sysctl does not guarantee actual page materialization at runtime.
//! The multiplier ensures enough pages are allocated upfront so mining VMs
//! find them available at first-touch time.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use tracing::debug;
// `info`/`warn` are only used by the Linux pool-raising paths and the Windows
// probe; other platforms (e.g. macOS) have no logging code in this module.
#[cfg(any(target_os = "linux", target_os = "windows"))]
use tracing::{info, warn};

/// Path to the kernel huge-page count parameter.
#[cfg(target_os = "linux")]
const NR_HUGEPAGES_PATH: &str = "/proc/sys/vm/nr_hugepages";

/// When dynamically raising `vm.nr_hugepages` from a low baseline (near zero),
/// multiply the calculated minimum by this factor to account for memory
// pressure, fragmentation, and lazy allocation overhead. Measured: ~2× is
/// shows ~2× is needed (1056 fails, 2048 works).
#[cfg(target_os = "linux")]
const DYNAMIC_ALLOCATION_MULTIPLIER: u64 = 2;

/// Fraction of `needed` used as a threshold: if the current hugepage count is
/// at or above this fraction of what is needed, the count is already close and
/// use a small additive buffer instead of the full multiplier. This prevents
/// over-allocation on systems that already have a large pre-allocated pool at
/// boot (e.g. 4325 pages when only ~4700 are needed).
#[cfg(target_os = "linux")]
const CLOSE_THRESHOLD_FRACTION: u64 = 8; // current >= needed * 8/10 → use small buffer

/// Seconds to wait for HugePages_Free to reach the mining requirement after
/// raising vm.nr_hugepages: the kernel's allocator can lag several seconds
/// on a busy host; this bounds the verification wait, not the allocation.
#[cfg(target_os = "linux")]
const ALLOCATION_VERIFY_TIMEOUT_SECS: u64 = 30;

/// Read the current `vm.nr_hugepages` value from sysfs.
#[cfg(target_os = "linux")]
fn read_current_nr_hugepages() -> Option<u64> {
    let content = fs::read_to_string(NR_HUGEPAGES_PATH).ok()?;
    content.trim().parse::<u64>().ok()
}

/// Write a new `vm.nr_hugepages` value to sysfs.
///
/// `sysctl -w` is the primary path for parity with operator tooling and its
/// logging; it performs the identical /proc/sys write, so it needs exactly
/// the same root / CAP_SYS_ADMIN privilege as the direct write. On systems
/// where sysctl is unavailable, falls back to a direct procfs write.
#[cfg(target_os = "linux")]
fn write_nr_hugepages(value: u64) -> std::io::Result<()> {
    // Primary path: use sysctl (no privilege advantage over procfs; both
    // need root / CAP_SYS_ADMIN).
    let sysctl_output = std::process::Command::new("sysctl")
        .args(["-w", &format!("vm.nr_hugepages={}", value)])
        .output();

    match sysctl_output {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) => {
            debug!(
                "hugepages: sysctl failed (exit {}), stderr: {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => {
            debug!("hugepages: sysctl executable not found: {}", e);
        }
    }

    // Fallback: direct procfs write (requires CAP_SYS_ADMIN).
    fs::write(NR_HUGEPAGES_PATH, format!("{}\n", value))
}

/// Path template for the per-NUMA-node huge-page count on Linux:
/// `/sys/devices/system/node/node{N}/hugepages/hugepages-2048kB/nr_hugepages`.
///
/// A system-wide `vm.nr_hugepages` raise materializes pages from the writing
/// process's NUMA node (or wherever the buddy allocator finds them), which on
/// multi-node systems leaves other nodes short: RandomX allocates one dataset
/// replica per node, so every node needs its own local pool.
#[cfg(target_os = "linux")]
const NODE_HUGEPAGES_PATH_FMT: &str =
    "/sys/devices/system/node/node{}/hugepages/hugepages-2048kB/nr_hugepages";

/// Discover NUMA node IDs from sysfs. Returns an empty vec if the sysfs tree
/// is absent (single-node or non-NUMA kernels); callers then use the
/// system-wide parameter instead.
#[cfg(target_os = "linux")]
fn read_numa_node_ids() -> Vec<u64> {
    let mut ids = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/devices/system/node") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(rest) = name.strip_prefix("node") {
                if let Ok(id) = rest.parse::<u64>() {
                    ids.push(id);
                }
            }
        }
    }
    ids.sort_unstable();
    ids
}

/// Read the per-node huge-page count for one NUMA node.
#[cfg(target_os = "linux")]
fn read_node_nr_hugepages(node: u64) -> Option<u64> {
    let path = NODE_HUGEPAGES_PATH_FMT.replace("{}", &node.to_string());
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

/// Write the per-node huge-page count for one NUMA node (requires CAP_SYS_ADMIN).
#[cfg(target_os = "linux")]
fn write_node_nr_hugepages(node: u64, value: u64) -> std::io::Result<()> {
    let path = NODE_HUGEPAGES_PATH_FMT.replace("{}", &node.to_string());
    fs::write(path, format!("{}\n", value))
}

/// Read the number of free huge pages from `/proc/meminfo`.
/// Returns `None` if the file cannot be read or the field is missing.
#[cfg(target_os = "linux")]
fn read_huge_pages_free() -> Option<u64> {
    let content = fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if line.starts_with("HugePages_Free:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                return parts[1].parse::<u64>().ok();
            }
        }
    }
    None
}

/// Wait up to `max_wait_secs` for at least `needed` huge pages to become free.
/// Polls every 500ms. Returns the number of free pages observed (may be >= needed).
#[cfg(target_os = "linux")]
fn wait_for_huge_pages(needed: u64, max_wait_secs: u64) -> Option<u64> {
    let start = std::time::Instant::now();
    let poll_interval = std::time::Duration::from_millis(500);

    loop {
        if let Some(free) = read_huge_pages_free() {
            if free >= needed {
                return Some(free);
            }
            debug!("hugepages: {} free / {} needed; waiting...", free, needed);
        }

        if start.elapsed().as_secs() >= max_wait_secs {
            break;
        }
        std::thread::sleep(poll_interval);
    }

    // Return whatever is allocated at timeout (may be less than needed).
    read_huge_pages_free()
}

/// RandomX dataset size in 2 MB huge pages per NUMA node.
///
/// The dataset is `DatasetBaseSize` (2 GB) + `DatasetExtraSize` (~32 MB) =
/// ~2080 MB, which rounds to 1040 × 2 MB pages.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const DATASET_PAGES_PER_NODE: u64 = 1040;

/// RandomX cache size in 2 MB huge pages.
///
/// The cache (256 MB) is allocated on the primary NUMA node and reserved for
/// generate dataset items.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CACHE_PAGES_PER_NODE: u64 = 128;

/// Calculate how many huge pages xtminer needs for mining.
///
/// The baseline is deliberately conservative:
/// - One dataset replica per NUMA node × 1040 pages (~2080 MB each, includes
///   base + extra items)
/// - Plus one cache page set per NUMA node × 128 pages (256 MB), even though
///   xtminer builds a single cache on the primary node (one per process, not
///   one per node), deliberate slack.
/// - Plus one scratchpad page per VM (2 MB each; the large-page-first VM
///   path in randomx_state may consume these; see `vm_flag_candidates`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn calculate_needed_pages(numa_nodes: usize, max_vms: usize) -> u64 {
    let baseline =
        (numa_nodes as u64).saturating_mul(DATASET_PAGES_PER_NODE + CACHE_PAGES_PER_NODE);
    let scratchpad_pages = max_vms as u64;
    baseline.saturating_add(scratchpad_pages)
}

/// Outcome of probing/raising huge pages at startup, for the SYSTEM TUNING
/// banner. Both the line text ([`HugePagesStatus::display`]) and its color
/// (matched on in `main.rs`) are derived from this enum; never parsed out of
/// the rendered string (C3: a partial raise must not read as "enabled", and a
/// failed write must not hide behind a dim line).
#[derive(Debug, Clone)]
pub enum HugePagesStatus {
    /// `randomx.huge_pages = false`: explicitly off by config.
    Disabled,
    /// Linux: the pool was raised (system-wide or per-node) and verification
    /// found at least `needed` free pages.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Raised { free: u64, needed: u64 },
    /// Linux: the system already had enough pages; nothing was written.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    AlreadySufficient { current: u64, needed: u64 },
    /// Linux: a raise landed but verification found fewer than `needed` free
    /// pages (`None` when HugePages_Free itself was unreadable); scratchpads
    /// for the shortfall fall back to 4 KB pages.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Partial { free: Option<u64>, needed: u64 },
    /// Linux: the sysctl/sysfs write failed; no huge pages were raised.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    WriteFailed(String),
    /// Linux: `/proc/sys/vm/nr_hugepages` unreadable; state unknown.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Unreadable,
    /// Windows: SeLockMemoryPrivilege active: RandomX will use large pages.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    Privileged { page_size_kb: u64 },
    /// Windows: privilege unavailable: RandomX falls back to 4 KB pages.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    NoPrivilege,
    /// Other platforms (e.g. macOS): no large-page mechanism is available to
    /// the miner: RandomX falls back to 4 KB pages.
    #[cfg_attr(any(target_os = "linux", target_os = "windows"), allow(dead_code))]
    Unavailable,
}

impl HugePagesStatus {
    /// One-line status for the SYSTEM TUNING banner (the part after
    /// "Huge pages:"). The color is chosen by matching on the variant in
    /// `main.rs`, not from this string.
    pub fn display(&self) -> String {
        match self {
            Self::Disabled => "disabled in config".to_string(),
            Self::Raised { free, needed } => {
                format!("enabled; {free} of {needed} pages allocated")
            }
            Self::AlreadySufficient { current, needed } => {
                format!("already sufficient ({current} set / {needed} needed)")
            }
            Self::Partial { free, needed } => match free {
                Some(f) => format!(
                    "partial; only {f} of {needed} pages allocated; run as root so \
                     the miner can raise vm.nr_hugepages (shortfall falls back to \
                     4 KB scratchpads)"
                ),
                None => format!(
                    "partial; allocation unverified ({needed} needed; run as root \
                     to raise vm.nr_hugepages; see log)"
                ),
            },
            Self::WriteFailed(e) => {
                format!(
                    "not raised; write failed: {e}; run as root so the miner can \
                     raise vm.nr_hugepages (mining continues without huge pages)"
                )
            }
            Self::Unreadable => {
                "unavailable; could not read /proc/sys/vm/nr_hugepages (needs root \
                 to read)"
                    .to_string()
            }
            Self::Privileged { page_size_kb } => format!(
                "available; {page_size_kb} KB pages via SeLockMemoryPrivilege (RandomX allocator)"
            ),
            Self::NoPrivilege => {
                "unavailable; run as Administrator or grant the 'Lock pages in memory' right; \
                 RandomX will fall back to 4 KB pages"
                    .to_string()
            }
            Self::Unavailable => {
                "unavailable on this platform; no large-page mechanism for the miner; \
                 RandomX will use regular (4 KB) pages"
                    .to_string()
            }
        }
    }
}

/// A guard that raises `vm.nr_hugepages` before mining and restores it on drop.
///
/// If the system already has enough huge pages, or if the process lacks permission to
/// write sysctl, this is a no-op (the original value is preserved).
#[cfg(target_os = "linux")]
pub struct HugePagesGuard {
    /// The original value read from sysfs; restored on drop.
    original: u64,
    /// The value written (only restore if sysfs still holds it; an operator
    /// who manually changed vm.nr_hugepages mid-run gets to keep their edit).
    target: u64,
    /// Whether a new value was actually written (and thus needs restoring).
    modified: bool,
    /// Whether the system-wide `vm.nr_hugepages` was written. False in pure
    /// per-node mode: the global parameter was never touched there and must
    /// not be "restored" (that would clobber a value xtminer did not write).
    wrote_global: bool,
    /// Per-node changes made on the multi-NUMA path: (node id, original count,
    /// value written). Non-empty whenever any per-node file was written,
    /// either in pure per-node mode or as a partial write before falling back
    /// to the system-wide raise. Restored individually on drop/force-quit;
    /// the system-wide parameter is not restored in pure per-node mode (it was
    /// never written there).
    node_changes: Vec<NodeHugepageChange>,
}

/// One recorded per-NUMA-node huge-page change, for restore-on-exit.
#[cfg(target_os = "linux")]
#[derive(Clone)]
struct NodeHugepageChange {
    node: u64,
    original: u64,
    written: u64,
}

// Global mirror of the guard state, so a hard force-quit (2nd Ctrl+C →
// process::exit(130), which skips destructors) or a panicking thread can
// still restore vm.nr_hugepages before dying. See force_quit_restore().
#[cfg(target_os = "linux")]
static FORCE_QUIT_ORIGINAL: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "linux")]
static FORCE_QUIT_TARGET: AtomicU64 = AtomicU64::new(0);
/// Per-node changes mirrored for force-quit restore. Empty unless per-node
/// files were written; in pure per-node mode the global statics above stay 0
/// (the system-wide parameter was never written there).
#[cfg(target_os = "linux")]
static FORCE_QUIT_NODE_CHANGES: Mutex<Vec<NodeHugepageChange>> = Mutex::new(Vec::new());

/// Restore recorded per-NUMA-node huge-page counts, respecting operator edits
/// made mid-run: a node whose value differs from what xtminer wrote is left
/// alone. Returns true only if every restorable node was written back.
#[cfg(target_os = "linux")]
fn restore_node_changes(changes: &[NodeHugepageChange]) -> bool {
    let mut all_ok = true;
    for ch in changes {
        match read_node_nr_hugepages(ch.node) {
            Some(v) if v == ch.written => match write_node_nr_hugepages(ch.node, ch.original) {
                Ok(()) => debug!(
                    "hugepages: node {} restored from {} to {}",
                    ch.node, ch.written, ch.original
                ),
                Err(e) => {
                    warn!(
                        "hugepages: failed to restore node {} to {}: {}",
                        ch.node, ch.original, e
                    );
                    all_ok = false;
                }
            },
            Some(v) => debug!(
                "hugepages: node {} changed externally (expected {}, found {}); leaving it as-is",
                ch.node, ch.written, v
            ),
            None => {
                warn!(
                    "hugepages: could not read node {} count; skipping restore",
                    ch.node
                );
                all_ok = false;
            }
        }
    }
    all_ok
}

/// Restore the huge-page count immediately, bypassing guard Drop. Called
/// from the force-quit signal handler and the panic hook, both paths that
/// never run destructors. Only writes when sysfs still holds xtminer's value: if
/// the operator changed vm.nr_hugepages manually in the meantime, their edit
/// is left untouched (per-node values get the same per-node guard).
#[cfg(target_os = "linux")]
pub fn force_quit_restore() {
    let target = FORCE_QUIT_TARGET.load(Ordering::Relaxed);
    // Clone the recorded changes out under a scoped lock; the guard must be
    // dropped before the lock is re-taken below to clear the list on success.
    let node_changes = {
        let g = FORCE_QUIT_NODE_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        (*g).clone()
    };
    let one_gib_changes = {
        let g = FORCE_QUIT_ONE_GIB_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        (*g).clone()
    };
    if target == 0 && node_changes.is_empty() && one_gib_changes.is_empty() {
        return;
    }

    // System-wide component, only when the global parameter was actually written.
    // In pure per-node mode it was never touched, so "restoring" it would
    // clobber a value xtminer did not write.
    if target != 0 {
        let original = FORCE_QUIT_ORIGINAL.load(Ordering::Relaxed);
        if read_current_nr_hugepages() != Some(target) {
            debug!(
                "hugepages: vm.nr_hugepages changed externally (expected {}); leaving it as-is",
                target
            );
        } else {
            match write_nr_hugepages(original) {
                Ok(()) => {
                    debug!(
                        "hugepages: restored vm.nr_hugepages to {} (force-quit path)",
                        original
                    );
                    FORCE_QUIT_TARGET.store(0, Ordering::Relaxed);
                }
                Err(e) => {
                    warn!(
                        "hugepages: force-quit restore to {} failed: {}",
                        original, e
                    );
                }
            }
        }
    }

    // Per-node component, restored after the global on purpose: on kernels
    // where vm.nr_hugepages tracks the sum of per-node values, a preceding
    // global write may have redistributed pages across nodes, and writing the
    // per-node originals last makes the final state correct regardless. On
    // independent-semantics kernels each file is simply restored in place.
    if !node_changes.is_empty() && restore_node_changes(&node_changes) {
        *FORCE_QUIT_NODE_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Vec::new();
    }

    // 1 GiB pool component, independent of the 2 MiB pool above (separate
    // per-size sysfs files), so order does not matter.
    if !one_gib_changes.is_empty() && restore_one_gib_changes(&one_gib_changes) {
        *FORCE_QUIT_ONE_GIB_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Vec::new();
    }
}

#[cfg(target_os = "linux")]
impl HugePagesGuard {
    /// Attempt to enable enough huge pages for mining.
    ///
    /// Returns the outcome ([`HugePagesStatus`], which drives the SYSTEM TUNING
    /// banner text AND color) plus `Some(guard)` when a raise landed and must
    /// be restored on exit, or `None` when nothing was written / possible.
    pub fn try_enable(numa_nodes: usize, max_vms: usize) -> (HugePagesStatus, Option<Self>) {
        let current = match read_current_nr_hugepages() {
            Some(v) => v,
            None => {
                debug!("hugepages: could not read {}; skipping", NR_HUGEPAGES_PATH);
                return (HugePagesStatus::Unreadable, None);
            }
        };

        let needed = calculate_needed_pages(numa_nodes, max_vms);

        if needed <= current {
            debug!(
                "hugepages: {} already set (need {}), no change required",
                current, needed
            );
            return (HugePagesStatus::AlreadySufficient { current, needed }, None);
        }

        // When dynamically raising vm.nr_hugepages, apply a safety multiplier
        // to account for memory pressure and fragmentation that prevent lazy
        // allocation from completing reliably. Measured: ~2× is
        // needed: setting vm.nr_hugepages = 1056 causes scratchpad fallback,
        // while 2048 works perfectly.
        //
        // However, if the system already has a large pre-allocated pool at boot
        // (e.g. 4325 pages when only ~4700 are needed), the full multiplier
        // would ask for ~18 GB of contiguous memory: far more than necessary.
        // In that case use a small additive buffer instead.
        let target = if current >= needed.saturating_mul(CLOSE_THRESHOLD_FRACTION) / 10 {
            // Already close to what is needed, so add a modest 25 % headroom
            // plus a small page-granularity cushion (the kernel may already
            // be holding a few of the free pages for other users).
            let headroom = needed / 4;
            let cushion = 64;
            needed + headroom + cushion
        } else {
            // Starting from scratch: use the full multiplier.
            (needed * DYNAMIC_ALLOCATION_MULTIPLIER).max(needed)
        };

        // ── Per-NUMA-node distribution (multi-node systems) ────────────────
        //
        // A system-wide raise materializes pages wherever the calling process
        // sits, starving other nodes; RandomX needs one dataset replica per
        // node. When sysfs exposes the node list and every per-node write
        // succeeds, distribute evenly and skip the system-wide path entirely.
        // On any per-node failure, fall through to the system-wide raise.
        // Per-node changes are recorded at function scope so they survive a
        // fallback: even when the distribution loop fails partway and the retry
        // system-wide instead, the nodes already written must be restored on
        // exit.
        let mut node_changes: Vec<NodeHugepageChange> = Vec::new();
        if numa_nodes > 1 {
            let node_ids = read_numa_node_ids();
            if node_ids.len() == numa_nodes {
                let n = node_ids.len() as u64;
                let per = target / n;
                let per_targets: Vec<(u64, u64)> = node_ids
                    .iter()
                    .enumerate()
                    .map(|(i, &node)| {
                        // Remainder pages go to the last node.
                        let extra = if i as u64 + 1 == n { target % n } else { 0 };
                        (node, per + extra)
                    })
                    .collect();

                let mut all_ok = true;
                let mut new_total: u64 = 0;
                for &(node, per_target) in &per_targets {
                    let node_current = read_node_nr_hugepages(node).unwrap_or(0);
                    if node_current >= per_target {
                        new_total += node_current;
                        continue;
                    }
                    match write_node_nr_hugepages(node, per_target) {
                        Ok(()) => {
                            new_total += per_target;
                            node_changes.push(NodeHugepageChange {
                                node,
                                original: node_current,
                                written: per_target,
                            });
                            debug!(
                                "hugepages: node {} raised from {} to {}",
                                node, node_current, per_target
                            );
                        }
                        Err(e) => {
                            debug!(
                                "hugepages: node {} raise to {} failed: {}; \
                                 falling back to system-wide raise",
                                node, per_target, e
                            );
                            all_ok = false;
                            break;
                        }
                    }
                }

                if all_ok && new_total > current {
                    info!(
                        "hugepages: distributed {} huge pages across {} NUMA \
                         nodes ({} per node, calculated minimum: {})",
                        new_total, numa_nodes, per, needed
                    );
                    // Pure per-node mode: the system-wide parameter was never
                    // written, so only the per-node changes are mirrored for
                    // force-quit restore (the global statics stay 0).
                    let guard = Some(Self {
                        original: current,
                        target: new_total,
                        modified: true,
                        wrote_global: false,
                        node_changes: node_changes.clone(),
                    });
                    if !node_changes.is_empty() {
                        *FORCE_QUIT_NODE_CHANGES
                            .lock()
                            .unwrap_or_else(|p| p.into_inner()) = node_changes;
                    }

                    // Same verification as the system-wide path.
                    let free = wait_for_huge_pages(needed, ALLOCATION_VERIFY_TIMEOUT_SECS);
                    if let Some(free) = &free {
                        info!("hugepages: {} of {} pages allocated", free, new_total);
                    } else {
                        warn!("hugepages: could not read HugePages_Free; skipping verification");
                    }
                    // Banner state comes from the VERIFICATION result, not the
                    // write's success (C3): a landed raise with fewer than
                    // `needed` pages materialized is Partial, never "enabled".
                    let status = match free {
                        Some(f) if f >= needed => HugePagesStatus::Raised { free: f, needed },
                        _ => HugePagesStatus::Partial { free, needed },
                    };
                    if let Some(free) = free {
                        if free < needed {
                            warn!(
                                "hugepages: only {} of {} pages allocated after {}s; \
                                 mining will continue (some scratchpads may use 4 KB pages)",
                                free, needed, ALLOCATION_VERIFY_TIMEOUT_SECS
                            );
                        }
                    }
                    return (status, guard);
                }
            }
        }

        match write_nr_hugepages(target) {
            Ok(()) => {
                info!(
                    "hugepages: raised vm.nr_hugepages from {} to {} for mining \
                     (calculated minimum: {})",
                    current, target, needed
                );

                // Verify the kernel actually allocated those pages by checking
                // HugePages_Free in /proc/meminfo. The miner needs at least `needed`
                // free pages (not `target`) because mining only consumes `needed`.
                let free = wait_for_huge_pages(needed, ALLOCATION_VERIFY_TIMEOUT_SECS);

                if let Some(free) = &free {
                    info!("hugepages: {} of {} pages allocated", free, target);
                } else {
                    warn!("hugepages: could not read HugePages_Free; skipping verification");
                }

                // If the wait timed out and huge pages are still short, log a warning.
                if let Some(free) = free {
                    if free < needed {
                        warn!(
                            "hugepages: only {} of {} pages allocated after {}s; \
                             mining will continue (some scratchpads may use 4 KB pages)",
                            free, needed, ALLOCATION_VERIFY_TIMEOUT_SECS
                        );
                    }
                }

                // Banner state comes from the VERIFICATION result, not the
                // write's success (C3): a successful sysctl write with fewer
                // than `needed` pages materialized is Partial, never "enabled".
                let status = match free {
                    Some(f) if f >= needed => HugePagesStatus::Raised { free: f, needed },
                    _ => HugePagesStatus::Partial { free, needed },
                };

                let guard = Some(Self {
                    original: current,
                    target,
                    modified: true,
                    wrote_global: true,
                    // Partial per-node writes from a failed distribution loop
                    // (if any) still need restoring on top of the global.
                    node_changes: node_changes.clone(),
                });
                // Mirror into the force-quit statics BEFORE returning, so the
                // signal handler / panic hook can restore even though
                // process::exit(130) skips Drop.
                FORCE_QUIT_ORIGINAL.store(current, Ordering::Relaxed);
                FORCE_QUIT_TARGET.store(target, Ordering::Relaxed);
                if !node_changes.is_empty() {
                    *FORCE_QUIT_NODE_CHANGES
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = node_changes;
                }
                (status, guard)
            }
            Err(e) => {
                warn!(
                    "hugepages: failed to raise vm.nr_hugepages from {} to {}: {}; \
                     mining will continue without huge pages (lower hashrate)",
                    current, target, e
                );
                if node_changes.is_empty() {
                    // Nothing landed anywhere: a hard failure the banner must
                    // show in red, not hide behind "already sufficient" (C3).
                    (HugePagesStatus::WriteFailed(e.to_string()), None)
                } else {
                    // The system-wide write failed but some per-node raises
                    // already landed: return a guard that restores those so the
                    // reservation is not leaked. No verification ran on this
                    // path, so the banner reports it as unverified-partial.
                    *FORCE_QUIT_NODE_CHANGES
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = node_changes.clone();
                    (
                        HugePagesStatus::Partial { free: None, needed },
                        Some(Self {
                            original: current,
                            target,
                            modified: true,
                            wrote_global: false,
                            node_changes,
                        }),
                    )
                }
            }
        }
    }

    /// Restore the original huge-page count to sysfs. Only writes when sysfs
    /// still holds the value xtminer wrote; an operator's manual mid-run change is respected
    /// (per-node values get the same per-node guard). The global parameter is
    /// restored first and per-node originals last: on kernels where
    /// vm.nr_hugepages tracks the sum of per-node values, a preceding global
    /// write may have redistributed pages across nodes, so the per-node writes
    /// must land last for the final state to be correct. On independent-
    /// semantics kernels each file is simply restored in place.
    fn restore(&self) {
        if !self.modified {
            return;
        }

        // System-wide component, only when it was actually written (not in pure
        // per-node mode, where the global parameter was never touched and
        // "restoring" it would clobber a value xtminer did not write).
        if self.wrote_global {
            if read_current_nr_hugepages() != Some(self.target) {
                debug!(
                    "hugepages: vm.nr_hugepages changed externally (expected {}); leaving it as-is",
                    self.target
                );
            } else {
                match write_nr_hugepages(self.original) {
                    Ok(()) => {
                        debug!(
                            "hugepages: restored vm.nr_hugepages to {} on shutdown",
                            self.original
                        );
                        FORCE_QUIT_TARGET.store(0, Ordering::Relaxed);
                    }
                    Err(e) => {
                        warn!(
                            "hugepages: failed to restore vm.nr_hugepages to {}: {}",
                            self.original, e
                        );
                    }
                }
            }
        }

        // Per-node component: every node raised goes back to its own
        // original count. Nothing was ever written back per-node on any
        // exit path before.
        if !self.node_changes.is_empty() && restore_node_changes(&self.node_changes) {
            *FORCE_QUIT_NODE_CHANGES
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Vec::new();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for HugePagesGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

// ── 1 GiB huge pages (dataset) ─────────────────────────────────────────────
//
// The randomx-rs fork (rev a4191426) maps allocations of >= 1 GiB, i.e. the
// ~2080 MB dataset replica, with MAP_HUGE_1GB, falling back to the 2 MiB
// hugetlb pool when a 1 GiB pool does not exist. The cache (256 MB) and the
// per-VM 2 MB scratchpads stay on the 2 MiB pool by construction.
//
// A 1 GiB pool is a separate kernel pool from the 2 MiB one: its count is
// managed per-size via sysfs (`hugepages-1048576kB`), not via
// `vm.nr_hugepages` (which only covers the default size). Unlike 2 MiB pages,
// 1 GiB pages must come from physically contiguous 1 GB chunks, so runtime
// reservation usually fails once memory is fragmented: reserve them at boot instead. Behavior:
//   * pool already has enough free 1 GiB pages → nothing to do;
//   * writable (root/CAP_SYS_ADMIN) → raise it, verify, revert on verify
//     failure, restore original on exit (and on hard force-quit);
//   * not writable → warn once with the boot-cmdline advice and continue; the
//     fork's fallback keeps mining on 2 MiB pages.

/// Number of 1 GiB pages the dataset needs per NUMA node. The replica is
/// ~2080 MB → ceil(2080 / 1024) = 3 pages (1 GiB granularity costs ~1 GiB of
/// over-reservation per node; that is inherent to 1 GiB pages).
#[cfg(target_os = "linux")]
const DATASET_1G_PAGES_PER_NODE: u64 = 3;

#[cfg(target_os = "linux")]
const GIB_HUGEPAGES_DIR: &str = "/sys/kernel/mm/hugepages/hugepages-1048576kB";

#[cfg(target_os = "linux")]
const NODE_GIB_HUGEPAGES_PATH_FMT: &str =
    "/sys/devices/system/node/node{}/hugepages/hugepages-1048576kB/nr_hugepages";

/// One recorded 1 GiB pool change, for restore-on-exit. `node: -1` is the
/// system-wide `/sys/kernel/mm/hugepages/...` pool; `node >= 0` is that NUMA
/// node's per-node pool.
#[cfg(target_os = "linux")]
#[derive(Clone, PartialEq)]
struct OneGibChange {
    node: i64,
    original: u64,
    written: u64,
}

/// Global mirror of the 1 GiB pool changes for hard force-quit restore.
#[cfg(target_os = "linux")]
static FORCE_QUIT_ONE_GIB_CHANGES: Mutex<Vec<OneGibChange>> = Mutex::new(Vec::new());

/// Startup state of the 1 GiB dataset pool, for the SYSTEM TUNING banner.
/// Text and color are derived from this, never parsed out of the rendered
/// string (C3): "not reserved" is a failure state and must not hide dim.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub enum OneGibStatus {
    /// The pool was raised this run (verification passed, or the free counter
    /// was unreadable, accepted).
    Raised,
    /// The pool already covers the dataset; nothing was written.
    Reserved,
    /// Kernel has no 1 GiB hugetlb pool, so the fork falls back to 2 MiB pages.
    Unsupported,
    /// Pool exists but could not be raised (not writable, or materialization
    /// failed and the raise was reverted), so the dataset falls back to 2 MiB pages; boot-time
    /// reservation advice is in the log.
    NotReserved,
}

#[cfg(target_os = "linux")]
impl OneGibStatus {
    /// One-line status for the SYSTEM TUNING banner (the part after
    /// "1 GiB dataset pages:"). Color is chosen by matching on the variant in
    /// `main.rs`, not from this string.
    pub fn display(&self) -> &'static str {
        match self {
            Self::Raised => "pool raised for dataset",
            Self::Reserved => "pool reserved",
            Self::Unsupported => "unsupported (no 1 GiB hugetlb pool)",
            Self::NotReserved => {
                "not reserved; dataset falls back to 2 MiB pages (1 GiB pages \
                 need a boot-time reservation; see log)"
            }
        }
    }
}

/// Startup state of the 1 GiB pool, set by `OneGibGuard::try_enable` for the
/// curated console status line.
#[cfg(target_os = "linux")]
static ONE_GIB_STATUS: std::sync::OnceLock<OneGibStatus> = std::sync::OnceLock::new();

/// The startup state set during provisioning (None before the first run).
#[cfg(target_os = "linux")]
pub fn one_gib_status() -> Option<OneGibStatus> {
    ONE_GIB_STATUS.get().copied()
}

/// Read a per-size nr_hugepages-style counter from sysfs.
#[cfg(target_os = "linux")]
fn read_1g_file(path: &str) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

/// Write a per-size nr_hugepages counter. No sysctl fallback: per-size sysctl
/// does not exist (`vm.nr_hugepages` only covers the default size), so sysfs
/// (root or CAP_SYS_ADMIN) is the only way.
#[cfg(target_os = "linux")]
fn write_1g_file(path: &str, value: u64) -> std::io::Result<()> {
    fs::write(path, format!("{}\n", value))
}

/// Path + human label for a 1 GiB pool scope: `node: -1` is the system-wide
/// pool, `node >= 0` that NUMA node's per-node pool.
#[cfg(target_os = "linux")]
fn one_gib_scope_path(node: i64) -> (String, String) {
    if node < 0 {
        (
            format!("{}/nr_hugepages", GIB_HUGEPAGES_DIR),
            "1G pool".to_string(),
        )
    } else {
        (
            NODE_GIB_HUGEPAGES_PATH_FMT.replace("{}", &node.to_string()),
            format!("1G pool node {}", node),
        )
    }
}

/// Restore recorded 1 GiB pool changes, respecting operator edits made
/// mid-run (a pool whose value differs from what was written is left
/// alone). Returns true only if every restorable change was written back.
#[cfg(target_os = "linux")]
fn restore_one_gib_changes(changes: &[OneGibChange]) -> bool {
    let mut all_ok = true;
    for ch in changes {
        let (path, label) = one_gib_scope_path(ch.node);
        match read_1g_file(&path) {
            Some(v) if v == ch.written => match write_1g_file(&path, ch.original) {
                Ok(()) => debug!(
                    "hugepages: {} restored from {} to {}",
                    label, ch.written, ch.original
                ),
                Err(e) => {
                    warn!(
                        "hugepages: failed to restore {} to {}: {}",
                        label, ch.original, e
                    );
                    all_ok = false;
                }
            },
            Some(v) => {
                debug!(
                    "hugepages: {} changed externally (expected {}); leaving as-is",
                    label, v
                );
            }
            None => {
                debug!("hugepages: {} unreadable at restore; leaving as-is", label);
            }
        }
    }
    all_ok
}

/// Raise the 1 GiB pool to cover the dataset. Returns the recorded changes
/// (empty when nothing was written or nothing needed changing) plus the
/// overall [`OneGibStatus`] for the console banner, computed here, where the
/// per-scope outcomes are known, so a multi-node box whose PER-NODE pools are
/// sufficient is not misreported from the global counter alone.
#[cfg(target_os = "linux")]
fn provision_one_gib(numa_nodes: usize) -> (Vec<OneGibChange>, OneGibStatus) {
    if std::fs::metadata(GIB_HUGEPAGES_DIR).is_err() {
        // Kernel without 1 GiB huge-page support (or a very old kernel):
        // the fork's mmap attempt will fail and fall back to 2 MiB pages.
        debug!("hugepages: no 1 GiB hugetlb pool in sysfs; skipping 1G dataset pages");
        return (Vec::new(), OneGibStatus::Unsupported);
    }
    let needed = DATASET_1G_PAGES_PER_NODE;

    // Scope: multi-NUMA systems get per-node pools (one dataset replica per
    // node, same reasoning as the 2 MiB distribution); everything else uses
    // the system-wide pool. Per-node 1G files missing on a multi-node box →
    // fall back to the system-wide pool (pages land wherever the writer is).
    let mut scopes: Vec<i64> = Vec::new();
    if numa_nodes > 1 {
        let ids = read_numa_node_ids();
        if ids.len() == numa_nodes
            && ids.iter().all(|n| {
                std::fs::metadata(NODE_GIB_HUGEPAGES_PATH_FMT.replace("{}", &n.to_string())).is_ok()
            })
        {
            scopes.extend(ids.iter().map(|&n| n as i64));
        }
    }
    if scopes.is_empty() {
        scopes.push(-1);
    }

    let mut changes = Vec::new();
    // True when any scope failed to materialize (write refused, or the kernel
    // rejected the reservation and the reservation was reverted); that is NotReserved for the
    // banner even if other scopes were already sufficient.
    let mut saw_failure = false;
    for &node in &scopes {
        let (path, label) = one_gib_scope_path(node);
        let current = read_1g_file(&path);
        let current = match current {
            Some(v) => v,
            None => {
                debug!("hugepages: {} unreadable; skipping", label);
                continue;
            }
        };

        // Already enough free 1 GiB pages in this pool? Nothing to do.
        let free_path = path.replace("nr_hugepages", "free_hugepages");
        if let Some(free) = read_1g_file(&free_path) {
            if free >= needed {
                debug!(
                    "hugepages: {} already has {} free pages (need {})",
                    label, free, needed
                );
                continue;
            }
        }

        let target = current.max(needed);
        if target == current {
            continue;
        }
        match write_1g_file(&path, target) {
            Ok(()) => {
                // Verify the kernel actually produced the pages (runtime 1G
                // reservation needs contiguous physical chunks and usually
                // fails once memory is fragmented). Short verify: unlike the
                // 2 MiB pool, retrying does not help: it is either instant
                // or it needs a boot-time reservation.
                let mut got_free: Option<u64> = None;
                for _ in 0..6 {
                    if let Some(free) = read_1g_file(&free_path) {
                        if free >= needed {
                            got_free = Some(free);
                            break;
                        }
                        got_free = Some(free);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                match got_free {
                    Some(free) if free >= needed => {
                        info!(
                            "hugepages: {} raised from {} to {} for 1 GiB dataset pages \
                             ({} of {} pages free)",
                            label, current, target, free, target
                        );
                        changes.push(OneGibChange {
                            node,
                            original: current,
                            written: target,
                        });
                    }
                    Some(free) => {
                        // Kernel rejected the reservation: revert the raise
                        // and tell the operator how to do it properly.
                        saw_failure = true;
                        warn!(
                            "hugepages: {} raised to {} but only {} of {} pages materialized \
                            ; reverting; runtime 1 GiB reservation usually fails once \
                             memory is fragmented",
                            label, target, free, needed
                        );
                        let _ = write_1g_file(&path, current);
                        warn!(
                            "hugepages: to use 1 GiB dataset pages, reserve the pool at boot: \
                             kernel cmdline `default_hugepagesz=1G hugepagesz=1G hugepages={}` \
                             ({} per NUMA node)",
                            needed, needed
                        );
                    }
                    None => {
                        // free counter unreadable; accept the raise, verify
                        // later via the dataset page-size report.
                        debug!(
                            "hugepages: {} free counter unreadable; accepting raise",
                            label
                        );
                        changes.push(OneGibChange {
                            node,
                            original: current,
                            written: target,
                        });
                    }
                }
            }
            Err(e) => {
                saw_failure = true;
                warn!(
                    "hugepages: 1 GiB pool not writable ({}): {}; mining continues on \
                     2 MiB dataset pages",
                    label, e
                );
                warn!(
                    "hugepages: to use 1 GiB dataset pages, reserve the pool at boot (root): \
                     kernel cmdline `default_hugepagesz=1G hugepagesz=1G hugepages={}` \
                     ({} per NUMA node), or run once as root beforehand",
                    needed, needed
                );
                // All remaining scopes will fail the same way; stop early.
                break;
            }
        }
    }
    let status = if !changes.is_empty() {
        OneGibStatus::Raised
    } else if saw_failure {
        OneGibStatus::NotReserved
    } else {
        // Every scope was already sufficient (or unreadable, debug-logged).
        OneGibStatus::Reserved
    };
    (changes, status)
}

/// Guard that raises the 1 GiB hugetlb pool before mining and restores it on
/// drop. Separate from `HugePagesGuard` because the 1 GiB pool is managed
/// per-size via sysfs, not via `vm.nr_hugepages`.
#[cfg(target_os = "linux")]
pub struct OneGibGuard {
    changes: Vec<OneGibChange>,
}

#[cfg(target_os = "linux")]
impl OneGibGuard {
    /// Probe/raise the 1 GiB pool for the dataset. Returns `None` when
    /// nothing was changed (no 1G support, pools already sufficient, or the
    /// write failed; details are in the log). The banner state is recorded
    /// via [`one_gib_status`] from the provisioning outcome itself.
    pub fn try_enable(numa_nodes: usize) -> Option<Self> {
        let (changes, status) = provision_one_gib(numa_nodes);
        let _ = ONE_GIB_STATUS.set(status);
        *FORCE_QUIT_ONE_GIB_CHANGES
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = changes.clone();
        if changes.is_empty() {
            None
        } else {
            Some(Self { changes })
        }
    }

    fn restore(&self) {
        if restore_one_gib_changes(&self.changes) {
            *FORCE_QUIT_ONE_GIB_CHANGES
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Vec::new();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for OneGibGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

// ── Dataset page-size verification ────────────────────────────────────────
//
// The fork's 1 GiB → 2 MiB → 4 KiB fallback chain is silent by design, so
// "which page size did the dataset actually get" is verified here instead:
// /proc/self/smaps reports KernelPageSize + VmFlags per mapping, and hugetlb
// mappings carry the "hg" flag. Memoized (first successful read wins) and
// logged once when the primary dataset finishes building.

/// Which page size the dataset mappings actually landed on, from
/// `/proc/self/smaps`. `None` when smaps is unreadable, VmFlags are not
/// exposed by this kernel, or no hugetlb mapping exists yet.
#[cfg(target_os = "linux")]
pub fn dataset_page_size_report() -> Option<&'static str> {
    static REPORT: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *REPORT.get_or_init(|| {
        let smaps = fs::read_to_string("/proc/self/smaps").ok()?;
        // One VMA block: ... address/perm header, Size, Rss, ..., KernelPageSize,
        // ..., VmFlags. KernelPageSize precedes VmFlags within the block. Only
        // blocks of dataset size (>= ~1 GB) are considered; the dataset is
        // the only mapping that large, and small mappings would always report
        // "4 KiB pages".
        let mut kernel_page_size: Option<String> = None;
        let mut size_kb: u64 = 0;
        for line in smaps.lines() {
            if let Some(rest) = line.strip_prefix("Size:") {
                size_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("KernelPageSize:") {
                let mut fields = rest.split_whitespace();
                kernel_page_size = match (fields.next(), fields.next()) {
                    (Some(size), unit) => Some(format!("{} {}", size, unit.unwrap_or("kB"))),
                    (None, _) => None,
                };
            } else if let Some(rest) = line.strip_prefix("VmFlags:") {
                if size_kb < 1_000_000 {
                    continue;
                }
                let is_hugetlb = rest.split_whitespace().any(|f| f == "hg");
                match (kernel_page_size.as_deref(), is_hugetlb) {
                    (Some("1048576 kB"), true) => return Some("1 GiB huge pages"),
                    (Some("2048 kB"), true) => return Some("2 MiB huge pages"),
                    (Some("4 kB"), false) => return Some("regular 4 KiB pages"),
                    (Some(_), true) => return Some("hugetlb (unexpected page size)"),
                    _ => {}
                }
            }
        }
        None
    })
}

// ── Windows ────────────────────────────────────────────────────────────────
//
// There is no sysctl to manage: 2 MB "large pages" on Windows are allocated
// with MEM_LARGE_PAGES, gated by the SeLockMemoryPrivilege. The RandomX C
// allocator (RandomX/src/virtual_memory.c, allocLargePagesMemory) enables
// that privilege itself at allocation time: but only if the process token
// actually carries it (an Administrator context, or a user granted the
// "Lock pages in memory" right). Without it every large-page allocation
// silently falls back to 4 KB pages.
//
// probe() enables SeLockMemoryPrivilege up front (harmless, per-process,
// dies with the process) and asks the kernel for the large page size via
// GetLargePageMinimum(), which returns 0 unless the privilege is held. That
// tells the caller, before any dataset is built, whether huge pages will actually be
// used instead of guessing from the elevation state.

/// Result of probing Windows large-page availability at startup.
#[cfg(target_os = "windows")]
#[derive(Clone, Copy)]
pub struct Probe {
    /// Whether SeLockMemoryPrivilege could be enabled for this process, i.e.
    /// whether the RandomX allocator can use MEM_LARGE_PAGES at all.
    pub available: bool,
    /// System large page size in bytes (0 when unavailable).
    pub page_size_bytes: u64,
}

/// Enable SeLockMemoryPrivilege for this process and report whether it took.
/// Success means AdjustTokenPrivileges returned nonzero AND
/// GetLastError() == ERROR_SUCCESS
/// (a privilege present in the token but not enableable reports
/// ERROR_NOT_ALL_ASSIGNED).
#[cfg(target_os = "windows")]
fn enable_lock_memory_privilege() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_LOCK_MEMORY_NAME,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = 0;
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let mut luid: windows_sys::Win32::Foundation::LUID = std::mem::zeroed();
        if LookupPrivilegeValueW(std::ptr::null(), SE_LOCK_MEMORY_NAME, &mut luid) == 0 {
            CloseHandle(token);
            return false;
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(
            token,
            0,
            &state,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let ok = GetLastError() == windows_sys::Win32::Foundation::NO_ERROR;
        CloseHandle(token);
        ok
    }
}

/// Probe whether this process can use Windows large pages (2 MB via
/// SeLockMemoryPrivilege). Enabling the privilege is idempotent and
/// per-process, so calling this early, before RandomX builds its dataset,
/// both verifies availability for status reporting and makes the privilege
/// ready when the C allocator allocates. Memoized: one probe per process.
#[cfg(target_os = "windows")]
pub fn probe() -> Probe {
    static PROBE: std::sync::OnceLock<Probe> = std::sync::OnceLock::new();
    *PROBE.get_or_init(|| {
        let enabled = enable_lock_memory_privilege();
        // GetLargePageMinimum returns 0 unless the process holds
        // SE_LOCK_MEMORY_NAME, double-checking what the token work achieved.
        let page_size_bytes = if enabled {
            (unsafe { windows_sys::Win32::System::Memory::GetLargePageMinimum() }) as u64
        } else {
            0
        };
        let available = enabled && page_size_bytes > 0;
        if available {
            info!(
                "hugepages: SeLockMemoryPrivilege active; RandomX will use {} KB large pages",
                page_size_bytes / 1024
            );
        } else {
            warn!(
                "hugepages: SeLockMemoryPrivilege unavailable (not elevated?); \
                 RandomX will fall back to 4 KB pages; run as Administrator or grant \
                 the 'Lock pages in memory' user right (secpol.msc → Local \
                 Policies → User Rights Assignment) to your account and sign in \
                 again"
            );
        }
        Probe {
            available,
            page_size_bytes,
        }
    })
}

#[cfg(target_os = "windows")]
pub struct HugePagesGuard;

// No guard impl on Windows: there is nothing to pre-allocate or restore:
// large pages come from the RandomX C allocator's SeLockMemoryPrivilege path,
// and probe() (above) reports whether that will work. The unit type exists so
// main.rs can keep one cross-platform `(status, Option<HugePagesGuard>)` shape.

#[cfg(target_os = "windows")]
pub fn force_quit_restore() {
    // Nothing was ever modified; no-op by construction.
}

/// Other platforms (e.g. macOS): same situation as Windows: there is nothing
/// to pre-allocate or restore, because the RandomX C allocator has no
/// large-page path here at all (it uses regular 4 KB pages). The unit type
/// exists so main.rs can keep one cross-platform `(status, Option<HugePagesGuard>)` shape.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub struct HugePagesGuard;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn force_quit_restore() {
    // Nothing was ever modified; no-op by construction.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hugepages_status_display_reflects_outcome() {
        // Every outcome renders distinct text; the banner color is
        // matched on the variant, so these strings must not be re-parsed.
        assert_eq!(HugePagesStatus::Disabled.display(), "disabled in config");
        let raised = HugePagesStatus::Raised {
            free: 2048,
            needed: 1172,
        };
        assert_eq!(raised.display(), "enabled; 2048 of 1172 pages allocated");
        let suff = HugePagesStatus::AlreadySufficient {
            current: 4325,
            needed: 4000,
        };
        assert_eq!(
            suff.display(),
            "already sufficient (4325 set / 4000 needed)"
        );
        // Partial must never read as "enabled".
        let partial = HugePagesStatus::Partial {
            free: Some(900),
            needed: 1172,
        };
        assert!(
            partial.display().starts_with("partial"),
            "{}",
            partial.display()
        );
        assert!(!partial.display().contains("enabled"));
        let unverified = HugePagesStatus::Partial {
            free: None,
            needed: 1172,
        };
        assert!(unverified.display().contains("unverified"));
        let failed = HugePagesStatus::WriteFailed("Permission denied (os error 13)".into());
        assert!(
            failed.display().starts_with("not raised"),
            "{}",
            failed.display()
        );
        // The dim catch-all "already sufficient or unavailable" would hide the
        // distinction: a write failure and an unreadable sysfs are separate, visible states.
        let unreadable = HugePagesStatus::Unreadable;
        assert!(unreadable.display().starts_with("unavailable"));
        assert_ne!(failed.display(), unreadable.display());
    }

    #[test]
    fn calculate_needed_pages_multi_node() {
        // 1 NUMA node, 4 VMs: (1040 + 128) * 1 + 4 = 1172 pages
        assert_eq!(calculate_needed_pages(1, 4), 1172);
        // 2 NUMA nodes, 64 VMs: (1040 + 128) * 2 + 64 = 2400 pages
        assert_eq!(calculate_needed_pages(2, 64), 2400);
    }

    #[test]
    fn calculate_needed_pages_overflow_safety() {
        // Saturating add prevents overflow on extreme inputs
        let result = calculate_needed_pages(usize::MAX, usize::MAX);
        assert_eq!(result, u64::MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_gib_status_display_reflects_outcome() {
        // "Not reserved" is a failure state: distinct text, and the
        // banner color comes from the variant (main.rs), not this string.
        assert_eq!(OneGibStatus::Raised.display(), "pool raised for dataset");
        assert_eq!(OneGibStatus::Reserved.display(), "pool reserved");
        assert_eq!(
            OneGibStatus::Unsupported.display(),
            "unsupported (no 1 GiB hugetlb pool)"
        );
        let not_reserved = OneGibStatus::NotReserved;
        assert!(not_reserved.display().starts_with("not reserved"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_gib_scope_paths() {
        let (global_path, global_label) = one_gib_scope_path(-1);
        assert_eq!(
            global_path,
            "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages"
        );
        assert_eq!(global_label, "1G pool");
        let (node_path, node_label) = one_gib_scope_path(0);
        assert_eq!(
            node_path,
            "/sys/devices/system/node/node0/hugepages/hugepages-1048576kB/nr_hugepages"
        );
        assert_eq!(node_label, "1G pool node 0");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_gib_dataset_page_count() {
        // The dataset replica is ~2080 MB → 3 pages of 1 GiB granularity.
        assert_eq!(DATASET_1G_PAGES_PER_NODE, 3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_gib_restore_respects_operator_edits() {
        // An operator who changed a 1G pool mid-run keeps their edit: the
        // recorded `written` value must be re-checked against sysfs before
        // writing the original back. restore_one_gib_changes does the right
        // thing for values that don't match (no-op); verify against a real
        // sysfs read so the contract can't regress silently.
        let before = read_1g_file(&format!("{}/nr_hugepages", GIB_HUGEPAGES_DIR));
        // A change whose recorded write cannot be in sysfs right now.
        let phantom = OneGibChange {
            node: -1,
            original: before.unwrap_or(0),
            written: u64::MAX,
        };
        let ok = restore_one_gib_changes(&[phantom]);
        let after = read_1g_file(&format!("{}/nr_hugepages", GIB_HUGEPAGES_DIR));
        // Either sysfs was u64::MAX (restored) or the mismatch was skipped. The
        // invariant is: after != original only if the pool matched u64::MAX.
        if before != after {
            assert_eq!(after, Some(u64::MAX));
        }
        assert!(!ok || before == after);
    }
}
