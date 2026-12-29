// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Persistent RandomX dataset management with per-NUMA-node replicas.
//!
//! - On a multi-NUMA machine the ~2 GB dataset is allocated once per NUMA
//!   node: the replica for node N is allocated while the process memory
//!   policy is bound to node N (`numa::bind_to_node`), so its huge pages land
//!   locally on that socket. The primary (first node) is generated from the
//!   shared 256 MB cache; every other node's replica is filled by copying the
//!   primary's raw buffer (a plain `memcpy` of the generated items).
//! - On a single-NUMA (or non-Linux) machine there is exactly one dataset,
//!   the same one a single-node host always had.
//! - The buffer is allocated ONCE and then refilled in place on every seed
//!   change (a fresh cache is built, the primary's items are regenerated
//!   from it, then each replica is re-copied), with no per-seed allocation/free
//!   cycle, and every buffer pointer stays stable so existing VMs keep
//!   pointing at valid memory.
//!
//! Dataset item generation is parallelized across `init_threads` workers,
//! each initializing a disjoint slice.
//!
//! When `FLAG_JIT` is requested (and the library build supports it), the cache
//! is built in JIT mode: a native `datasetInit` function generates the items
//! and the VMs execute JIT-compiled code, both faster than the interpreted
//! path. If the JIT allocation fails (e.g. RWX mmap denied), the loader falls
//! back to the interpreted build, latching the fallback so later builds skip
//! the doomed attempt; `effective_flags()` always matches how the
//! cache/dataset were actually built so the VMs are created in the same mode.
//!
//! Rebuilds happen on a background loader thread. Because a dataset is only
//! valid for the seed_hash it was built from, the caller must wait for the new
//! dataset to finish before mining a template whose seed changed. Each build
//! is tagged with a monotonically-increasing generation so a waiter blocks
//! until *that* build (and not a prior one) resolves. A failed build (e.g.
//! OOM) is recorded as failed, so the next `prepare()` for the same seed
//! requests a retry; the miner never wedges on a build that already gave up.
//!
//! Huge pages: the dataset replicas and the per-VM scratchpads are
//! the `FLAG_LARGE_PAGES` targets. The scratchpad (2 MB, randomly accessed
//! on every hash) backed by a single 2 MB huge page is ONE dTLB entry per
//! thread; the 4 KB alternative costs 512 entries and, with many threads
//! per socket, overflows the shared per-core L2 TLB so scratchpad lines
//! get evicted from L3 and spill to DRAM, which is why the scratchpads go
//! on huge pages. The 256 MB cache stays on regular
//! 4 KB pages; in `FLAG_FULL_MEM` mode it is only used to build the
//! dataset.
//!
//! Allocation failures fall back per object and are never fatal: a dataset
//! replica that cannot get huge pages is retried without the flag (latched,
//! so later builds skip the doomed attempt); a VM whose scratchpad cannot
//! get a huge page is retried with regular 4 KB pages (see
//! [`RandomXState::vm_flag_candidates`]): that VM's TLB efficiency
//! degrades, but creation succeeds. Either way the user is warned that
//! hashrate is lower than the full huge-page build.

use crate::config::RandomXMode;
use crate::numa::{self, NodeTopology};
use randomx_rs::{RandomXCache, RandomXDataset, RandomXError, RandomXFlag};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

/// A dataset replica whose buffer is allocated locally on one NUMA node.
#[derive(Debug, Clone)]
pub struct NodeDataset {
    /// The NUMA node id the buffer is local to.
    pub node: u32,
    pub dataset: RandomXDataset,
}

/// A pending parallel replica fill: the target node's
/// topology, its allocated dataset, and the copy thread filling it.
type ReplicaFill = (
    NodeTopology,
    RandomXDataset,
    thread::JoinHandle<Result<(), RandomXError>>,
);

/// Request to build a new cache+dataset for a given seed hash.
///
/// `generation` is a monotonically-increasing build id assigned by `prepare()`.
/// The loader records it on completion so waiters can block until *this* build
/// (and not a previous one) has finished.
struct BuildRequest {
    flags: RandomXFlag,
    seed_hash: Vec<u8>,
    generation: u64,
}

/// Progress of dataset builds, shared with the loader thread.
///
/// A generation "resolves" once it has either completed or failed. Waiters block
/// until their target generation resolves, so a slow build is re-waited (not
/// re-requested) while a failed build is retried by the next `prepare()`.
#[derive(Debug, Default)]
struct BuildProgress {
    /// Highest build generation that completed successfully.
    completed: u64,
    /// Highest build generation that failed (the loader gave up on it).
    failed: u64,
}

impl BuildProgress {
    fn mark_completed(&mut self, generation: u64) {
        self.completed = self.completed.max(generation);
    }

    fn mark_failed(&mut self, generation: u64) {
        self.failed = self.failed.max(generation);
    }
}

/// Item-level progress of the build in flight, read by the waiting miner.
///
/// Kept out of [`BuildProgress`] because the init threads bump it once per
/// chunk (hundreds of times per build), and a lock that hot would serialize
/// them. Relaxed ordering is enough: the numbers are advisory, and the signal
/// that actually gates mining travels through `BuildProgress`'s mutex and
/// condvar.
#[derive(Debug, Default)]
struct DatasetItems {
    /// Items initialized so far in the build in flight.
    done: AtomicU64,
    /// Items that build will initialize; 0 when nothing is building.
    total: AtomicU64,
}

impl DatasetItems {
    fn begin(&self, total: u64) {
        self.done.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }
}

/// The outcome of waiting for a build generation to resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The build completed successfully: its dataset is ready to use.
    Completed,
    /// The build failed (the loader gave up): `prepare()` will request a retry.
    Failed,
    /// The timeout elapsed before the build resolved; it may still be running.
    TimedOut,
    /// A shutdown was requested while waiting: the caller should stop mining.
    Cancelled,
}

/// Manages persistent RandomX datasets (one local replica per NUMA node)
/// across mining jobs.
///
/// ## Lifecycle
///
/// 1. `RandomXState::new()`: create the manager with no active state, spawn a loader thread.
/// 2. `state.prepare(seed_hash)`; called when a new job arrives. If the seed changed
///    (or this is the first job), requests a build on the background thread and returns
///    `PrepareStatus::Loading(gen)`. If the seed is unchanged, reports `Ready` (the build
///    completed), `Loading(gen)` (the build is still in flight), or requests a retry
///    (the build failed).
/// 3. `state.wait_for_ready(gen, timeout)`: block until that build resolves; the
///    `WaitOutcome` distinguishes completed / failed / timed out.
/// 4. `state.dataset_for_node(node)`: get a clone of the replica local to that NUMA
///    node for VM creation (falls back to the primary when the node has no replica;
///    `None` if no build ever completed).
pub struct RandomXState {
    /// The currently-ready replicas: the primary (first entry, owns the cache
    /// and is generated from it) followed by one per additional NUMA node.
    /// Never populated in light mode; there is no dataset to hold.
    inner: Arc<Mutex<Option<Vec<NodeDataset>>>>,

    /// Light mode's single shared cache (256 MiB). One cache for the whole
    /// machine rather than one per NUMA node: the point of light mode is to
    /// fit in a small footprint, and a cross-socket cache read is the price of
    /// that. `None` until a build for the current seed completes.
    light_cache: Arc<Mutex<Option<RandomXCache>>>,

    /// The resolved layout: `fast` (dataset replicas) or `light` (cache only).
    mode: RandomXMode,

    /// Sender used by `prepare()` to kick off async rebuilds.
    request_tx: Mutex<Option<mpsc::Sender<BuildRequest>>>,

    /// Next build generation to assign. Generations increase by one per build
    /// request, so each build has a unique, ordered id.
    next_generation: Arc<AtomicU64>,

    /// Progress of build generations (guarded by a condvar so waiters can block
    /// until a specific generation resolves (completed or failed).
    progress: Arc<(Mutex<BuildProgress>, Condvar)>,

    /// Item-level progress of the build in flight, for the percentage line.
    items: Arc<DatasetItems>,

    /// The seed_hash that produced the current ready state (empty = none).
    current_seed: Mutex<Vec<u8>>,

    /// Flags requested for all cache/dataset operations.
    flags: RandomXFlag,

    /// Latched once a build succeeded only after dropping `FLAG_LARGE_PAGES`
    /// (i.e. the host has no free huge pages). Shared with the loader thread
    /// so later builds skip the doomed large-page attempt. The struct field
    /// itself is read only through [`Self::large_pages_fallback`], which is
    /// Linux/Windows-only; on other platforms the latch still works (via
    /// the Arc clone in the loader) but nothing surfaces it, hence the
    /// dead_code allowance there.
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    large_pages_fallback: Arc<AtomicBool>,

    /// Latched once a build succeeded only after dropping `FLAG_JIT` (i.e. the
    /// JIT code buffer cannot be allocated: RWX mmap denied or unsupported).
    /// Shared with the loader thread so later builds skip the doomed attempt,
    /// and consulted by `effective_flags()` so the VMs are created in the same
    /// (interpreted) mode as the cache/dataset actually are.
    jit_fallback: Arc<AtomicBool>,
}

/// Status returned by `prepare()`.
pub enum PrepareStatus {
    /// A dataset for the requested seed is ready: mining can proceed
    /// immediately.
    Ready,
    /// A build for the requested seed is in progress: newly requested, still
    /// running from a previous call, or a retry after a failure. Carries the
    /// build generation so the caller can wait for exactly that build.
    Loading(u64),
    /// The dataset loader thread is gone (its channel closed) and no further
    /// build can ever run: mining cannot continue correctly; the caller must
    /// stop with a clear error. Replicas built earlier are cleared, so
    /// `dataset_for_node()` returns `None` rather than serving a stale
    /// old-seed dataset (which would reject every share silently).
    LoaderDead,
}

impl RandomXState {
    /// Creates a new state manager and spawns the dataset loader thread.
    ///
    /// `nodes` is the NUMA topology (`numa::topology()`). With two or more
    /// nodes, one dataset replica is built per node (the primary on the first
    /// node, the rest copied from it) and each replica's buffer is allocated
    /// locally on its node; with zero or one node there is a single shared
    /// dataset, the same as a single-node host.
    ///
    /// `init_threads` is the number of parallel workers used to generate a
    /// dataset's items.
    pub fn new(
        flags: RandomXFlag,
        init_threads: usize,
        nodes: Vec<NodeTopology>,
        mode: RandomXMode,
    ) -> Self {
        let mode = mode.resolve();
        // Light mode has no dataset, so FLAG_FULL_MEM must never reach the VM
        // or the cache: RandomX rejects a full-mem VM without a dataset, and a
        // cache built with the bit set would be the wrong mode for the VMs.
        let flags = if mode.is_light() {
            flags.difference(RandomXFlag::FLAG_FULL_MEM)
        } else {
            flags
        };
        let inner = Arc::new(Mutex::new(None));
        let light_cache: Arc<Mutex<Option<RandomXCache>>> = Arc::new(Mutex::new(None));
        let (request_tx, request_rx) = mpsc::channel();
        let progress = Arc::new((Mutex::new(BuildProgress::default()), Condvar::new()));
        let items = Arc::new(DatasetItems::default());
        // Build generations start at 1; 0 in the progress counters means
        // "no build has resolved yet".
        let next_generation = Arc::new(AtomicU64::new(1));
        let large_pages_fallback = Arc::new(AtomicBool::new(false));
        let jit_fallback = Arc::new(AtomicBool::new(false));

        // Clone the shared state for the loader thread (the originals are
        // kept by the RandomXState returned below).
        let loader_inner = Arc::clone(&inner);
        let loader_progress = Arc::clone(&progress);
        let loader_items = Arc::clone(&items);
        let loader_lp_fallback = Arc::clone(&large_pages_fallback);
        let loader_jit_fallback = Arc::clone(&jit_fallback);
        let loader_nodes = nodes.clone();
        let loader_light_cache = Arc::clone(&light_cache);

        thread::Builder::new()
            .name("randomx-loader".into())
            .spawn(move || {
                Self::loader_thread(
                    request_rx,
                    loader_inner,
                    loader_light_cache,
                    loader_progress,
                    loader_items,
                    loader_lp_fallback,
                    loader_jit_fallback,
                    init_threads,
                    loader_nodes,
                    mode,
                );
            })
            .expect("failed to spawn randomx loader thread");

        RandomXState {
            inner,
            request_tx: Mutex::new(Some(request_tx)),
            next_generation,
            progress,
            items,
            current_seed: Mutex::new(Vec::new()),
            light_cache,
            mode,
            flags,
            large_pages_fallback,
            jit_fallback,
        }
    }

    /// Background thread that receives build requests and produces the
    /// per-node dataset replicas (or refills them on a seed change).
    // Thread body: every parameter is a cloned Arc/topology the loader owns
    // for the process lifetime. Grouping them in a struct would only move the
    // same list one level down.
    #[allow(clippy::too_many_arguments)]
    fn loader_thread(
        request_rx: mpsc::Receiver<BuildRequest>,
        inner: Arc<Mutex<Option<Vec<NodeDataset>>>>,
        light_cache: Arc<Mutex<Option<RandomXCache>>>,
        progress: Arc<(Mutex<BuildProgress>, Condvar)>,
        items: Arc<DatasetItems>,
        large_pages_fallback: Arc<AtomicBool>,
        jit_fallback: Arc<AtomicBool>,
        init_threads: usize,
        nodes: Vec<NodeTopology>,
        mode: RandomXMode,
    ) {
        // Pin the loader to the primary node's cores (best-effort) so the
        // primary's lazily-faulted pages, the 4 KB fallback case, land
        // locally there.
        if let Some(primary) = nodes.first() {
            if let Err(e) = numa::set_thread_affinity(&primary.cpus) {
                debug!(
                    "loader: could not pin loader thread to node {} cpus: {}",
                    primary.id, e
                );
            }
        }

        while let Ok(req) = request_rx.recv() {
            if mode.is_light() {
                // Light mode: one 256 MiB cache, no dataset. The VM reads from
                // the cache directly (~8x slower per hash) and there is
                // nothing to generate on a seed change beyond this cache.
                let cache_flags = req
                    .flags
                    .difference(RandomXFlag::FLAG_LARGE_PAGES)
                    .difference(RandomXFlag::FLAG_FULL_MEM);
                match RandomXCache::new(cache_flags, &req.seed_hash) {
                    Ok(cache) => {
                        info!(
                            "loader: light-mode cache built for seed {}.. (gen {})",
                            hex::encode(&req.seed_hash[..req.seed_hash.len().min(8)]),
                            req.generation
                        );
                        *light_cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(cache);
                        // Same completion bookkeeping as the dataset path:
                        // wakes any wait_for_ready() on this generation.
                        let (lock, cvar) = &*progress;
                        let mut p = lock.lock().unwrap_or_else(|p| p.into_inner());
                        p.mark_completed(req.generation);
                        cvar.notify_all();
                    }
                    Err(e) => {
                        error!("loader: failed to build light-mode cache: {}", e);
                        Self::mark_generation_failed(&progress, req.generation);
                    }
                }
                continue;
            }

            debug!(
                "loader: building dataset for seed {}... (gen {})",
                hex::encode(&req.seed_hash[..req.seed_hash.len().min(8)]),
                req.generation
            );

            // Reuse the currently installed replicas when there are any: a
            // seed change only needs a fresh cache, an in-place refill of the
            // primary, and a re-copy into each replica (no re-allocation), and
            // every buffer pointer stays stable so already-created VMs keep
            // pointing at valid memory.
            let reuse = inner.lock().unwrap_or_else(|p| p.into_inner()).clone();

            let replicas = match reuse {
                Some(existing) => {
                    info!(
                        "loader: refilling {} replica(s) with a fresh seed...",
                        existing.len()
                    );
                    Self::refill_replicas(
                        &existing,
                        &req.seed_hash,
                        req.flags,
                        init_threads,
                        &nodes,
                        &items,
                        &jit_fallback,
                    )
                }
                None => Self::build_replicas(
                    &req.seed_hash,
                    req.flags,
                    init_threads,
                    &nodes,
                    &items,
                    &large_pages_fallback,
                    &jit_fallback,
                ),
            };

            let replicas = match replicas {
                Ok(r) => r,
                Err(e) => {
                    error!("loader: failed to build cache/dataset: {}", e);
                    Self::mark_generation_failed(&progress, req.generation);
                    continue;
                }
            };

            // Install directly into shared state.
            *inner.lock().unwrap_or_else(|p| p.into_inner()) = Some(replicas);

            // Record that this build generation completed, wakes waiters in
            // wait_for_ready() that are blocked on this (or an earlier)
            // generation.
            let (lock, cvar) = &*progress;
            let mut p = lock.lock().unwrap_or_else(|p| p.into_inner());
            p.mark_completed(req.generation);
            cvar.notify_all();
        }
    }

    /// Allocates one dataset buffer for `node`, trying the candidate flag sets
    /// in order (best first). The allocation happens while the process memory
    /// policy is bound to `node` (the `PolicyGuard` reverts it on drop), so
    /// the buffer's huge pages, placed immediately at
    /// `mmap(MAP_HUGETLB|MAP_POPULATE)` time, and any lazily-faulted 4 KB
    /// pages land locally on that socket.
    ///
    /// Returns the buffer plus the flag set it was actually allocated with.
    /// Latches the fallbacks the winning candidate had to drop, so later
    /// allocations (other replicas, rebuilds) skip the doomed attempts.
    fn allocate_replica(
        node: &NodeTopology,
        req_flags: RandomXFlag,
        cache: &RandomXCache,
        large_pages_fallback: &Arc<AtomicBool>,
        jit_fallback: &Arc<AtomicBool>,
    ) -> Result<(RandomXDataset, RandomXFlag), RandomXError> {
        // Latched fallbacks prune candidates that would just repeat a known
        // failure (huge pages unavailable / JIT buffer unallocatable).
        let candidates: Vec<RandomXFlag> = Self::flag_candidates(req_flags)
            .into_iter()
            .filter(|f| {
                !(large_pages_fallback.load(Ordering::Acquire)
                    && f.contains(RandomXFlag::FLAG_LARGE_PAGES))
                    && !(jit_fallback.load(Ordering::Acquire) && f.contains(RandomXFlag::FLAG_JIT))
            })
            .collect();

        let mut last_err: Option<RandomXError> = None;
        for flags in candidates {
            let guard = match numa::bind_to_node(node.id) {
                Ok(g) => Some(g),
                Err(e) => {
                    if cfg!(target_os = "linux") {
                        warn!(
                            "node {}: NUMA binding unavailable ({}); allocating with default placement",
                            node.id, e
                        );
                    } else {
                        debug!("node {}: NUMA binding unsupported ({})", node.id, e);
                    }
                    None
                }
            };

            // Use the error-exposing variant when large pages are requested so the caller
            // surface Win32 error codes (1450/1455 = insufficient physical RAM) in
            // diagnostics instead of a generic "Could not allocate dataset".
            #[cfg(windows)]
            let allocation: Result<RandomXDataset, _> = if flags
                .contains(RandomXFlag::FLAG_LARGE_PAGES)
            {
                RandomXDataset::new_uninitialized_with_err(flags, cache.clone()).map(|(ds, _)| ds)
            } else {
                RandomXDataset::new_uninitialized(flags, cache.clone())
            };
            #[cfg(not(windows))]
            let allocation = RandomXDataset::new_uninitialized(flags, cache.clone());
            drop(guard);
            match allocation {
                Ok(dataset) => {
                    // Latch whichever fallbacks this allocation needed.
                    if req_flags.contains(RandomXFlag::FLAG_LARGE_PAGES)
                        && !flags.contains(RandomXFlag::FLAG_LARGE_PAGES)
                    {
                        large_pages_fallback.store(true, Ordering::Release);
                        warn!(
                            "node {}: 2 MB huge pages unavailable; replica will use 4 KB pages (lower hashrate)",
                            node.id
                        );
                    }
                    if req_flags.contains(RandomXFlag::FLAG_JIT)
                        && !flags.contains(RandomXFlag::FLAG_JIT)
                    {
                        jit_fallback.store(true, Ordering::Release);
                        warn!(
                            "node {}: JIT unavailable; using the interpreted path",
                            node.id
                        );
                    }
                    return Ok((dataset, flags));
                }
                Err(e) => {
                    warn!("node {}: allocation with flags failed ({})", node.id, e);
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            RandomXError::Other("dataset allocation: no flag candidates left".to_string())
        }))
    }

    /// Allocates and fills the full replica set for a fresh seed: the primary
    /// on the first node (generated from a fresh cache), then one copied
    /// replica per additional node.
    ///
    /// The primary is all-or-nothing: if it cannot be allocated at all the
    /// build fails and the next `prepare()` retries. A failed replica is
    /// skipped with a warning instead: that node's VMs then share the primary
    /// replica (cross-socket reads, degraded but functional), which beats
    /// stalling a solo miner on a node that ran out of memory.
    fn build_replicas(
        seed: &[u8],
        req_flags: RandomXFlag,
        init_threads: usize,
        nodes: &[NodeTopology],
        items: &Arc<DatasetItems>,
        large_pages_fallback: &Arc<AtomicBool>,
        jit_fallback: &Arc<AtomicBool>,
    ) -> Result<Vec<NodeDataset>, RandomXError> {
        // The cache is always on regular 4 KB pages (256 MB, the TLB win is
        // negligible and it would drain the shared huge-page pool; see the
        // module docs).
        let cache = RandomXCache::new(req_flags.difference(RandomXFlag::FLAG_LARGE_PAGES), seed)?;

        let primary_node = nodes.first().cloned().unwrap_or_else(|| NodeTopology {
            id: 0,
            cpus: Vec::new(),
        });
        let (primary, _primary_flags) = Self::allocate_replica(
            &primary_node,
            req_flags,
            &cache,
            large_pages_fallback,
            jit_fallback,
        )?;

        // Workers are pinned to the PRIMARY node's CPUs (init_dataset_parallel),
        // so never spawn more of them than that node has cores; sizing from
        // all logical cores oversubscribed node 0 by 2x on multi-socket boxes
        // while node 1 sat idle during every build). An empty CPU
        // list means NUMA topology was unavailable and threads stay unpinned:
        // no cap applies.
        let init_threads = if primary_node.cpus.is_empty() {
            init_threads.max(1)
        } else {
            init_threads.min(primary_node.cpus.len().max(1))
        };
        info!(
            "loader: generating primary dataset on node {} with {} thread(s)...",
            primary_node.id, init_threads
        );
        Self::init_dataset_parallel(&primary, init_threads, &primary_node.cpus, items)?;
        info!("node {}: primary dataset ready", primary_node.id);
        // Verify what page size the dataset actually got; the fork's 1 GiB →
        // 2 MiB → 4 KiB fallback chain is silent, so say it out loud (first
        // hugetlb mapping observed in /proc/self/smaps wins).
        #[cfg(target_os = "linux")]
        if let Some(report) = crate::hugepages::dataset_page_size_report() {
            info!("dataset page size: {}", report);
        }

        let mut replicas = vec![NodeDataset {
            node: primary_node.id,
            dataset: primary,
        }];
        // Parallel replica fill: allocate every non-primary
        // replica and start its copy thread before joining any of them, so the
        // per-node ~2 GB memcpy and page-fault passes run concurrently rather than
        // spawn-join-serially, which made seed-change downtime scale with
        // the node count on multi-socket hosts. Overlapping the copies makes
        // it scale with the slowest node instead of their sum.
        let mut fills: Vec<ReplicaFill> = Vec::new();
        for node in nodes.iter().skip(1) {
            match Self::allocate_replica(
                node,
                req_flags,
                &cache,
                large_pages_fallback,
                jit_fallback,
            ) {
                Ok((dst, _flags)) => {
                    match Self::spawn_replica_fill(&dst, &replicas[0].dataset, node) {
                        Ok(handle) => fills.push((node.clone(), dst, handle)),
                        Err(e) => {
                            warn!(
                            "node {}: replica copy spawn failed ({}); its VMs will share the primary replica",
                            node.id, e
                        );
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "node {}: replica allocation failed ({}); its VMs will share the primary replica",
                        node.id, e
                    );
                }
            }
        }
        for (node, dst, handle) in fills {
            let started = Instant::now();
            match handle.join() {
                Ok(Ok(())) => {
                    info!(
                        "node {}: dataset ready (copied, {:.1}s)",
                        node.id,
                        started.elapsed().as_secs_f64()
                    );
                    replicas.push(NodeDataset {
                        node: node.id,
                        dataset: dst,
                    });
                }
                Ok(Err(e)) => {
                    warn!(
                        "node {}: replica copy failed ({}); its VMs will share the primary replica",
                        node.id, e
                    );
                }
                Err(_) => {
                    warn!(
                        "node {}: replica copy thread panicked; its VMs will share the primary replica",
                        node.id
                    );
                }
            }
        }
        Ok(replicas)
    }

    /// Spawns (WITHOUT joining) the copy of the fully-initialized primary
    /// buffer into `dst` (already allocated on `node`) on a dedicated thread
    /// pinned to the node's cores, so lazily-faulted destination pages (the
    /// 4 KB fallback case) land locally on that socket.
    ///
    /// Returning the raw handle lets the caller start every node's copy
    /// thread before joining any, so the ~2 GB memcpys overlap across
    /// sockets instead of running back-to-back. Join
    /// outcomes map to the same three cases a synchronous
    /// `fill_replica` produced: `Ok(Ok(()))` = copied, `Ok(Err(e))` = copy
    /// error, `Err(_)` = copy thread panicked.
    fn spawn_replica_fill(
        dst: &RandomXDataset,
        src: &RandomXDataset,
        node: &NodeTopology,
    ) -> Result<thread::JoinHandle<Result<(), RandomXError>>, RandomXError> {
        let dst = dst.clone();
        let src = src.clone();
        let node = node.clone();
        thread::Builder::new()
            .name(format!("dataset-copy-node{}", node.id))
            .spawn(move || {
                let _ = numa::set_thread_affinity(&node.cpus);
                dst.copy_from(&src)
            })
            .map_err(|e| {
                // Spawn failure (thread limit / OOM) is a retryable build
                // error, not an invariant; the caller treats it as "this
                // node shares the primary replica".
                RandomXError::Other(format!("failed to spawn dataset copy thread: {e}"))
            })
    }

    /// Rebuilds the replica set in place for a new seed: the primary's items
    /// are regenerated from a fresh cache, then each replica is re-copied.
    /// Every buffer pointer stays stable, so VMs linked to the buffers see
    /// the new data automatically. Any failure fails the whole generation;
    /// the miner skips the job and the next `prepare()` retries. Note the
    /// swap-on-success only preserves the CONTAINER: the refill mutates the
    /// buffers in place, so after a mid-refill failure the installed replicas
    /// may hold partially-refilled data under the previous seed tag, not the
    /// previous seed's contents. The retry re-runs the full refill from the
    /// new seed's cache, which overwrites every page, so the data is correct
    /// again before mining resumes on it.
    fn refill_replicas(
        replicas: &[NodeDataset],
        seed: &[u8],
        req_flags: RandomXFlag,
        init_threads: usize,
        nodes: &[NodeTopology],
        items: &Arc<DatasetItems>,
        jit_fallback: &Arc<AtomicBool>,
    ) -> Result<Vec<NodeDataset>, RandomXError> {
        // The cache is always on regular 4 KB pages (the LP bit is never
        // passed to cache allocation), and in the same (JIT or interpreted)
        // mode the dataset set was built in; the JIT fallback latch records
        // any downgrade the original build needed.
        let mut cache_flags = req_flags.difference(RandomXFlag::FLAG_LARGE_PAGES);
        if jit_fallback.load(Ordering::Acquire) {
            cache_flags.remove(RandomXFlag::FLAG_JIT);
        }
        let cache = RandomXCache::new(cache_flags, seed)?;

        let primary = &replicas[0];
        // Keep the same buffer: swap in the new seed's cache, then refill the
        // items in place, so every VM still linked to this buffer sees the new
        // data.
        primary.dataset.reinit_with_cache(&cache)?;
        let primary_cpus = nodes
            .iter()
            .find(|n| n.id == primary.node)
            .map(|n| n.cpus.clone())
            .unwrap_or_default();
        info!(
            "loader: regenerating primary dataset (node {}) with {} thread(s)...",
            primary.node, init_threads
        );
        Self::init_dataset_parallel(&primary.dataset, init_threads, &primary_cpus, items)?;

        // Re-copy every replica from the refreshed primary.
        let mut out = Vec::with_capacity(replicas.len());
        out.push(NodeDataset {
            node: primary.node,
            dataset: primary.dataset.clone(),
        });
        // Re-copy every replica from the refreshed primary: all copy threads
        // spawned first, then joined, so the ~2 GB memcpys overlap across
        // sockets instead of running back-to-back. The `?`s
        // preserve the abort-on-first-error semantics.
        let mut fills = Vec::with_capacity(replicas.len() - 1);
        for replica in &replicas[1..] {
            let node = nodes
                .iter()
                .find(|n| n.id == replica.node)
                .cloned()
                .unwrap_or_else(|| NodeTopology {
                    id: replica.node,
                    cpus: Vec::new(),
                });
            let handle = Self::spawn_replica_fill(&replica.dataset, &primary.dataset, &node)?;
            fills.push((replica, handle));
        }
        for (replica, handle) in fills {
            match handle.join() {
                Ok(result) => result?,
                Err(_) => {
                    return Err(RandomXError::Other(
                        "dataset copy thread panicked".to_string(),
                    ));
                }
            }
            out.push(NodeDataset {
                node: replica.node,
                dataset: replica.dataset.clone(),
            });
        }
        Ok(out)
    }

    /// Initializes the dataset's items across `threads` worker threads, each
    /// on a disjoint slice, pinned to
    /// `cpus` (best-effort) so lazily-faulted pages land on the dataset's
    /// node. `threads` of 1 degrades to a single pass.
    fn init_dataset_parallel(
        dataset: &RandomXDataset,
        threads: usize,
        cpus: &[usize],
        items: &Arc<DatasetItems>,
    ) -> Result<(), RandomXError> {
        let item_count = RandomXDataset::count()?;
        let n = threads.max(1).min(item_count as usize);
        let base = item_count / n as u32;
        let rem = item_count % n as u32;
        // Publish the build size before any work starts, so a waiter that reads
        // a partial count still has the denominator for its percentage.
        items.begin(u64::from(item_count));

        let mut start = 0u32;
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            let len = base + if (i as u32) < rem { 1 } else { 0 };
            let ds = dataset.clone();
            let cpus = cpus.to_vec();
            let progress = Arc::clone(items);
            handles.push(
                thread::Builder::new()
                    .name(format!("dataset-init-{}", i))
                    .spawn(move || {
                        let _ = numa::set_thread_affinity(&cpus);
                        // Chunk the slice so the counter moves during a long
                        // build: 8 updates per thread, one relaxed add each, so
                        // the atomic traffic is negligible next to init_range's
                        // own work.
                        let chunk = (len / 8).max(1);
                        let mut done = 0u32;
                        while done < len {
                            let take = chunk.min(len - done);
                            ds.init_range(start + done, take)?;
                            done += take;
                            progress.done.fetch_add(u64::from(take), Ordering::Relaxed);
                        }
                        Ok(())
                    })
                    // Spawn failure (thread limit / OOM) is a retryable build
                    // error, not an invariant; the caller treats Err as
                    // "retry later".
                    .map_err(|e| {
                        RandomXError::Other(format!("failed to spawn dataset init thread: {e}"))
                    })?,
            );
            start += len;
        }

        let mut err: Option<RandomXError> = None;
        for h in handles {
            if err.is_none() {
                err = match h.join() {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e),
                    Err(_) => Some(RandomXError::Other(
                        "dataset init thread panicked".to_string(),
                    )),
                };
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Called when a new job arrives with a potentially new seed_hash.
    ///
    /// Returns `Ready` only when a dataset set for `seed_hash` has finished
    /// building, or `Loading(gen)`: the build is in progress (caller waits),
    /// or a fresh build was just requested because the previous one failed
    /// (caller waits for that one). The caller must wait for the returned
    /// generation before mining a template whose seed changed. Returns
    /// `LoaderDead` if the loader thread is gone and no further build can run;
    /// the caller must stop with a clear error.
    pub fn prepare(&self, seed_hash: &[u8]) -> PrepareStatus {
        let seed_tag = hex::encode(&seed_hash[..seed_hash.len().min(8)]);
        let mut current_seed = self.current_seed.lock().unwrap_or_else(|p| p.into_inner());

        // If a ready dataset for this seed already exists, reuse it.
        if *current_seed == *seed_hash {
            let latest = self
                .next_generation
                .load(Ordering::SeqCst)
                .saturating_sub(1);
            let p = self.progress.0.lock().unwrap_or_else(|p| p.into_inner());
            if p.completed >= latest {
                return PrepareStatus::Ready;
            }
            let failed = p.failed >= latest;
            drop(p);

            if failed {
                // The build for this seed already failed (e.g. OOM). Request a
                // retry so the miner recovers instead of re-waiting on a build
                // that will never come.
                info!(
                    "Build (gen {}) for seed {}.. failed; requesting a retry",
                    latest, seed_tag
                );
                return match self.request_build(seed_hash) {
                    Some(gen) => PrepareStatus::Loading(gen),
                    None => self.loader_dead(&seed_tag),
                };
            }

            // Still in flight (e.g. the caller timed out waiting last time).
            debug!(
                "Build (gen {}) for seed {}.. still in flight",
                latest, seed_tag
            );
            return PrepareStatus::Loading(latest);
        }

        // Seed changed (or first job): kick off a build on the background
        // thread.
        debug!(
            "Seed hash changed ({}..), requesting dataset build",
            seed_tag
        );
        match self.request_build(seed_hash) {
            Some(generation) => {
                // Update the seed so repeated prepare() calls don't re-request
                // a build for the same seed.
                *current_seed = seed_hash.to_vec();
                PrepareStatus::Loading(generation)
            }
            None => self.loader_dead(&seed_tag),
        }
    }

    /// The loader channel is closed: no dataset will ever become ready.
    /// Clears any replicas built earlier so `dataset_for_node()` reports an
    /// empty result for them; serving the old-seed dataset would make every share
    /// rejected with no error anywhere) and tells the caller to stop.
    fn loader_dead(&self, seed_tag: &str) -> PrepareStatus {
        *self.inner.lock().unwrap_or_else(|p| p.into_inner()) = None;
        error!(
            "Dataset loader is unavailable; cannot build a dataset for seed {}..",
            seed_tag
        );
        PrepareStatus::LoaderDead
    }

    /// Request a dataset build for `seed_hash` on the loader thread.
    ///
    /// Returns the build's generation on success, or `None` if the loader
    /// channel is closed (the loader thread is gone and no build can ever
    /// run).
    fn request_build(&self, seed_hash: &[u8]) -> Option<u64> {
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let sent = if let Some(tx) = self
            .request_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            tx.send(BuildRequest {
                flags: self.flags,
                seed_hash: seed_hash.to_vec(),
                generation,
            })
            .is_ok()
        } else {
            debug!("Loader channel closed, build skipped");
            false
        };
        sent.then_some(generation)
    }

    /// Get the seed_hash that produced the current dataset.
    pub fn current_seed(&self) -> Vec<u8> {
        self.current_seed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// A clone of the replica local to NUMA `node`, or the primary's when
    /// the node has no replica of its own (allocation there failed).
    ///
    /// `None` if no build has ever completed.
    pub fn dataset_for_node(&self, node: u32) -> Option<RandomXDataset> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let replicas = guard.as_ref()?;
        replicas
            .iter()
            .find(|r| r.node == node)
            .or_else(|| replicas.first())
            .map(|r| r.dataset.clone())
    }

    /// The light-mode cache, shared by every VM. `None` in fast mode, or
    /// before a cache for the current seed has been built.
    pub fn cache(&self) -> Option<RandomXCache> {
        self.light_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// True when this state was created in light mode (no dataset exists, and
    /// none will: the VMs hash out of the cache).
    pub fn is_light(&self) -> bool {
        self.mode.is_light()
    }

    /// The ids of the nodes that have a ready replica, the primary first
    /// (empty until the first build completes). Light mode reports a single
    /// pseudo-node once its cache exists: there is one cache for the machine,
    /// and callers use emptiness as the "nothing is ready yet" signal.
    pub fn node_ids(&self) -> Vec<u32> {
        if self.is_light() {
            return if self.cache().is_some() {
                vec![0]
            } else {
                Vec::new()
            };
        }
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .flatten()
            .map(|r| r.node)
            .collect()
    }

    /// Block until the build with the given generation resolves (completes,
    /// fails, or the timeout elapses). Pass a shutdown flag to return
    /// `WaitOutcome::Cancelled` promptly if the miner is being stopped.
    pub fn wait_for_ready(
        &self,
        target_generation: u64,
        timeout_secs: u64,
        shutdown: Option<&AtomicBool>,
    ) -> WaitOutcome {
        wait_for_generation(
            &self.progress,
            &self.items,
            target_generation,
            Duration::from_secs(timeout_secs),
            shutdown,
        )
    }

    /// True once a build has fallen back to regular 4 KB pages because the
    /// host has no free huge pages (latched for the life of the process).
    /// Linux/Windows only; other platforms never surface this warning, so
    /// the accessor is dead there (the latch itself still works in the
    /// loader thread; see the field's doc).
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    pub fn large_pages_fallback(&self) -> bool {
        self.large_pages_fallback.load(Ordering::Acquire)
    }

    /// True once a build has fallen back to the interpreted (non-JIT) path
    /// because the JIT code buffer could not be allocated (latched for the
    /// life of the process).
    pub fn jit_fallback(&self) -> bool {
        self.jit_fallback.load(Ordering::Acquire)
    }

    /// Flags to create VMs with: the requested flags minus `FLAG_LARGE_PAGES`,
    /// and minus `FLAG_JIT` if the loader latched the JIT fallback.
    ///
    /// This is the FALLBACK/base flag set, not the VM-creation path:
    /// [`vm_flag_candidates`](fn.vm_flag_candidates.html) layers
    /// `FLAG_LARGE_PAGES` back on as the preferred candidate, so scratchpads
    /// Large pages are attempted first; the rationale below only applies when
    /// the LP candidate fails to allocate and the base candidate is used.
    /// On a tight huge-page pool a per-thread huge scratchpad could starve
    /// the VM allocation after the dataset replicas have claimed the rest;
    /// with LP unavailable the VMs run with regular 4 KB scratchpads.
    ///
    /// Stripping `FLAG_JIT` after a fallback keeps the VM mode consistent
    /// with the cache/dataset: a JIT VM requires a JIT-built cache, so if the
    /// loader fell back to the interpreted build, the VMs must too.
    pub fn effective_flags(&self) -> RandomXFlag {
        let mut f = self.flags.difference(RandomXFlag::FLAG_LARGE_PAGES);
        if self.jit_fallback.load(Ordering::Acquire) {
            f = f.difference(RandomXFlag::FLAG_JIT);
        }
        f
    }

    /// VM-creation flag candidates, best first: `effective_flags()` gives the
    /// base with `FLAG_LARGE_PAGES` added (so the 2 MB scratchpad lands on a
    /// single 2 MiB huge page, one dTLB entry per thread),
    /// then the base without it. A VM whose huge-page scratchpad cannot be
    /// allocated falls back to the second candidate (512 regular 4 KB pages,
    /// functional but with more TLB/L3 pressure), so a tight huge-page pool
    /// degrades per-VM instead of failing VM creation.
    ///
    /// The candidates are only distinct when `FLAG_LARGE_PAGES` was
    /// requested (it is, by default). The JIT fallback latch applies to both
    /// candidates; the VM mode must match how the cache/dataset were built.
    pub fn vm_flag_candidates(&self) -> Vec<RandomXFlag> {
        let base = self.effective_flags();
        if self.flags.contains(RandomXFlag::FLAG_LARGE_PAGES) {
            vec![base | RandomXFlag::FLAG_LARGE_PAGES, base]
        } else {
            vec![base]
        }
    }

    /// Test-visible view of [`Self::flag_candidates`], which lets the mining
    /// module assert engine-required flags (e.g. RandomX v2's `FLAG_V2`)
    /// survive the fallback ladder.
    #[cfg(test)]
    pub fn flag_candidates_for_test(flags: RandomXFlag) -> Vec<RandomXFlag> {
        Self::flag_candidates(flags)
    }

    /// Fallback flag candidates for a build, best first: the requested flags,
    /// then with `FLAG_LARGE_PAGES` dropped, then with `FLAG_JIT` dropped,
    /// then both. Large pages are dropped before JIT because JIT mode speeds
    /// up both dataset generation and hashing, while huge pages only improve
    /// TLB behavior, so a JIT build on regular pages beats an interpreted
    /// build on huge pages.
    fn flag_candidates(flags: RandomXFlag) -> Vec<RandomXFlag> {
        let has_lp = flags.contains(RandomXFlag::FLAG_LARGE_PAGES);
        let has_jit = flags.contains(RandomXFlag::FLAG_JIT);
        let mut v = vec![flags];
        if has_lp {
            v.push(flags.difference(RandomXFlag::FLAG_LARGE_PAGES));
        }
        if has_jit {
            v.push(flags.difference(RandomXFlag::FLAG_JIT));
        }
        if has_lp && has_jit {
            v.push(
                flags
                    .difference(RandomXFlag::FLAG_LARGE_PAGES)
                    .difference(RandomXFlag::FLAG_JIT),
            );
        }
        v
    }

    /// Record a failed build generation and wake its waiters, so the next
    /// `prepare()` for the same seed requests a retry instead of waiting on
    /// a build that will never finish.
    fn mark_generation_failed(progress: &Arc<(Mutex<BuildProgress>, Condvar)>, generation: u64) {
        let (lock, cvar) = &**progress;
        let mut p = lock.lock().unwrap_or_else(|p| p.into_inner());
        p.mark_failed(generation);
        cvar.notify_all();
    }
}

/// Block until the build with `target_generation` resolves (completes or
/// fails), `timeout` elapses, or a shutdown is requested. Both resolution
/// outcomes wake the waiter; a shutdown returns `Cancelled` promptly.
///
/// Extracted as a free function so the generation-wait logic can be
/// unit-tested without building a real (multi-GB) RandomX dataset.
fn wait_for_generation(
    progress: &Arc<(Mutex<BuildProgress>, Condvar)>,
    items: &DatasetItems,
    target_generation: u64,
    timeout: Duration,
    shutdown: Option<&AtomicBool>,
) -> WaitOutcome {
    let start = Instant::now();
    let mut last_log = Instant::now();
    // Last percentage step reported, and the sample its ETA was measured from.
    // A step is 10%, so a build prints at most ten progress lines.
    let mut printed_step = 0u64;
    let mut sample: Option<(u64, Instant)> = None;

    loop {
        // A shutdown request (Ctrl+C) must interrupt the wait promptly rather
        // than block until the timeout elapses.
        if let Some(s) = shutdown {
            if s.load(Ordering::Relaxed) {
                info!(
                    "Dataset wait (gen {}) interrupted by shutdown request",
                    target_generation
                );
                return WaitOutcome::Cancelled;
            }
        }

        {
            let (lock, cvar) = &**progress;
            let p = lock.lock().unwrap_or_else(|p| p.into_inner());
            if p.completed >= target_generation {
                let total = items.total.load(Ordering::Relaxed);
                if total > 0 {
                    crate::console::info_dim(&format!("dataset build 100% ({total} items)"));
                }
                return WaitOutcome::Completed;
            }
            if p.failed >= target_generation {
                return WaitOutcome::Failed;
            }
            drop(p);

            let elapsed = start.elapsed();
            if elapsed >= timeout {
                warn!(
                    "Dataset build (gen {}) not resolved after {}s",
                    target_generation,
                    timeout.as_secs()
                );
                return WaitOutcome::TimedOut;
            }

            // Percentage and ETA, one line per 10% step: enough to show the
            // build is advancing without burying the console in updates. The
            // rate comes from the previous step, so the estimate settles after
            // the first one; a waiter that joins mid-build still gets a
            // percentage immediately, because the loader publishes the total
            // before it starts.
            let total = items.total.load(Ordering::Relaxed);
            let done = items.done.load(Ordering::Relaxed);
            if total > 0 && done > 0 {
                let step = done.saturating_mul(10) / total;
                if step > printed_step {
                    printed_step = step;
                    let now = Instant::now();
                    let eta = match sample {
                        Some((d, t)) if done > d => {
                            let secs = now.duration_since(t).as_secs_f64().max(0.001);
                            Some((total - done) as f64 / ((done - d) as f64 / secs))
                        }
                        _ => None,
                    };
                    sample = Some((done, now));
                    let pct = step * 10;
                    let line = match eta {
                        Some(left) if left >= 1.0 => format!(
                            "dataset build {pct}% ({done}/{total} items, about {left:.0} s left)"
                        ),
                        _ => format!("dataset build {pct}% ({done}/{total} items)"),
                    };
                    crate::console::info_dim(&line);
                }
            }

            // Log progress every 15 seconds so the user knows something is
            // happening.
            if last_log.elapsed().as_secs() >= 15 {
                let elapsed = elapsed.as_secs();
                info!("Still building dataset... ({:.0}s)", elapsed);
                last_log = Instant::now();
            }

            // Bound each condvar wait to 500 ms so the shutdown flag is
            // re-checked frequently even if no build-progress notification
            // arrives. Poison recovery: a poisoned progress
            // lock means the loader panicked mid-build; the loop's condition
            // check (and the failed flag) is what decides, so recover and keep
            // waiting rather than aborting the miner. wait_timeout reports
            // timeouts in the Ok tuple; only poisoning lands here as Err.
            let slice = (timeout - elapsed).min(Duration::from_millis(500));
            let (_guard, _timeout) = cvar
                .wait_timeout(lock.lock().unwrap_or_else(|p| p.into_inner()), slice)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use randomx_rs::RandomXVM;

    fn fresh_progress() -> Arc<(Mutex<BuildProgress>, Condvar)> {
        Arc::new((Mutex::new(BuildProgress::default()), Condvar::new()))
    }

    /// Resolve a generation (completed or failed) and notify waiters,
    /// mirroring what the loader thread does when a build finishes.
    fn signal_resolved(
        progress: &Arc<(Mutex<BuildProgress>, Condvar)>,
        generation: u64,
        failed: bool,
    ) {
        let (lock, cvar) = &**progress;
        let mut p = lock.lock().unwrap();
        if failed {
            p.mark_failed(generation);
        } else {
            p.mark_completed(generation);
        }
        cvar.notify_all();
    }

    /// Test for the stale-latch bug: completing an earlier build
    /// generation must not satisfy a wait for a later one. A bool latch
    /// (`done == true` after the first build) made `wait_for_ready` return
    /// immediately on every subsequent seed change, so the miner
    /// re-initialized onto the stale dataset and mined the new template with
    /// the wrong (old-seed) dataset.
    #[test]
    fn earlier_generation_does_not_satisfy_later_wait() {
        let progress = fresh_progress();

        // Nothing has resolved: a wait for generation 2 must time out.
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_millis(50),
                None
            ),
            WaitOutcome::TimedOut,
            "wait for gen 2 returned early when nothing had resolved"
        );

        // Generation 1 completes (e.g. the initial build finished). This must
        // not satisfy a wait for generation 2, which is where the previous
        // bool latch incorrectly returned true.
        signal_resolved(&progress, 1, false);
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_millis(50),
                None
            ),
            WaitOutcome::TimedOut,
            "wait for gen 2 returned early when only gen 1 had completed (stale-latch bug)"
        );

        // Generation 2 completes: now the wait must succeed.
        signal_resolved(&progress, 2, false);
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_secs(1),
                None
            ),
            WaitOutcome::Completed,
            "wait for gen 2 did not return after gen 2 completed"
        );
    }

    /// A wait whose target has already been completed must return
    /// immediately.
    #[test]
    fn wait_returns_immediately_when_target_already_completed() {
        let progress = Arc::new((
            Mutex::new(BuildProgress {
                completed: 5,
                failed: 0,
            }),
            Condvar::new(),
        ));
        let start = Instant::now();
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                3,
                Duration::from_secs(1),
                None
            ),
            WaitOutcome::Completed
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "already-satisfied wait should return promptly, not block"
        );
    }

    /// A failed build must wake waiters for that generation with a `Failed`
    /// outcome, and a failure of an EARLIER generation must not satisfy a
    /// later wait; so `prepare()` retries the failed build instead of
    /// re-waiting on it forever.
    #[test]
    fn failed_generation_reports_failed() {
        let progress = fresh_progress();

        // Nothing resolved yet: the wait times out.
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_millis(50),
                None
            ),
            WaitOutcome::TimedOut
        );

        // An earlier failure must not satisfy a wait for generation 2.
        signal_resolved(&progress, 1, true);
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_millis(50),
                None
            ),
            WaitOutcome::TimedOut,
            "earlier failure must not satisfy a later wait"
        );

        // Generation 2 fails: the wait must report it as Failed.
        signal_resolved(&progress, 2, true);
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_secs(1),
                None
            ),
            WaitOutcome::Failed,
            "wait must report a failed build as Failed"
        );
    }

    /// A shutdown request must interrupt the wait promptly with `Cancelled`,
    /// even though the build never resolves and the timeout is far in the
    /// future, so Ctrl+C doesn't leave the miner blocked in the dataset
    /// wait.
    #[test]
    fn shutdown_flag_cancels_the_wait() {
        let progress = fresh_progress();
        let shutdown = Arc::new(AtomicBool::new(false));

        // No shutdown yet: a wait with a long timeout must not return early.
        // (50 ms timeout to keep the test fast; the flag is still false.)
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_millis(50),
                Some(&shutdown)
            ),
            WaitOutcome::TimedOut
        );

        // Now request shutdown: the wait must return Cancelled well before
        // the (1 s) timeout elapses.
        shutdown.store(true, Ordering::Relaxed);
        let start = Instant::now();
        assert_eq!(
            wait_for_generation(
                &progress,
                &DatasetItems::default(),
                2,
                Duration::from_secs(1),
                Some(&shutdown)
            ),
            WaitOutcome::Cancelled,
            "a set shutdown flag must cancel the wait"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "cancelled wait should return promptly, not wait out the timeout"
        );
    }

    /// `effective_flags` is the BASE VM candidate: it must always strip
    /// `FLAG_LARGE_PAGES` (the huge-page variant is offered separately,
    /// first, by `vm_flag_candidates`; see the test below). Every other
    /// flag (FULL_MEM, JIT, HARD_AES, Argon2 impl bits) must survive so the
    /// VM stays fully functional, and the result must be independent of
    /// whether the huge-pages fallback is latched.
    #[test]
    fn effective_flags_always_strip_large_pages() {
        let requested = RandomXFlag::get_recommended_flags()
            | RandomXFlag::FLAG_FULL_MEM
            | RandomXFlag::FLAG_LARGE_PAGES;
        let state = RandomXState::new(requested, 1, Vec::new(), RandomXMode::Fast);

        // No fallback yet: FLAG_LARGE_PAGES is still stripped (VMs never use
        // huge pages).
        assert!(!state.large_pages_fallback());
        let effective = state.effective_flags();
        assert!(!effective.contains(RandomXFlag::FLAG_LARGE_PAGES));
        assert!(effective.contains(RandomXFlag::FLAG_FULL_MEM));
        assert_eq!(
            effective,
            requested.difference(RandomXFlag::FLAG_LARGE_PAGES)
        );

        // With the fallback latched: identical result (the flag was already
        // stripped).
        state.large_pages_fallback.store(true, Ordering::Release);
        assert!(state.large_pages_fallback());
        assert_eq!(
            state.effective_flags(),
            requested.difference(RandomXFlag::FLAG_LARGE_PAGES)
        );

        // With the JIT fallback latched: FLAG_JIT is stripped too, so VMs are
        // created in the same (interpreted) mode as the cache/dataset.
        state.jit_fallback.store(true, Ordering::Release);
        assert!(state.jit_fallback());
        assert!(!state.effective_flags().contains(RandomXFlag::FLAG_JIT));
    }

    /// `vm_flag_candidates` must offer the huge-page scratchpad first (one
    /// 2 MiB page = one dTLB entry) and the 4 KB base
    /// second, with FULL_MEM and (absent a latch) JIT surviving in both.
    /// When large pages were never requested there is exactly one candidate.
    #[test]
    fn vm_flag_candidates_prefer_large_pages() {
        let requested = RandomXFlag::get_recommended_flags()
            | RandomXFlag::FLAG_FULL_MEM
            | RandomXFlag::FLAG_LARGE_PAGES
            | RandomXFlag::FLAG_JIT;
        let state = RandomXState::new(requested, 1, Vec::new(), RandomXMode::Fast);

        let c = state.vm_flag_candidates();
        assert_eq!(c.len(), 2, "large pages requested: two candidates");
        assert!(c[0].contains(RandomXFlag::FLAG_LARGE_PAGES));
        assert!(!c[1].contains(RandomXFlag::FLAG_LARGE_PAGES));
        assert!(c[0].contains(RandomXFlag::FLAG_FULL_MEM));
        assert!(c[1].contains(RandomXFlag::FLAG_FULL_MEM));
        assert!(c[0].contains(RandomXFlag::FLAG_JIT));
        assert!(c[1].contains(RandomXFlag::FLAG_JIT));

        // JIT fallback latched: neither candidate may carry FLAG_JIT (the VM
        // mode must match the cache/dataset build mode), but the large-page
        // scratchpad is still offered first.
        state.jit_fallback.store(true, Ordering::Release);
        let c = state.vm_flag_candidates();
        assert_eq!(c.len(), 2);
        assert!(c[0].contains(RandomXFlag::FLAG_LARGE_PAGES));
        assert!(!c[0].contains(RandomXFlag::FLAG_JIT));
        assert!(!c[1].contains(RandomXFlag::FLAG_LARGE_PAGES));
        assert!(!c[1].contains(RandomXFlag::FLAG_JIT));

        // Large pages never requested: a single base candidate.
        let state2 = RandomXState::new(
            RandomXFlag::get_recommended_flags() | RandomXFlag::FLAG_FULL_MEM,
            1,
            Vec::new(),
            RandomXMode::Fast,
        );
        let c2 = state2.vm_flag_candidates();
        assert_eq!(c2.len(), 1);
        assert!(!c2[0].contains(RandomXFlag::FLAG_LARGE_PAGES));
    }

    /// `flag_candidates` must list the requested flags first, then
    /// progressively stripped fallbacks (large pages dropped before JIT),
    /// deduplicated.
    #[test]
    fn flag_candidates_order_and_dedup() {
        let base = RandomXFlag::get_recommended_flags();
        // Note: get_recommended_flags() already includes FLAG_JIT.
        let no_jit = base.difference(RandomXFlag::FLAG_JIT);
        let full = base | RandomXFlag::FLAG_FULL_MEM | RandomXFlag::FLAG_LARGE_PAGES;

        // Both optional flags set: 4 candidates, best first.
        let c = RandomXState::flag_candidates(full);
        assert_eq!(c.len(), 4);
        assert_eq!(c[0], full);
        assert_eq!(c[1], full.difference(RandomXFlag::FLAG_LARGE_PAGES));
        assert_eq!(c[2], full.difference(RandomXFlag::FLAG_JIT));
        assert_eq!(
            c[3],
            full.difference(RandomXFlag::FLAG_LARGE_PAGES)
                .difference(RandomXFlag::FLAG_JIT)
        );

        // Only one optional flag set: 2 candidates.
        let lp_only = no_jit | RandomXFlag::FLAG_LARGE_PAGES;
        let c2 = RandomXState::flag_candidates(lp_only);
        assert_eq!(
            c2,
            vec![lp_only, lp_only.difference(RandomXFlag::FLAG_LARGE_PAGES)]
        );

        // No optional flags: the requested flags only (no duplicates).
        let c3 = RandomXState::flag_candidates(no_jit);
        assert_eq!(c3, vec![no_jit]);
    }

    /// Light mode end to end at the state-machine level: a cache is built and
    /// usable, no dataset exists, and a VM bound to that cache hashes.
    ///
    /// This test matters: the failure modes here (FLAG_FULL_MEM
    /// left on, a VM created against a missing dataset) surface only at runtime,
    /// on a path that lives or dies by the cache being present and shared.
    #[test]
    fn light_mode_builds_a_cache_and_a_vm_hashes_against_it() {
        let flags = RandomXFlag::get_recommended_flags()
            | RandomXFlag::FLAG_FULL_MEM
            | RandomXFlag::FLAG_JIT;
        let nodes = vec![NodeTopology {
            id: 0,
            cpus: vec![0],
        }];
        let state = RandomXState::new(flags, 1, nodes, RandomXMode::Light);
        assert!(state.is_light());

        // Nothing is ready before the first build.
        assert!(state.cache().is_none());
        assert!(state.node_ids().is_empty());

        let seed = [7u8; 32];
        let gen = match state.prepare(&seed) {
            PrepareStatus::Loading(g) => g,
            _ => panic!("first prepare must kick off a build"),
        };
        assert_eq!(
            state.wait_for_ready(gen, 60, None),
            WaitOutcome::Completed,
            "the light-mode cache must build"
        );
        assert!(
            matches!(state.prepare(&seed), PrepareStatus::Ready),
            "second prepare must report Ready for the same seed"
        );
        let cache = state.cache().expect("cache installed");
        // No dataset, ever: the fast path must not be reachable here.
        assert!(state.dataset_for_node(0).is_none());
        assert_eq!(
            state.node_ids(),
            vec![0],
            "one pseudo-node for the shared cache"
        );

        // A VM created the way create_vms does it (cache, no dataset) hashes,
        // and hashes deterministically.
        let vm = RandomXVM::new(
            flags.difference(RandomXFlag::FLAG_FULL_MEM),
            Some(cache),
            None,
        )
        .expect("light-mode VM creation");
        let input = [1u8; 76];
        let a = vm.calculate_hash(&input).expect("hash");
        let b = vm.calculate_hash(&input).expect("hash");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
