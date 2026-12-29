// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! NUMA topology discovery, per-node memory binding, and thread pinning.
//!
//! On a multi-socket machine each NUMA node gets a full LOCAL replica of the
//! ~2 GiB RandomX dataset: the replica
//! for node N is allocated while the process memory policy is bound to node
//! N, and the mining threads that hash against it are pinned to that node's
//! cores. Every dataset read and scratchpad access is then local DRAM.
//!
//! The alternative, one shared dataset spread across nodes
//! (`MPOL_INTERLEAVE`, the earlier approach), leaves ~50% of every
//! socket's random dataset reads AND scratchpad cache lines on the remote
//! socket, at ~2x latency. RandomX hashing is memory-latency bound, so that
//! halves both sockets' effective rate and a second NUMA node adds almost no
//! hashrate. Per-node replicas fix that.
//!
//! Everything here is best-effort and never fatal: a failed syscall just
//! means the dataset lands on one node and threads are unpinned, and mining
//! continues.

//! Memory policy mode constants from <numaif.h>.
//!
//!   MPOL_DEFAULT = 0   allocate on the node of the faulting CPU (the kernel
//!                      default, restored by `reset_policy()`)
//!   MPOL_BIND    = 2   allocate only on the nodes named in the mask

/// Parse a NUMA node directory name (`node0`, `node3`, ...) to its numeric id.
///
/// `/sys/devices/system/node` also holds non-node entries (`online`,
/// `possible`, `power`, ...): those must not count as nodes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_node_id(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("node")?;
    let id: u32 = digits.parse().ok()?;
    // Sanity: node ids on x86 are small; a huge "id" means a malformed entry.
    (id <= 4096).then_some(id)
}

/// Parse a Linux cpulist string (`"0-95,128-223"`, or a bare `"42"`) into a
/// sorted, deduplicated core list.
///
/// Malformed parts are skipped individually; a single bad part must not
/// discard the whole node's core list (topology info is best-effort).
/// Core ids above 1 million are treated as malformed and skipped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_cpulist(s: &str) -> Vec<usize> {
    const MAX_SANITY_CPU: usize = 1_000_000;
    let mut cpus: Vec<usize> = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((lo_s, hi_s)) => {
                match (lo_s.trim().parse::<usize>(), hi_s.trim().parse::<usize>()) {
                    (Ok(lo), Ok(hi)) if lo <= hi && hi <= MAX_SANITY_CPU => cpus.extend(lo..=hi),
                    _ => {} // malformed or inverted range; skip this part only
                }
            }
            None => {
                if let Ok(core) = part.parse::<usize>() {
                    if core <= MAX_SANITY_CPU {
                        cpus.push(core);
                    }
                }
            }
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

/// One NUMA node: its id plus the (sorted) cores attached to it.
///
/// The core ids are platform-local:
/// - Linux: the kernel's global logical CPU numbers (sysfs `cpulist`).
/// - Windows: a global ordinal across processor groups, defined as
///   `group_index * 64 + bit_position_in_group_mask` (see the `win`
///   submodule). A thread
///   on Windows lives in exactly one group, so a cpus list spanning multiple
///   groups is pinned best-effort to the first cpu's group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTopology {
    pub id: u32,
    pub cpus: Vec<usize>,
}

/// Discover the machine's NUMA topology.
///
/// Linux: one `NodeTopology` per `node<N>` directory under
/// `/sys/devices/system/node`, with the core list read from the node's
/// `cpulist` file, sorted by node id. A node whose `cpulist` cannot be read
/// still appears (with an empty core list); memory can still be bound to
/// it; only thread pinning there degrades.
///
/// Windows: `GetLogicalProcessorInformationEx(RelationNumaNodeEx)`, one
/// `NodeTopology` per NUMA node, with its cores expanded from the node's
/// group masks into global ordinals (processor-group aware: on a machine
/// with more than 64 logical processors, groups split the cores and each
/// node's mask is per group). Falls back to `RelationNumaNode` on kernels
/// that predate the Ex form.
///
/// Returns an empty vec when the topology is unavailable; callers treat
/// that as "unknown topology" and fall back to the single shared dataset
/// a single-node host uses.
pub fn topology() -> Vec<NodeTopology> {
    #[cfg(target_os = "windows")]
    {
        win::numa_nodes()
            .into_iter()
            .map(|n| NodeTopology {
                id: n.number,
                cpus: n.ordinals,
            })
            .collect()
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut nodes: Vec<NodeTopology> = Vec::new();
        let entries = match std::fs::read_dir("/sys/devices/system/node") {
            Ok(entries) => entries,
            Err(_) => return nodes,
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let id = match parse_node_id(&entry.file_name().to_string_lossy()) {
                Some(id) => id,
                None => continue, // online / possible / power / ...
            };
            let cpulist = std::fs::read_to_string(entry.path().join("cpulist")).unwrap_or_default();
            nodes.push(NodeTopology {
                id,
                cpus: parse_cpulist(&cpulist),
            });
        }
        nodes.sort_by_key(|n| n.id);
        nodes
    }
}

/// CPU brand string from CPUID leaves `0x80000002..0x80000004` (the standard
/// processor brand string), whitespace-trimmed. Empty string when the CPU
/// does not expose extended leaves (rare on x86-64). Used as the stable
/// fingerprint component for stored tuning verdicts; see `[tuning]` in
/// config.toml. macOS uses sysctl instead (see below) so Intel and Apple
/// Silicon share one brand source; this CPUID path serves Linux/Windows.
#[cfg(all(target_arch = "x86_64", not(target_os = "macos")))]
pub fn cpu_brand() -> String {
    use std::arch::x86_64::__cpuid_count;
    // The brand string is only valid when leaf 0x80000000's max extended
    // leaf covers 0x80000004.
    #[allow(unused_unsafe)]
    let ext_max = unsafe { __cpuid_count(0x8000_0000, 0) }.eax;
    if ext_max < 0x8000_0004 {
        return String::new();
    }
    let mut raw = [0u8; 48];
    for (i, leaf) in [0x8000_0002u32, 0x8000_0003, 0x8000_0004]
        .iter()
        .enumerate()
    {
        #[allow(unused_unsafe)]
        let r = unsafe { __cpuid_count(*leaf, 0) };
        for (j, v) in [r.eax, r.ebx, r.ecx, r.edx].iter().enumerate() {
            let off = i * 16 + j * 4;
            raw[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(48);
    String::from_utf8_lossy(&raw[..end]).trim().to_string()
}

/// macOS exposes the CPU brand via sysctl on both Intel and Apple Silicon;
/// one source for both architectures (no CPUID needed; none exists on ARM).
#[cfg(target_os = "macos")]
pub fn cpu_brand() -> String {
    macos_sysctl_string("machdep.cpu.brand_string")
}

/// Other non-x86 platforms have no brand string: empty fingerprint field.
#[cfg(all(not(target_arch = "x86_64"), not(target_os = "macos")))]
pub fn cpu_brand() -> String {
    String::new()
}

/// Per-L3 (per-CCX on Zen) CPU groups covering the given cpu list.
///
/// Parses `/sys/devices/system/cpu/cpu<N>/cache/index3/shared_cpu_list`:
/// every cpu sharing an L3 instance lists the same set, so grouping by that
/// string yields one entry per L3 instance (per CCX). Returns `None` when
/// the platform has no usable sysfs cache info, or when all cpus share a
/// single L3 (no placement decision to make). Returns `None` too when the
/// discovered groups don't exactly partition `cpus` (partial/odd sysfs),
/// callers must never silently drop or duplicate a cpu.
pub fn l3_groups(cpus: &[usize]) -> Option<Vec<Vec<usize>>> {
    if cpus.is_empty() {
        return None;
    }
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for &cpu in cpus {
        let list = std::fs::read_to_string(format!(
            "/sys/devices/system/cpu/cpu{cpu}/cache/index3/shared_cpu_list"
        ))
        .ok()?;
        let list = list.trim().to_string();
        if list.is_empty() {
            return None;
        }
        let g = groups.entry(list.clone()).or_insert_with(|| {
            order.push(list.clone());
            Vec::new()
        });
        g.push(cpu);
    }
    if order.len() <= 1 {
        return None;
    }
    let out: Vec<Vec<usize>> = order
        .into_iter()
        .map(|k| groups.remove(&k).unwrap_or_default())
        .collect();
    // Exact partition check: every input cpu appears exactly once.
    let total: usize = out.iter().map(Vec::len).sum();
    (total == cpus.len()).then_some(out)
}

/// Spread `cpus` across `groups` round-robin, keeping within-group order,
/// so consecutively assigned VMs land on alternating L3 instances. Only
/// valid when `groups` exactly partitions `cpus` (see [`l3_groups`]).
pub fn interleave_groups(cpus: &[usize], groups: &[Vec<usize>]) -> Vec<usize> {
    let total: usize = groups.iter().map(Vec::len).sum();
    let covered: std::collections::HashSet<usize> = groups.iter().flatten().copied().collect();
    if groups.len() <= 1 || total != cpus.len() || covered.len() != cpus.len() {
        return cpus.to_vec();
    }
    let mut iters: Vec<std::vec::IntoIter<usize>> =
        groups.iter().cloned().map(Vec::into_iter).collect();
    let mut out = Vec::with_capacity(cpus.len());
    'fill: loop {
        for it in iters.iter_mut() {
            match it.next() {
                Some(c) => out.push(c),
                None => continue,
            }
        }
        if out.len() == cpus.len() {
            break 'fill;
        }
    }
    out
}

/// One representative logical CPU per PHYSICAL core from `cpus`.
///
/// SMT siblings share a physical core; running two RandomX VMs on the two
/// siblings of one core loses L1/L2/L3 capacity per thread (the classic
/// Zen ~30% per-thread loss). This picks the lowest-numbered logical CPU of
/// each sibling group, so a caller that assigns at most one VM per
/// representative keeps every VM on a distinct physical core.
///
/// Returns `None` when sibling information is unavailable on this platform
/// (unknown topology): the caller falls back to a round-robin over the
/// raw `cpus` list. An empty input yields an empty
/// vec (not None: "no cores" is a valid answer).
///
/// - Linux: group the node's CPUs by `/sys/devices/system/cpu/cpuN/topology/
///   core_id` (unique per physical core within a socket). Any unreadable
///   entry → `None` (best-effort: never pin on partial information, because
///   a partially-grouped list could still stack VMs on siblings).
/// - Windows: `GetLogicalProcessorInformationEx(RelationProcessorCore)`:
///   each record's group mask covers exactly one physical core's siblings;
///   the representative is the lowest set bit expanded to a global ordinal.
///   No records → `None`.
pub fn physical_core_representatives(cpus: &[usize]) -> Option<Vec<usize>> {
    if cpus.is_empty() {
        return Some(Vec::new());
    }
    #[cfg(target_os = "windows")]
    {
        let reps = win::physical_core_ordinals()?;
        let set: std::collections::HashSet<usize> = cpus.iter().copied().collect();
        let filtered: Vec<usize> = reps.into_iter().filter(|c| set.contains(c)).collect();
        // The caller's list should be a subset of the machine's cores; if
        // none of the discovered physical cores intersect it, the topology
        // sources disagree, so fall back rather than pin blindly.
        (!filtered.is_empty()).then_some(filtered)
    }
    #[cfg(not(target_os = "windows"))]
    {
        // Group by core_id; representative = lowest logical CPU in the group.
        let mut groups: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
        for &cpu in cpus {
            let core_id: u64 = std::fs::read_to_string(format!(
                "/sys/devices/system/cpu/cpu{cpu}/topology/core_id"
            ))
            .ok()?
            .trim()
            .parse()
            .ok()?;
            groups
                .entry(core_id)
                .and_modify(|e| *e = (*e).min(cpu))
                .or_insert(cpu);
        }
        Some(groups.into_values().collect())
    }
}

/// Machine fingerprint for tuning-verdict staleness: (CPU brand, physical
/// core count, logical core count). A stored verdict only applies while all
/// three match the running machine: a config copied to a different box (or
/// an SMT/firmware change) must not silently apply another machine's
/// placement. Best-effort: counts are 0 when the topology is unavailable,
/// which never matches a stored verdict. macOS has no /sys; physical core
/// count comes from sysctl (`hw.physicalcpu`) and the brand string from
/// `machdep.cpu.brand_string` (both Intel and Apple Silicon).
/// Total logical processors on the machine, counting every Windows processor
/// group. `std::thread::available_parallelism()` reports only the calling
/// process's group there (64 max), so a machine the OS split into several
/// groups looks half its real size; that silently capped the auto VM policy
/// at 64 threads on >64-logical-processor hosts. Every other platform has a
/// single group, so the two agree and this is just a passthrough.
pub fn total_logical_processors() -> usize {
    #[cfg(target_os = "windows")]
    {
        // System-wide group table from GetLogicalProcessorInformationEx: a
        // process confined to one group still sees every group's mask.
        let total: usize = win::groups()
            .iter()
            .map(|g| g.active_mask.count_ones() as usize)
            .sum();
        if total > 0 {
            return total;
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0)
}

pub fn topology_fingerprint() -> (String, usize, usize) {
    let logical = total_logical_processors();
    #[cfg(target_os = "macos")]
    let physical = macos_sysctl_int("hw.physicalcpu");
    #[cfg(not(target_os = "macos"))]
    let physical = topology()
        .iter()
        .map(|n| physical_core_representatives(&n.cpus).map_or(n.cpus.len(), |v| v.len()))
        .sum();
    (cpu_brand(), physical, logical)
}

/// Read a sysctl integer on macOS (`hw.physicalcpu` etc.), 0 when the key
/// is missing or the call fails.
#[cfg(target_os = "macos")]
fn macos_sysctl_int(name: &str) -> usize {
    let c_name = match std::ffi::CString::new(name) {
        Ok(c) => c,
        Err(_) => return 0,
    };
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    if unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            &mut val as *mut _ as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return 0;
    }
    val.max(0) as usize
}

/// Read a sysctl string on macOS (`machdep.cpu.brand_string`), empty when
/// the key is missing or the call fails.
#[cfg(target_os = "macos")]
fn macos_sysctl_string(name: &str) -> String {
    let c_name = match std::ffi::CString::new(name) {
        Ok(c) => c,
        Err(_) => return String::new(),
    };
    let mut buf = [0u8; 256];
    let mut len = buf.len();
    if unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            buf.as_mut_ptr() as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..len])
        .trim_end_matches('\0')
        .to_string()
}

/// Restores the previous state on drop, and pairs with [`bind_to_node`] so an
/// early return (or panic) between the bind and the allocation can never
/// leave the binding in place.
///
/// Linux: restores the kernel default memory policy.
/// Windows: restores the thread's previous group affinity (the bind was a
/// thread pin, see [`bind_to_node`]).
pub struct PolicyGuard {
    /// Windows only: the thread's previous `GROUP_AFFINITY`, captured when
    /// the bind pinned the thread to the node's cores.
    #[cfg(target_os = "windows")]
    prev_affinity: Option<windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY>,
}

impl Drop for PolicyGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let _ = reset_policy();
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(prev) = self.prev_affinity.take() {
                let _ = win::set_group_affinity(&prev);
            }
        }
    }
}

/// Bind allocations to a single NUMA node for the guard's lifetime.
///
/// Linux: sets the process memory policy to `MPOL_BIND` on `node`: the
/// dataset's `mmap(MAP_HUGETLB|MAP_POPULATE)` places its pages immediately
/// under the current policy. Dropping the guard (end of scope, early return,
/// panic) restores the default policy.
///
/// Windows: there is no process memory policy, so the bind pins the CURRENT
/// thread to the node's cores (one group, best-effort). Windows places
/// physical pages on the node of the faulting or allocating core (first
/// touch), so the ~2 GiB dataset replica allocated (and lazily faulted) while
/// pinned lands locally on that node. MEM_LARGE_PAGES commits eagerly and
/// follows the same placement. Dropping the guard restores the thread's
/// group affinity.
///
/// `node` is the node's actual id (not a positional index), so gapped
/// numbering on ARM/SBSA/POWER boards (e.g. only `node0` + `node3`) names
/// the real node.
pub fn bind_to_node(node: u32) -> Result<PolicyGuard, std::io::Error> {
    #[cfg(target_os = "linux")]
    {
        set_policy(2 /* MPOL_BIND */, Some(node))?;
        Ok(PolicyGuard {})
    }

    #[cfg(target_os = "windows")]
    {
        win::bind_thread_to_node(node)
    }

    // Other platforms (e.g. macOS): no NUMA memory policy exists, and
    // topology() is empty there anyway, so callers never reach this.
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = node;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "NUMA node binding requires Linux (set_mempolicy)",
        ))
    }
}

/// Restore the kernel default memory policy (pages allocated on the node of
/// the CPU that faulted them). No-op on Windows (nothing process-global was
/// changed; the Windows bind is a thread affinity, restored by its guard).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn reset_policy() -> Result<(), std::io::Error> {
    #[cfg(target_os = "linux")]
    {
        set_policy(0 /* MPOL_DEFAULT */, None)
    }
    #[cfg(target_os = "windows")]
    {
        Ok(())
    }
    // Other platforms (e.g. macOS): nothing process-global was ever changed.
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn set_policy(mode: libc::c_int, node: Option<u32>) -> Result<(), std::io::Error> {
    // Build the nodemask for the single bound node (or a NULL mask for
    // MPOL_DEFAULT, where the mask is ignored).
    let mask: Vec<libc::c_ulong> = match node {
        Some(id) => {
            let words = (id as usize) / 64 + 1;
            let mut m = vec![0; words];
            m[(id as usize) / 64] |= 1 << (id % 64);
            m
        }
        None => Vec::new(),
    };
    // maxnode convention (exercised on this kernel by the interleave path):
    // interleave path): maxnode is the nodemask length in bits the kernel
    // reads; `highest_id + 2` is a safe over-specification (one more bit
    // than strictly needed): a mask {0,1} works with maxnode 3, though 2
    // would already cover both nodes. It is safe for MPOL_BIND too: the
    // explicit mask still selects the node.
    let maxnode = node.map(|id| id as libc::c_long + 2).unwrap_or(0);

    let rc = unsafe {
        libc::syscall(
            libc::SYS_set_mempolicy,
            mode as libc::c_long,
            if mask.is_empty() {
                std::ptr::null_mut()
            } else {
                mask.as_ptr() as *mut libc::c_void
            },
            maxnode,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Pin the CURRENT thread to the given cores.
///
/// Best effort: on failure the thread simply runs wherever the scheduler
/// puts it. Cores beyond `CPU_SETSIZE` are skipped, because the kernel's
/// cpuset type cannot name them.
#[cfg(target_os = "linux")]
pub fn set_thread_affinity(cpus: &[usize]) -> Result<(), std::io::Error> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &cpu in cpus {
        if cpu < (libc::CPU_SETSIZE as usize) {
            unsafe { libc::CPU_SET(cpu, &mut set) };
        }
    }
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Read back the current thread's allowed core set (for verification/logging).
#[cfg(target_os = "linux")]
pub fn get_thread_affinity() -> Vec<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc != 0 {
        return Vec::new();
    }
    (0..(libc::CPU_SETSIZE as usize))
        .filter(|i| unsafe { libc::CPU_ISSET(*i, &set) })
        .collect()
}

/// Other platforms (e.g. macOS): no per-core pinning API is available:
/// libc does not expose `pthread_setaffinity_np`/`cpu_set_t` for darwin, and
/// Mach's `THREAD_AFFINITY_POLICY` only assigns affinity *tags* (0–15), not
/// core bitmasks. Return a clear error instead of faking success: every call
/// site treats this as best-effort ("mining unpinned") and continues; the OS
/// scheduler places the threads, at a small hashrate cost.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn set_thread_affinity(_cpus: &[usize]) -> Result<(), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "thread pinning requires Linux (sched_setaffinity) or Windows \
         (SetThreadGroupAffinity); not available on this platform",
    ))
}

/// Other platforms (e.g. macOS): no affinity to read back: empty set.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn get_thread_affinity() -> Vec<usize> {
    Vec::new()
}

/// Windows: pin the CURRENT thread to the given core ordinals.
///
/// A Windows thread lives in exactly ONE processor group, so `SetThreadAffinityMask`
/// (the plain affinity API) cannot name cores in other groups. The group-aware
/// call is `SetThreadGroupAffinity`, and it accepts exactly one group: cores
/// beyond the first cpu's group are dropped silently (best-effort; per-VM
/// pinning always passes a single core, so the hot path is exact).
#[cfg(target_os = "windows")]
pub fn set_thread_affinity(cpus: &[usize]) -> Result<(), std::io::Error> {
    let Some(affinity) = win::affinity_from_ordinals(cpus) else {
        // Nothing to pin (empty list); leave the thread as it is.
        return Ok(());
    };
    win::set_group_affinity(&affinity).map(|_| ())
}

/// Windows: the current thread's allowed cores, expanded from its group's
/// mask into global ordinals (only the thread's own group is visible,
/// Windows cannot express a cross-group affinity).
#[cfg(target_os = "windows")]
pub fn get_thread_affinity() -> Vec<usize> {
    match win::get_group_affinity() {
        Some(ga) => (0..64usize)
            .filter(|bit| ga.Mask & (1usize << bit) != 0)
            .map(|bit| win::ordinal(ga.Group, bit as u32))
            .collect(),
        None => Vec::new(),
    }
}

/// Windows helper for the MSR backend: pin the current thread to a single
/// logical processor (global ordinal), so the WinRing0 driver's RDMSR/WRMSR
/// (which act on the current core) hit the intended one. A 1 ms yield
/// after the pin lets the thread actually migrate before the access.
#[cfg(target_os = "windows")]
pub fn pin_current_to_cpu(cpu: usize) {
    let _ = set_thread_affinity(&[cpu]);
    std::thread::sleep(std::time::Duration::from_millis(1));
}

/// Windows: every online logical processor across all processor groups, as
/// global ordinals (`group_index * 64 + mask_bit`). Used by the MSR backend
/// to enumerate its per-core targets.
#[cfg(target_os = "windows")]
pub fn all_cpu_ordinals() -> Vec<usize> {
    win::all_cpu_ordinals()
}

/// Per-thread L3 cache requirement for RandomX mining.
///
/// 2 MiB per thread: the actively-used scratchpad footprint (L0–L2), plus headroom.
const PER_THREAD_L3_KB: u64 = 2_048; // 2 MiB per thread

/// See [`PER_THREAD_L3_KB`].
fn per_thread_l3_kb() -> u64 {
    PER_THREAD_L3_KB
}

/// AMD Zen4/5 exclusive-L2 capacity extra: on newer Zen parts the L3 is
/// EXCLUSIVE, so each core's private L2 can also back RandomX scratchpad
/// lines. The credit is `min(L2/2, scratchpad)` per L2 group, gated on L3
/// exclusivity (CPUID leaf 0x8000001D: CacheInclusive == 0) and vendor/arch
/// (Zen4 = family 0x19 model 0x61/0x75, Zen5 = family 0x1A).
///
/// Effect: a Zen4 CCX (8 cores × 1 MiB L2, 32 MiB L3) fits 18 rather than
/// 16 RandomX threads ((32M + 4M)/2M vs 32M/2M); without the term the
/// no-verdict auto heuristic under-counts capacity and can argue for fewer
/// VMs than the real optimum. The `--bench-sweep` verdict supersedes this
/// heuristic wherever one exists; this only sharpens the fallback.
///
/// Linux-only today (sysfs cache walk + CPUID). Windows returns no extra,
/// the heuristic there behaves as before (never smaller), so this can only
/// ever add capacity on Windows, never remove it.
/// Per-slice pure math: Σ over the slice's L2 instances of
/// `min(L2/2, per-thread scratchpad)`. Linux-only live caller (the sysfs
/// walker below); kept compiled under test on every target so the formula
/// stays unit-tested everywhere.
#[cfg(any(target_os = "linux", test))]
fn l2_extras_for_slice(l2_kb: &[u64]) -> u64 {
    let per_thread = per_thread_l3_kb();
    l2_kb
        .iter()
        .map(|&l2| std::cmp::min(l2 / 2, per_thread))
        .sum()
}

/// Decode (family, model) from CPUID leaf 1 on AMD parts
/// (vendor "AuthenticAMD" checked here), or `None` elsewhere.
#[cfg(target_os = "linux")]
fn amd_family_model() -> Option<(u32, u32)> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    use std::arch::x86_64::__cpuid_count;
    #[allow(unused_unsafe)]
    let leaf0 = unsafe { __cpuid_count(0, 0) };
    let vendor_bytes = [
        leaf0.ebx as u8,
        (leaf0.ebx >> 8) as u8,
        (leaf0.ebx >> 16) as u8,
        (leaf0.ebx >> 24) as u8,
        leaf0.edx as u8,
        (leaf0.edx >> 8) as u8,
        (leaf0.edx >> 16) as u8,
        (leaf0.edx >> 24) as u8,
        leaf0.ecx as u8,
        (leaf0.ecx >> 8) as u8,
        (leaf0.ecx >> 16) as u8,
        (leaf0.ecx >> 24) as u8,
    ];
    if vendor_bytes != *b"AuthenticAMD" {
        return None;
    }
    #[allow(unused_unsafe)]
    let leaf1 = unsafe { __cpuid_count(1, 0) };
    let family = ((leaf1.eax >> 8) & 0xF) + ((leaf1.eax >> 20) & 0xFF);
    let model = (((leaf1.eax >> 16) & 0xF) << 4) | ((leaf1.eax >> 4) & 0xF);
    Some((family, model))
}

/// Zen4/Zen5 gate: family 0x19 model 0x61 or 0x75 (consumer
/// Zen4: Raphael / Hawk Point), or any family 0x1A (Zen5). Unknown Zen4
/// models (Genoa/Phoenix …) intentionally get NO extra: a conservative
/// miss that can only under-count, never over-count capacity; the
/// bench-sweep covers those boxes empirically.
#[cfg(target_os = "linux")]
fn is_zen45_exclusive_l3() -> bool {
    let Some((family, model)) = amd_family_model() else {
        return false;
    };
    ((family == 0x19) && (model == 0x61 || model == 0x75)) || (family == 0x1A)
}

/// L3 inclusivity from CPUID leaf 0x8000001D (AMD extended cache topology):
/// find the level-3 cache's descriptor and return whether it is EXCLUSIVE
/// (EDX bit 1 = CacheInclusive == 0). `None` when the leaf is absent or no
/// L3 descriptor exists.
#[cfg(target_os = "linux")]
fn l3_is_exclusive_cpuid() -> Option<bool> {
    if !cfg!(target_arch = "x86_64") {
        return None;
    }
    use std::arch::x86_64::__cpuid_count;
    // Up to 64 subleaves is far more than any CPU exposes; stop at type 0.
    for subleaf in 0..64u32 {
        #[allow(unused_unsafe)]
        let leaf = unsafe { __cpuid_count(0x8000_001D, subleaf) };
        let cache_type = leaf.eax & 0x1F;
        if cache_type == 0 {
            return None; // end of the cache descriptor list
        }
        let level = (leaf.eax >> 5) & 0x7;
        if level == 3 {
            return Some((leaf.edx & 0x2) == 0);
        }
    }
    None
}

/// Sum the exclusive-L2 extra over the machine's L3 slices (KiB), 0 when
/// the platform/arch does not qualify (see [`is_zen45_exclusive_l3`] and
/// [`l3_is_exclusive_cpuid`]). Walks sysfs: one entry per unique L3
/// instance (deduped by `shared_cpu_list`, same trick as
/// [`total_l3_cache_kb_sysfs`]); an L2 instance (index2) contributes only
/// when its cpu set is fully contained in an L3 instance's cpu set: the
/// sysfs equivalent of hwloc's cache-tree containment.
#[cfg(target_os = "linux")]
fn exclusive_l2_extra_kb() -> u64 {
    if !is_zen45_exclusive_l3() {
        return 0;
    }
    if l3_is_exclusive_cpuid() != Some(true) {
        return 0;
    }

    // Collect unique cache instances as (cpu-set, size-KiB) per level.
    let mut l3s: Vec<(Vec<usize>, u64)> = Vec::new();
    let mut l2s: Vec<(Vec<usize>, u64)> = Vec::new();
    let cpu_dir = match std::fs::read_dir("/sys/devices/system/cpu") {
        Ok(d) => d,
        Err(_) => return 0,
    };
    for cpu_entry in cpu_dir.filter_map(|e| e.ok()) {
        let cache_dir = cpu_entry.path().join("cache");
        let cache_entries = match std::fs::read_dir(&cache_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for index_entry in cache_entries.filter_map(|e| e.ok()) {
            let p = index_entry.path();
            let level: u32 = std::fs::read_to_string(p.join("level"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            if level != 2 && level != 3 {
                continue;
            }
            // Unique instance key: shared_cpu_list (always present for
            // shared caches; a private per-core cache lists just that cpu).
            let list = match std::fs::read_to_string(p.join("shared_cpu_list")) {
                Ok(s) => s.trim().to_string(),
                Err(_) => continue,
            };
            let size_kb = match std::fs::read_to_string(p.join("size"))
                .ok()
                .and_then(|s| parse_cache_size_kb(s.trim()))
            {
                Some(kb) => kb,
                None => continue,
            };
            let cpus = parse_cpulist(&list);
            if cpus.is_empty() {
                continue;
            }
            let bucket = if level == 3 { &mut l3s } else { &mut l2s };
            if !bucket.iter().any(|(existing, _)| *existing == cpus) {
                bucket.push((cpus, size_kb));
            }
        }
    }

    let mut extra = 0u64;
    for (l3_cpus, _) in &l3s {
        let mut slice_l2s: Vec<u64> = Vec::new();
        for (l2_cpus, l2_kb) in &l2s {
            if l2_cpus.iter().all(|c| l3_cpus.contains(c)) {
                slice_l2s.push(*l2_kb);
            }
        }
        extra += l2_extras_for_slice(&slice_l2s);
    }
    extra
}

/// Version of [`exclusive_l2_extra_kb`] for non-Linux targets: no sysfs
/// walk, no extra (the heuristic behaves exactly as before there).
#[cfg(not(target_os = "linux"))]
fn exclusive_l2_extra_kb() -> u64 {
    0
}

/// Read the total system L3 cache size (in KiB).
///
/// Tries sysfs first (Linux), which enumerates every L3 instance on
/// multi-CCD/CCX processors and sums them. Falls back to CPUID
/// ([`total_l3_cache_kb_cpuid`]) which reports only the local CCX's L3
/// and under-counts on multi-CCD parts (e.g. 16 MiB on a 192 MiB EPYC).
///
/// Returns `None` when neither source is available. Callers should treat
/// that as "no cap" and use all available cores.
pub fn total_l3_cache_kb() -> Option<u64> {
    if cfg!(target_os = "linux") {
        if let Some(kb) = total_l3_cache_kb_sysfs() {
            return Some(kb);
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(kb) = win::total_l3_cache_kb() {
        return Some(kb);
    }
    total_l3_cache_kb_cpuid()
}

/// Read the total system L3 cache size (in KiB) from sysfs.
///
/// `/sys/devices/system/cpu/cpu*/cache/index*` exposes one directory per
/// cache level per CPU. Each L3 instance appears under every CPU that
/// shares it, so the walk dedups by cache `id` (or `shared_cpu_list` when
/// absent) and sum the unique instances' sizes.
///
/// On a 12-CCX EPYC, CPUID reports 16 MiB (one CCX) while sysfs sees all
/// 12 × 16 = 192 MiB: this function returns the true total.
fn total_l3_cache_kb_sysfs() -> Option<u64> {
    let mut total_kb: u64 = 0;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    let cpu_dir = std::fs::read_dir("/sys/devices/system/cpu").ok()?;
    for cpu_entry in cpu_dir.filter_map(|e| e.ok()) {
        let cache_dir = cpu_entry.path().join("cache");
        let cache_entries = match std::fs::read_dir(&cache_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for index_entry in cache_entries.filter_map(|e| e.ok()) {
            let p = index_entry.path();

            let level: u32 = std::fs::read_to_string(p.join("level"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            if level != 3 {
                continue;
            }

            // Dedup by cache id, or shared_cpu_list when id is unavailable.
            let key = match std::fs::read_to_string(p.join("id")) {
                Ok(s) => s.trim().to_string(),
                Err(_) => match std::fs::read_to_string(p.join("shared_cpu_list")) {
                    Ok(s) => s.trim().to_string(),
                    Err(_) => continue,
                },
            };
            if !seen.insert(key) {
                continue;
            }

            if let Ok(size_str) = std::fs::read_to_string(p.join("size")) {
                if let Some(kb) = parse_cache_size_kb(&size_str) {
                    total_kb += kb;
                }
            }
        }
    }

    (total_kb > 0).then_some(total_kb)
}

/// Parse a sysfs cache `size` string ("16384K", "16M", "1G") into KiB.
fn parse_cache_size_kb(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num_part, unit) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(pos) => s.split_at(pos),
        None => (s, ""), // no unit suffix; assume KiB
    };
    let n: u64 = num_part.parse().ok()?;
    let mult: u64 = match unit.trim() {
        "K" | "kB" | "KB" | "" => 1,
        "M" | "MB" => 1024,
        "G" | "GB" => 1024 * 1024,
        _ => return None,
    };
    Some(n * mult)
}

/// CPUID-based L3 cache size (KiB): reports the local CCX's L3, not the
/// total. Used only as a fallback when sysfs is unavailable.
///
/// AMD: leaf `0x80000006`, `EBX[31:16]`: L3 cache size in KB for one CCX.
/// Intel: not implemented; returns `None`.
#[cfg(target_arch = "x86_64")]
fn total_l3_cache_kb_cpuid() -> Option<u64> {
    use std::arch::x86_64::__cpuid_count;

    // Leaf 0: get vendor string from EBX:EDX:EAX (3 × 4 bytes).
    // `__cpuid_count` is unsafe on older std (newer std relaxed it); explicit
    // unsafe blocks keep this compiling on the declared MSRV (1.88) and on
    // toolchains where the intrinsic is already safe (the allow is inert
    // there).
    #[allow(unused_unsafe)]
    let leaf0 = unsafe { __cpuid_count(0, 0) };
    let vendor_bytes = [
        leaf0.ebx as u8,
        (leaf0.ebx >> 8) as u8,
        (leaf0.ebx >> 16) as u8,
        (leaf0.ebx >> 24) as u8,
        leaf0.edx as u8,
        (leaf0.edx >> 8) as u8,
        (leaf0.edx >> 16) as u8,
        (leaf0.edx >> 24) as u8,
        leaf0.ecx as u8,
        (leaf0.ecx >> 8) as u8,
        (leaf0.ecx >> 16) as u8,
        (leaf0.ecx >> 24) as u8,
    ];
    if vendor_bytes != *b"AuthenticAMD" {
        return None; // not AMD; no cap implemented for other vendors yet
    }

    // Leaf 0x8000_0006: EBX[31:16] = L3 cache size in KB (AMD Zen and later).
    #[allow(unused_unsafe)]
    let leaf = unsafe { __cpuid_count(0x8000_0006, 0) };
    Some(((leaf.ebx >> 16) & 0xFFFF) as u64)
}

/// Non-x86 platforms have no CPUID; no L3 fallback.
#[cfg(not(target_arch = "x86_64"))]
fn total_l3_cache_kb_cpuid() -> Option<u64> {
    None
}

/// Cap `max_vms` to the number of threads that fit within available L3 cache.
///
/// Reads total system L3 and divides by the fixed per-thread estimate
/// ([`per_thread_l3_kb`]). If the ceiling is lower than
/// `max_vms`, returns the capped value plus an explanation string for logging;
/// otherwise returns `(max_vms, None)`.
///
/// Returns `(max_vms, None)`, meaning no cap, when the total L3 size cannot be
/// read (or, for the CPUID fallback, the vendor is not AMD); the caller
/// then uses `max_vms` as-is.
pub fn effective_max_vms(max_vms: usize) -> (usize, Option<String>) {
    let l3_kb = match total_l3_cache_kb() {
        Some(kb) => kb,
        None => return (max_vms, None), // no CPUID; no cap
    };
    let extra_kb = exclusive_l2_extra_kb();
    let max_threads = l3_capped_threads(l3_kb, extra_kb);
    if max_threads < max_vms {
        if extra_kb > 0 {
            let msg = format!(
                "L3 cache {:.0} MiB + Zen4/5 exclusive-L2 extra {:.0} MiB limits efficient threads to {}; capping max_randomx_vms from {} to {}",
                l3_kb as f64 / 1024.0,
                extra_kb as f64 / 1024.0,
                max_threads,
                max_vms,
                max_threads,
            );
            (max_threads, Some(msg))
        } else {
            let msg = format!(
                "L3 cache {:.0} MiB limits efficient threads to {}; capping max_randomx_vms from {} to {}",
                l3_kb as f64 / 1024.0,
                max_threads,
                max_vms,
                max_threads,
            );
            (max_threads, Some(msg))
        }
    } else {
        (max_vms, None)
    }
}

/// Pure capacity math behind [`effective_max_vms`]: total L3 plus the
/// Zen4/5 exclusive-L2 extra, divided by the per-thread scratchpad budget.
fn l3_capped_threads(l3_kb: u64, extra_kb: u64) -> usize {
    ((l3_kb + extra_kb) / per_thread_l3_kb()) as usize
}

// ── Windows internals ──────────────────────────────────────────────────────
//
// Processor-group-aware topology and affinity. The one concept to keep
// straight: a Windows thread lives in exactly ONE processor group, and
// affinity masks are per-group. Everything here speaks in global ordinals
// (`group_index * 64 + bit_in_group_mask`) so callers can treat cores as a
// flat list like Linux; any call whose cores span several groups degrades
// best-effort to the first core's group (a thread physically cannot span).

#[cfg(target_os = "windows")]
mod win {
    use windows_sys::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationCache, RelationGroup, RelationNumaNode,
        RelationNumaNodeEx, RelationProcessorCore, CACHE_RELATIONSHIP, GROUP_AFFINITY,
        GROUP_RELATIONSHIP, NUMA_NODE_RELATIONSHIP, PROCESSOR_RELATIONSHIP,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, GetThreadGroupAffinity, SetThreadGroupAffinity,
    };

    /// One kernel processor group: its index and the mask of its online
    /// logical processors (bit i = logical processor i within the group).
    #[derive(Debug, Clone, Copy)]
    pub struct GroupInfo {
        pub index: u16,
        pub active_mask: usize,
    }

    /// Global ordinal for a logical processor: `group * 64 + bit`.
    pub fn ordinal(group: u16, bit: u32) -> usize {
        group as usize * 64 + bit as usize
    }

    /// Inverse of [`ordinal`].
    pub fn ordinal_parts(o: usize) -> (u16, u32) {
        ((o / 64) as u16, (o % 64) as u32)
    }

    fn query(relation: i32) -> Option<Vec<u8>> {
        unsafe {
            let mut len: u32 = 0;
            // First call with a NULL buffer: fails with the required size.
            GetLogicalProcessorInformationEx(relation, std::ptr::null_mut(), &mut len);
            if len == 0 {
                return None;
            }
            // The records contain usize fields, so allocate 8-byte aligned.
            let mut aligned = vec![0u64; (len as usize).div_ceil(8)];
            let buf = aligned.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX;
            let rc = GetLogicalProcessorInformationEx(relation, buf, &mut len);
            if rc == 0 {
                return None;
            }
            Some(std::slice::from_raw_parts(buf as *const u8, len as usize).to_vec())
        }
    }

    /// Walk the variable-length record array returned for `relation`.
    fn for_each_entry(relation: i32, mut f: impl FnMut(&SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)) {
        let Some(data) = query(relation) else {
            return;
        };
        let mut off = 0usize;
        while off + 8 <= data.len() {
            let e = unsafe {
                &*(data.as_ptr().add(off) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)
            };
            let size = e.Size as usize;
            if size == 0 {
                break;
            }
            f(e);
            off += size;
        }
    }

    /// The machine's processor groups (cached: the kernel's group layout is
    /// fixed for the process lifetime unless CPUs hotplug, which Windows
    /// handles by returning a fresh result anyway).
    pub fn groups() -> &'static [GroupInfo] {
        static GROUPS: std::sync::OnceLock<Vec<GroupInfo>> = std::sync::OnceLock::new();
        GROUPS.get_or_init(|| {
            let mut out: Vec<GroupInfo> = Vec::new();
            for_each_entry(RelationGroup, |e| {
                let g: &GROUP_RELATIONSHIP = unsafe { &e.Anonymous.Group };
                let active = g.ActiveGroupCount.max(1) as usize;
                for i in 0..active {
                    // GroupInfo is declared [1] but really holds up to
                    // MaximumGroupCount entries; indexing past the declared
                    // bound deliberately (same layout as the kernel struct).
                    let info = unsafe { *g.GroupInfo.as_ptr().add(i) };
                    out.push(GroupInfo {
                        index: i as u16,
                        active_mask: info.ActiveProcessorMask,
                    });
                }
            });
            out
        })
    }

    /// One NUMA node: kernel node number + its cores as global ordinals.
    pub struct WinNode {
        pub number: u32,
        pub ordinals: Vec<usize>,
    }

    fn push_node(e: &SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, out: &mut Vec<WinNode>) {
        let n: &NUMA_NODE_RELATIONSHIP = unsafe { &e.Anonymous.NumaNode };
        let count = n.GroupCount.max(1) as usize;
        let mut ordinals = Vec::new();
        for i in 0..count {
            // Same flexible-array situation as GroupInfo above.
            let ga: GROUP_AFFINITY = unsafe { *n.Anonymous.GroupMasks.as_ptr().add(i) };
            for bit in 0..64u32 {
                if ga.Mask & (1usize << bit) != 0 {
                    ordinals.push(ordinal(ga.Group, bit));
                }
            }
        }
        out.push(WinNode {
            number: n.NodeNumber,
            ordinals,
        });
    }

    /// NUMA topology, processor-group aware. `RelationNumaNodeEx` merges
    /// multi-group nodes; kernels that predate it (pre Win11/Server 2022)
    /// reject the value, and `RelationNumaNode` (single group mask per node)
    /// is the fallback.
    pub fn numa_nodes() -> Vec<WinNode> {
        let mut out = Vec::new();
        let mut got_any = false;
        for_each_entry(RelationNumaNodeEx, |e| {
            got_any = true;
            push_node(e, &mut out);
        });
        if !got_any {
            for_each_entry(RelationNumaNode, |e| push_node(e, &mut out));
        }
        out
    }

    /// Every online logical processor across all groups, as ordinals.
    pub fn all_cpu_ordinals() -> Vec<usize> {
        let mut out = Vec::new();
        for g in groups() {
            for bit in 0..64u32 {
                if g.active_mask & (1usize << bit) != 0 {
                    out.push(ordinal(g.index, bit));
                }
            }
        }
        out
    }

    /// One representative global ordinal per PHYSICAL core (see
    /// [`super::physical_core_representatives`]). Each
    /// `RelationProcessorCore` record's group mask covers exactly one
    /// physical core's SMT siblings; the representative is the lowest set
    /// bit. `None` when the query returns nothing; callers fall back to the
    /// raw logical list.
    pub fn physical_core_ordinals() -> Option<Vec<usize>> {
        let mut out = Vec::new();
        let mut got_any = false;
        for_each_entry(RelationProcessorCore, |e| {
            got_any = true;
            let p: &PROCESSOR_RELATIONSHIP = unsafe { &e.Anonymous.Processor };
            let count = p.GroupCount.max(1) as usize;
            for i in 0..count {
                // Flexible-array layout, same as the other record types.
                let ga: GROUP_AFFINITY = unsafe { *p.GroupMask.as_ptr().add(i) };
                if let Some(bit) = (0..64u32).find(|b| ga.Mask & (1usize << b) != 0) {
                    out.push(ordinal(ga.Group, bit));
                }
            }
        });
        (got_any && !out.is_empty()).then_some(out)
    }

    /// Build the single-group `GROUP_AFFINITY` covering `cpus`. A thread can
    /// only belong to one group, so cores outside the first cpu's group are
    /// dropped (best-effort semantics: callers pin one core at a time in the
    /// hot path; only node-wide loader pins can span groups).
    pub fn affinity_from_ordinals(cpus: &[usize]) -> Option<GROUP_AFFINITY> {
        let (group, bit) = ordinal_parts(*cpus.first()?);
        let mut mask = 1usize << bit;
        for &c in &cpus[1..] {
            let (g2, b2) = ordinal_parts(c);
            if g2 == group {
                mask |= 1usize << b2;
            }
        }
        Some(GROUP_AFFINITY {
            Mask: mask,
            Group: group,
            Reserved: [0; 3],
        })
    }

    /// Apply a `GROUP_AFFINITY` to the current thread, returning the previous
    /// one so callers can restore it.
    pub fn set_group_affinity(ga: &GROUP_AFFINITY) -> Result<GROUP_AFFINITY, std::io::Error> {
        unsafe {
            let mut prev: GROUP_AFFINITY = std::mem::zeroed();
            let rc = SetThreadGroupAffinity(GetCurrentThread(), ga, &mut prev);
            if rc == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                // Yield so the thread actually migrates onto the new group's
                // core before the caller proceeds; an immediate MSR access
                // would still execute on the original core.
                std::thread::sleep(std::time::Duration::from_millis(1));
                Ok(prev)
            }
        }
    }

    pub fn get_group_affinity() -> Option<GROUP_AFFINITY> {
        unsafe {
            let mut ga: GROUP_AFFINITY = std::mem::zeroed();
            (GetThreadGroupAffinity(GetCurrentThread(), &mut ga) != 0).then_some(ga)
        }
    }

    /// Bind the current thread to NUMA node `node`'s cores (first-touch
    /// placement, see `bind_to_node`). Returns the guard that restores the
    /// previous affinity.
    pub fn bind_thread_to_node(node: u32) -> Result<super::PolicyGuard, std::io::Error> {
        let nodes = numa_nodes();
        let node_t = nodes.iter().find(|n| n.number == node).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("NUMA node {node} not found"),
            )
        })?;
        if node_t.ordinals.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("NUMA node {node} has no online cores"),
            ));
        }
        let ga = affinity_from_ordinals(&node_t.ordinals).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("NUMA node {node} has no pinnable cores"),
            )
        })?;
        let prev = set_group_affinity(&ga)?;
        Ok(super::PolicyGuard {
            prev_affinity: Some(prev),
        })
    }

    /// Total L3 cache (KiB) from `RelationCache`: one record per cache
    /// instance with its size in bytes. Each instance appears once per group
    /// it spans; dedup by (size, group, mask) before summing.
    pub fn total_l3_cache_kb() -> Option<u64> {
        let mut total_bytes: u64 = 0;
        let mut seen: std::collections::HashSet<(u32, u16, usize)> =
            std::collections::HashSet::new();
        for_each_entry(RelationCache, |e| {
            let c: &CACHE_RELATIONSHIP = unsafe { &e.Anonymous.Cache };
            if c.Level != 3 {
                return;
            }
            let count = c.GroupCount.max(1) as usize;
            for i in 0..count {
                let ga: GROUP_AFFINITY = unsafe { *c.Anonymous.GroupMasks.as_ptr().add(i) };
                if seen.insert((c.CacheSize, ga.Group, ga.Mask)) {
                    total_bytes += c.CacheSize as u64;
                }
            }
        });
        (total_bytes > 0).then_some(total_bytes / 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Off Windows there is exactly one processor group, so the group-aware
    /// count must agree with the std one; a divergence here means the helper
    /// is reading something process-scoped.
    #[test]
    fn total_logical_processors_matches_std_off_windows() {
        #[cfg(not(target_os = "windows"))]
        assert_eq!(
            total_logical_processors(),
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0)
        );
    }

    /// On Windows the count must never be *below* what the process sees, and
    /// with more than one group it must exceed the 64-per-group ceiling. The
    /// second half only holds on real >64-logical-processor hosts, so it is
    /// asserted as an implication rather than an equality.
    #[test]
    fn total_logical_processors_covers_every_group_on_windows() {
        #[cfg(target_os = "windows")]
        {
            let visible = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0);
            let total = total_logical_processors();
            assert!(total >= visible);
            let groups = win::groups().len();
            assert!(groups >= 1);
            if groups > 1 && visible == 64 {
                assert!(total > 64, "multi-group host under-reported: {total}");
            }
        }
    }

    #[test]
    fn interleave_groups_spreads_vms_across_slices() {
        // Two CCX-like groups: VMs 0,1,2,3 → cpus 0,6,1,7 (alternate L3).
        let cpus = vec![0, 1, 2, 3, 6, 7, 8, 9];
        let groups = vec![vec![0, 1, 2, 3], vec![6, 7, 8, 9]];
        assert_eq!(
            interleave_groups(&cpus, &groups),
            vec![0, 6, 1, 7, 2, 8, 3, 9]
        );
        // Partition mismatch → falls back to the input order untouched.
        assert_eq!(interleave_groups(&cpus, &[vec![0, 1], vec![6, 7]]), cpus);
        // Single group → no-op.
        assert_eq!(
            interleave_groups(&cpus, &[std::slice::from_ref(&cpus)[0].clone()]),
            cpus
        );
    }

    #[test]
    fn parse_node_id_accepts_node_directories() {
        assert_eq!(parse_node_id("node0"), Some(0));
        assert_eq!(parse_node_id("node1"), Some(1));
        assert_eq!(parse_node_id("node12"), Some(12));
    }

    #[test]
    fn parse_node_id_rejects_non_node_entries() {
        // /sys/devices/system/node also contains these files.
        assert_eq!(parse_node_id("online"), None);
        assert_eq!(parse_node_id("possible"), None);
        assert_eq!(parse_node_id("power"), None);
        assert_eq!(parse_node_id("node"), None, "bare 'node' has no id");
        assert_eq!(parse_node_id("nodeX"), None, "non-numeric id");
        assert_eq!(parse_node_id(""), None);
    }

    #[test]
    fn parse_cpulist_mixed_ranges_and_singletons() {
        assert_eq!(parse_cpulist("0-1,4-5,7"), vec![0, 1, 4, 5, 7]);
        // Pure contiguous range.
        assert_eq!(parse_cpulist("0-3"), vec![0, 1, 2, 3]);
        // Bare single core.
        assert_eq!(parse_cpulist("42"), vec![42]);
    }

    #[test]
    fn parse_cpulist_dedupes_overlap() {
        assert_eq!(parse_cpulist("0-3,1-2,2"), vec![0, 1, 2, 3]);
    }

    #[test]
    fn parse_cpulist_skips_malformed_parts() {
        // One bad part must not discard the good ones.
        assert_eq!(parse_cpulist("garbage,2-4"), vec![2, 3, 4]);
        // Inverted ranges are skipped.
        assert_eq!(parse_cpulist("10-5"), Vec::<usize>::new());
        // Empty input.
        assert_eq!(parse_cpulist(""), Vec::<usize>::new());
        assert_eq!(parse_cpulist(","), Vec::<usize>::new());
        // Absurd ids are treated as malformed.
        assert_eq!(parse_cpulist("999999999"), Vec::<usize>::new());
    }

    #[test]
    fn parse_cache_size_kb_units() {
        assert_eq!(parse_cache_size_kb("16384K"), Some(16384));
        assert_eq!(parse_cache_size_kb("16M"), Some(16 * 1024));
        assert_eq!(parse_cache_size_kb("1G"), Some(1024 * 1024));
        assert_eq!(parse_cache_size_kb("16384"), Some(16384));
        assert_eq!(parse_cache_size_kb("garbage"), None);
        assert_eq!(parse_cache_size_kb(""), None);
    }

    #[test]
    fn l2_extras_for_slice_zen4_ccx() {
        // Zen4 CCX: 8 cores × 1 MiB L2 under a 32 MiB exclusive L3.
        // The credit is min(L2/2, scratchpad) = 512 KiB per L2 → +4 MiB/slice.
        let zen4_ccx = vec![1024u64; 8];
        assert_eq!(l2_extras_for_slice(&zen4_ccx), 4096);
        // Huge L2 is clamped at the per-thread scratchpad (2 MiB).
        assert_eq!(l2_extras_for_slice(&[8192]), 2048);
        // No L2s under the slice → no extra.
        assert_eq!(l2_extras_for_slice(&[]), 0);
    }

    #[test]
    fn l3_capped_threads_includes_exclusive_l2_extra() {
        // 32 MiB L3 alone: 16 threads; with a Zen4 CCX's +4 MiB L2 extra: 18.
        assert_eq!(l3_capped_threads(32 * 1024, 0), 16);
        assert_eq!(l3_capped_threads(32 * 1024, 4096), 18);
    }

    // Windows-only pure-math tests (run on any Windows CI host; the syscall
    // paths above are exercised by topology_returns_sorted_nodes).
    #[cfg(target_os = "windows")]
    #[test]
    fn win_ordinals_roundtrip() {
        assert_eq!(win::ordinal(0, 0), 0);
        assert_eq!(win::ordinal(0, 63), 63);
        assert_eq!(win::ordinal(1, 0), 64);
        assert_eq!(win::ordinal(2, 5), 133);
        assert_eq!(win::ordinal_parts(133), (2, 5));
        assert_eq!(win::ordinal_parts(64), (1, 0));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win_affinity_builds_single_group_mask() {
        // Two cores in group 0 → mask {bit 2, bit 5}.
        let ga = win::affinity_from_ordinals(&[2, 5]).expect("non-empty input");
        assert_eq!(ga.Group, 0);
        assert_eq!(ga.Mask, 0b100100);
        // Cross-group input degrades to the first cpu's group only.
        let ga = win::affinity_from_ordinals(&[65, 2]).expect("non-empty input");
        assert_eq!(ga.Group, 1);
        assert_eq!(ga.Mask, 0b10);
        // Empty input → no affinity.
        assert!(win::affinity_from_ordinals(&[]).is_none());
    }
}
