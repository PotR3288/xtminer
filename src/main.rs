// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

mod algo;
mod api;
mod centcom;
mod config;
mod config_watch;
mod console;
mod http_client;
mod hugepages;
mod mining;
mod msr;
mod notifications;
mod numa;
mod onboard;
mod pool_failover;
mod priority;
mod randomx_state;
mod rate;
mod stratum;
mod types;

use clap::{ArgAction, Parser};
use config::{Config, ConfigLoad, PoolEntry};
use std::process;
use std::sync::Arc;
use tracing::{debug, error, info, warn};
use tracing_subscriber::reload;

/// XTMiner - Tari RandomX miner for xmrig_proxy (or direct-pool stratum)
#[derive(Parser, Debug)]
#[command(name = "xtminer")]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Path to config file (defaults to ./config.toml)
    #[arg(short, long)]
    config: Option<String>,

    /// Enable verbose output (overrides logging.level in config)
    #[arg(short, long)]
    verbose: bool,

    /// Run the pre-flight self-test (config, endpoints, privileges, API
    /// port) and exit, never mining. Exit 1 when a check failed.
    #[arg(long)]
    check: bool,

    /// Interactive first-run setup: writes a minimal working config.toml,
    /// then exits, or, if you accept the final offer, hands off to a live
    /// mining session (re-exec without --wizard). Never touches an existing
    /// config file.
    #[arg(long)]
    wizard: bool,

    /// Hashrate benchmark: mine a fixed seed for SECONDS with the configured
    /// VM count (same setup as real mining, no proxy needed), then exit
    #[arg(long, value_name = "SECONDS")]
    bench: Option<u64>,

    /// Placement sweep: bench the physical-core policy and the SMT policy
    /// for SECONDS each, write the winner into the `[tuning]` section of the
    /// config file, then exit. Later runs apply the verdict automatically
    /// while the CPU fingerprint matches (mining.max_randomx_vms = 0);
    /// re-run to overwrite. Requires a config file (-c/--config).
    #[arg(long, value_name = "SECONDS")]
    bench_sweep: Option<u64>,

    /// Seconds between periodic hashrate report lines, 0 disables them
    /// (overrides display.hashrate_report_secs in the config file)
    #[arg(long, value_name = "SECONDS")]
    report_secs: Option<u64>,

    /// Append the cumulative session hash count to each hashrate report
    /// line (enables display.show_total_hashes for this run; the config
    /// file value is kept when the flag is absent)
    #[arg(long, action = ArgAction::SetTrue)]
    show_total_hashes: bool,

    /// Log a per-VM hashrate breakdown after each hashrate report line
    /// (enables display.per_vm_hashrate for this run; the config file
    /// value is kept when the flag is absent)
    #[arg(long, action = ArgAction::SetTrue)]
    per_vm_hashrate: bool,

    /// DEPRECATED (accepted for compatibility, IGNORED): stratum submit
    /// nonce width is auto-detected from each pool at connect time.
    #[arg(long, hide = true, value_name = "BITS")]
    stratum_nonce_width: Option<String>,

    /// Enable the HTTP status API (overrides api.enabled; can only enable,
    /// omitting it leaves the file value untouched)
    #[arg(long, action = ArgAction::SetTrue)]
    api: bool,

    /// Port for the HTTP status API (overrides api.port; does not enable it,
    /// use --api or set api.enabled in the config file)
    #[arg(long, value_name = "PORT")]
    api_port: Option<u16>,

    /// Bearer token for the HTTP status API (overrides api.token; does not
    /// enable it)
    ///
    /// Tokens passed this way are visible in `/proc/<pid>/cmdline` to any
    /// local user. Prefer --api-token-file or the XTMINER_API_TOKEN env var.
    #[arg(long, value_name = "TOKEN")]
    api_token: Option<String>,

    /// Donation percentage for this run (overrides donations.percent in the
    /// config file, and hot-reload edits, until the miner exits)
    #[arg(long, value_name = "PERCENT")]
    donation_percent: Option<f64>,

    /// Read the HTTP API bearer token from a file (overrides api.token; does
    /// not enable it). Preferred over --api-token: the value never appears in
    /// the process command line.
    #[arg(long, value_name = "PATH")]
    api_token_file: Option<String>,

    /// RandomX VM (mining thread) count for this run, overrides
    /// mining.max_randomx_vms, the stored [tuning] verdict AND the L3-cache
    /// thread cap (that override is logged). Clamped to 1..=logical
    /// processors. An explicit count is what a supervisor should pass: the
    /// automatic policy is a heuristic, this is an instruction.
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Process priority, 0-5 on xmrig's scale: 0 leaves it alone, 1 idle,
    /// 2 below normal (nice 10), 3 normal, 4 above normal (nice -5),
    /// 5 high (nice -10). Overrides mining.priority. Negative nice needs
    /// root/CAP_SYS_NICE; a failure is a warning, never a fatal error.
    #[arg(long, value_name = "0-5", value_parser = clap::value_parser!(u8).range(0..=5))]
    priority: Option<u8>,

    /// RandomX memory mode for this run: auto (default), fast (full dataset per
    /// NUMA node) or light (no dataset: one 256 MiB cache, 4-8x slower per
    /// thread, instant seed changes). Overrides randomx.mode. This is the mode
    /// an "Eco" setting wants: a few threads on a box that must stay usable.
    #[arg(long, value_name = "auto|fast|light")]
    randomx_mode: Option<String>,

    /// Pool endpoint for this run, xmrig-compatible. Replaces the config's
    /// [[pool]] failover chain with this one entry: `host:port` for stratum,
    /// `http://host:port` for an xmrig_proxy (see --work-source). Requires
    /// --user. A supervisor that knows exactly where to point the miner wants
    /// this, not a generated config file.
    #[arg(long, value_name = "URL", requires = "user")]
    url: Option<String>,

    /// Destination wallet for --url, in xmrig's form: the payout address,
    /// optionally with a worker suffix (`WALLET`, `WALLET.rig`, `WALLET/rig`).
    /// The split is unambiguous: base58 addresses contain neither `.` nor
    /// `/`. Without a suffix the worker name stays the config default.
    #[arg(long, value_name = "WALLET[.WORKER]", requires = "url")]
    user: Option<String>,

    /// How work comes from --url: auto (default: `http(s)://` means the
    /// xmrig_proxy on a Tari node, anything else means pool stratum), or an
    /// explicit stratum|proxy. Only meaningful with --url.
    #[arg(long, value_name = "auto|stratum|proxy", requires = "url")]
    work_source: Option<String>,

    /// Read work from an HTTP daemon/proxy at --url instead of pool stratum:
    /// xmrig's flag of the same name. Same as `--work-source proxy`; useful
    /// because a supervisor's proxy URL has no scheme to infer it from.
    #[arg(long, action = ArgAction::SetTrue, requires_all = ["url", "user"])]
    daemon: bool,
}

/// Resolve the HTTP API token override in security-preferred order:
/// --api-token-file > XTMINER_API_TOKEN env > --api-token (kept for
/// compatibility, but visible via `/proc/<pid>/cmdline`). None = use the
/// config file's api.token.
fn resolve_api_token(cli: &Cli) -> Option<String> {
    if let Some(path) = &cli.api_token_file {
        return Some(read_token_file(path).unwrap_or_else(|e| {
            eprintln!("Error: cannot read --api-token-file {path}: {e}");
            std::process::exit(2);
        }));
    }
    if let Ok(token) = std::env::var("XTMINER_API_TOKEN") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }
    cli.api_token.clone()
}

/// Read a token file and trim surrounding whitespace (editors leave a
/// trailing newline).
fn read_token_file(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|t| t.trim().to_string())
        .map_err(|e| format!("{e}"))
}

/// Combine `--daemon` with `--work-source` into the mode passed to
/// [`PoolEntry::from_cli`]. `--daemon` is xmrig's spelling of "read work from
/// the HTTP endpoint" (proxy mode); asking for stratum at the same time is a
/// contradiction, not something to resolve silently.
fn effective_work_source(daemon: bool, explicit: Option<&str>) -> Result<Option<&str>, String> {
    match (daemon, explicit) {
        (true, Some("stratum")) => Err(
            "--daemon selects the HTTP proxy mode, but --work-source stratum asks for pool \
             stratum; pass one or the other"
                .to_string(),
        ),
        (true, _) => Ok(Some("proxy")),
        (false, ws) => Ok(ws),
    }
}

/// Effective VM-count / SMT placement for this run, the combination of the
/// config's `[mining]` keys, the stored `[tuning]` verdict, and this
/// machine's topology. Precedence: explicit `max_randomx_vms >= 1` wins
/// over everything; then the tuning verdict while its fingerprint matches
/// (only reachable at `max_randomx_vms = 0` = auto); then the heuristic
/// default of all logical cores (SMT wins total throughput across the
/// fleet's sweeps). The L3-cache cap
/// ([`numa::effective_max_vms`]) is applied by the caller on top.
#[derive(Debug)]
struct VmResolution {
    max_vms: usize,
    allow_smt: bool,
    /// Human-readable explanation of why this policy applies (banner/log).
    note: Option<String>,
    /// True only when the count came from `--threads`: an explicit instruction
    /// outranks the L3-cache heuristic, which otherwise trims the count on
    /// cache-poor CPUs (and would silently contradict the caller).
    bypass_l3_cap: bool,
}

/// Applies the L3-cache thread cap to a resolved VM count, unless the operator
/// pinned the count with `--threads`. An explicit command-line count is an
/// instruction, not a hint: the cap is reported so the divergence is visible,
/// but the requested count is what runs.
fn apply_l3_cap(res: &VmResolution) -> (usize, Option<String>) {
    let (capped, cap_msg) = numa::effective_max_vms(res.max_vms);
    if res.bypass_l3_cap && capped < res.max_vms {
        // The cap's own message ends in ", capping max_randomx_vms from N to M",
        // which would contradict the override; keep only its reason.
        let why = cap_msg
            .as_deref()
            .and_then(|m| m.split("; capping").next())
            .unwrap_or("")
            .trim();
        let detail = if why.is_empty() {
            String::new()
        } else {
            format!(" ({why})")
        };
        return (
            res.max_vms,
            Some(format!(
                "--threads {} overrides the L3-cache cap of {capped}{detail}",
                res.max_vms
            )),
        );
    }
    (capped, cap_msg)
}

fn resolve_vm_policy(config: &Config) -> VmResolution {
    let (brand, physical, logical) = numa::topology_fingerprint();
    // Auto (0): stored verdict while it still describes this machine;
    // otherwise the all-logical-cores default (SMT on).
    if config.mining.max_randomx_vms == 0 {
        if config.tuning.fingerprint_matches() {
            return VmResolution {
                max_vms: config.tuning.vm_count,
                allow_smt: config.tuning.allow_smt,
                bypass_l3_cap: false,
                note: Some(format!(
                    "using --bench-sweep verdict: {} VM(s), SMT {} (benched {}s/point on {brand})",
                    config.tuning.vm_count,
                    if config.tuning.allow_smt { "on" } else { "off" },
                    config.tuning.bench_secs
                )),
            };
        }
        if !config.tuning.is_empty() {
            return VmResolution {
                max_vms: logical.max(1),
                allow_smt: true,
                bypass_l3_cap: false,
                note: Some(format!(
                    "stored [tuning] verdict does not match this machine \
                     (verdict: {cpu} {p}P/{l}L, here: {brand} {physical}P/{logical}L); \
                     falling back to the all-logical-cores default; re-run --bench-sweep to refresh",
                    cpu = config.tuning.cpu,
                    p = config.tuning.physical_cores,
                    l = config.tuning.logical_cores,
                )),
            };
        }
        // No verdict: all logical cores. The --bench-sweep evidence across
        // the fleet is that SMT wins TOTAL throughput (per-thread sibling
        // loss is real but the extra threads more than pay for it), so the
        // auto default mirrors the swept winner. Set mining.allow_smt=false
        // to deliberately restrict to one VM per physical core.
        return VmResolution {
            max_vms: logical.max(1),
            allow_smt: true,
            note: None,
            bypass_l3_cap: false,
        };
    }
    // Explicit count: the operator's word outranks any stored verdict.
    let mut res = VmResolution {
        max_vms: config.mining.max_randomx_vms,
        allow_smt: config.mining.allow_smt,
        note: None,
        bypass_l3_cap: false,
    };
    if !res.allow_smt && res.max_vms > physical && physical > 0 {
        res.note = Some(format!(
            "max_randomx_vms = {} exceeds the {} physical core(s) and mining.allow_smt = false \
            ; capping to {} (set allow_smt = true to run SMT sibling pairs)",
            res.max_vms, physical, physical
        ));
        res.max_vms = physical;
    }
    res
}

/// Replace (or append) the `[tuning]` section in a config file's text,
/// preserving everything else byte-for-byte (comments, ordering, drifted
/// live values). The section runs from a `[tuning]` header line to the next
/// section header or EOF; the replacement is appended at the end (the
/// canonical position (section headers must sit alone on their line).
fn replace_tuning_section(existing: &str, new_section: &str) -> String {
    let is_section_header = |line: &str| {
        let t = line.trim_start();
        t.starts_with('[') && !t.starts_with("[[")
    };
    let mut lines: Vec<&str> = existing.lines().collect();
    if let Some(start) = lines.iter().position(|l| l.trim() == "[tuning]") {
        let end = lines[start + 1..]
            .iter()
            .position(|l| is_section_header(l))
            .map(|p| start + 1 + p)
            .unwrap_or(lines.len());
        lines.drain(start..end);
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    if !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(new_section);
    if !new_section.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Atomic config-file replace via the shared nexus writer: the same code as
/// the API's PUT /config path (unique per-process temp name in the same
/// directory, owner-rw floor on the temp before rename, pre-rename fsync,
/// preservation of the original file's permissions and ownership). The config
/// carries credentials; a tightened mode is kept, a loose one floored up.
fn write_config_atomic(path: &str, content: &str) -> Result<(), String> {
    nexus::config_util::atomic_replace(
        std::path::Path::new(path),
        content.as_bytes(),
        nexus::config_util::PermPolicy::PreserveExisting,
        "sweep",
    )
}

// ── First-run bench-sweep offer ─────────────────────────────────────────
// Per-point durations the prompt offers, and the mapping from the answer.
const SWEEP_CHOICES: [u64; 3] = [10, 20, 30];

fn sweep_choice_for(line: &str) -> Option<u64> {
    match line.trim() {
        "1" => Some(SWEEP_CHOICES[0]),
        "2" => Some(SWEEP_CHOICES[1]),
        "3" => Some(SWEEP_CHOICES[2]),
        _ => None, // Enter/EOF/garbage = skip
    }
}

/// Total wall-clock estimate for a sweep at `seconds` per point: every VM
/// count 1..=logical is benched TWICE (descending + ascending passes),
/// plus VM setup per point on top. Honest ceiling, rounded up to minutes.
fn sweep_estimate_secs(logical: usize, seconds: u64) -> u64 {
    logical as u64 * seconds * 2
}

/// The menu itself (choices, estimates, skip row), shared by the startup
/// offer and the wizard. `header` carries the context each caller words
/// for its own situation.
fn sweep_menu_text(physical: usize, logical: usize, header: &str) -> String {
    let mut s = String::from(header);
    for (i, secs) in SWEEP_CHOICES.iter().enumerate() {
        let est = sweep_estimate_secs(logical, *secs);
        s.push_str(&format!(
            "  [{}] {} s per point; ≈{} min of benching (plus VM setup per point)\n",
            i + 1,
            secs,
            est.div_ceil(60)
        ));
    }
    s.push_str("  [Enter] skip\n");
    s.push_str(&format!(
        "Sweep choice [1/2/3 or Enter] ({physical}P/{logical}L detected): "
    ));
    s
}

/// Decide whether to offer the first-run `--bench-sweep`, and read the
/// user's choice when offered.
///
/// Offered only when: mining from a real config file, auto VM placement
/// (max_randomx_vms = 0), NO tuning verdict matching this machine (absent
/// or fingerprint-mismatched ("no bench fingerprint"), stdin is an
/// interactive terminal (a systemd/screen launch must never block on
/// stdin, which get a one-line tip instead), and no other mode flag is
/// active. `None` = do not offer / user declined.
fn maybe_offer_bench_sweep(cli: &Cli, loaded_from_file: bool, config: &Config) -> Option<u64> {
    use std::io::IsTerminal;
    if cli.wizard
        || cli.check
        || cli.bench_sweep.is_some()
        || cli.bench.is_some()
        || !loaded_from_file
        || config.mining.max_randomx_vms != 0
        || config.tuning.fingerprint_matches()
    {
        return None;
    }
    if !std::io::stdin().is_terminal() {
        // Console + file: one line per sink.
        let tip = "Tip: no CPU tuning verdict for this machine; run \
                   xtminer --bench-sweep 20 once to let it measure this CPU \
                   and pick its best VM count.";
        nexus::logging::stderr_colored(tip, "2");
        tracing::info!("{tip}");
        return None;
    }
    let (brand, physical, logical) = numa::topology_fingerprint();
    if brand.is_empty() || logical < 1 {
        return None; // cannot fingerprint; a verdict would never apply
    }
    let header = concat!(
        "No CPU tuning verdict for this machine yet.\n",
        "xtminer can measure this CPU and pick its best number of mining VMs;\n",
        "the count goes into config.toml as [tuning] and later runs apply it\n",
        "automatically, so this is a one-time run. It fully occupies the CPU\n",
        "while it measures.\n"
    );
    print!("{}", sweep_menu_text(physical, logical, header));
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return None;
    }
    sweep_choice_for(&line)
}

/// Replace this process with a plain mining run on `config_path` (the
/// wizard's mine-now handoff): the same binary, `-c config_path`, WITHOUT
/// --wizard, so the full startup path (MSR, huge pages,
/// CentCom, config watcher) runs fresh. Unix: `execv` replaces the image
/// in place (same terminal session, PID kept, the same mechanic the API's
/// json_rpc "restart" uses). Windows cannot exec itself: spawn the child
/// attached to the same console and forward its exit code.
fn exec_into_mining(config_path: &str) -> ! {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Error: cannot locate the xtminer binary: {e}");
            process::exit(1);
        }
    };
    eprintln!("Starting mining session on {config_path} (Ctrl+C to stop)...");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let to_c = |s: &std::ffi::OsStr| match std::ffi::CString::new(s.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                eprintln!("Error: non-UTF8 path; cannot exec");
                process::exit(1);
            }
        };
        let exe_c = to_c(exe.as_os_str());
        let flag_c = std::ffi::CString::new("-c").expect("static");
        let path_c = to_c(std::ffi::OsStr::new(config_path));
        let argv = [
            exe_c.as_ptr(),
            flag_c.as_ptr(),
            path_c.as_ptr(),
            std::ptr::null(),
        ];
        unsafe {
            libc::execv(exe_c.as_ptr(), argv.as_ptr());
        }
        // execv returns only on failure.
        let err = std::io::Error::last_os_error();
        eprintln!("Error: exec failed: {err}");
        process::exit(1);
    }
    #[cfg(not(unix))]
    {
        match process::Command::new(&exe)
            .args(["-c", config_path])
            .status()
        {
            Ok(status) => process::exit(status.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("Error: cannot start the miner: {e}");
                process::exit(1);
            }
        }
    }
}

/// Run the `--bench-sweep` VM-count curve: bench every VM count from 1 up
/// to all logical cores (the placement policy, physical-first with SMT
/// wrap, is what production uses for that count), for `seconds` each, and
/// write the sweet spot (argmax total hashrate; ties → fewer VMs) into the
/// config's `[tuning]` section. The full dataset is built ONCE and shared
/// across every point. When the sweet spot is at most the physical core
/// count the verdict is SMT-off (fewer VMs at equal rate).
fn run_bench_sweep(config: &Config, config_path: &str, seconds: u64) -> Result<(), String> {
    let (brand, physical, logical) = numa::topology_fingerprint();
    if brand.is_empty() {
        return Err("CPU brand string unavailable; cannot fingerprint the sweep verdict".into());
    }
    if logical < 1 || physical < 1 {
        return Err(format!(
            "unusable topology fingerprint ({physical}P/{logical}L)"
        ));
    }
    if config.mining.max_randomx_vms > 0 {
        warn!(
            "mining.max_randomx_vms = {} is explicit; it will OUTRANK the sweep verdict \
             until it is set to 0 (auto)",
            config.mining.max_randomx_vms
        );
    }

    // WHY A SWEEP: the total-hashrate optimum is not the core count. Every
    // VM owns a ~2 MiB scratchpad and streams the shared dataset, so VMs
    // sharing one L3 slice slow each other down: on split-L3 parts (multi-
    // CCD/CCX) the peak can sit well below the thread count, while
    // unsaturated-cache SMT siblings can still add throughput, so the peak
    // can also exceed the physical core count. It is topology-dependent, so
    // it is measured (this sweep) rather than guessed.
    let est = sweep_estimate_secs(logical, seconds);
    info!(
        "Bench sweep: {physical}P/{logical}L; benching every VM count 1..={logical} \
         for {seconds}s each, TWO passes (≈{est}s of benching plus VM setup per point). \
         Optimum VM count is topology-dependent, not always all cores: VMs \
         sharing an L3 slice contend, while unsaturated SMT siblings can add \
         throughput; the sweep measures it."
    );
    let (rx_state, nodes) = mining::bench_setup(config.randomx.huge_pages, config.randomx.mode)?;

    // Reserve 2 MiB scratchpad pages for the full sweep range.
    // Without this, points run against whatever pool happens to exist: on a
    // clean host every point falls back to 4 KB scratchpads, and on a host
    // with a partial pool the high-count points fall back while low-count
    // ones don't, which biases the verdict toward fewer VMs. The guard restores
    // the previous pool size when the sweep ends; if the caller already
    // reserved (explicit --bench-sweep passes through main's setup, sized for
    // the resolved count), this either no-ops or raises to cover `logical`,
    // the nested guards restore in reverse order.
    #[cfg(target_os = "linux")]
    let _sweep_huge_pages_guard: Option<hugepages::HugePagesGuard> = if config.randomx.huge_pages {
        let (_, guard) = hugepages::HugePagesGuard::try_enable(nodes.len(), logical);
        guard
    } else {
        None
    };

    // TWO PASSES in OPPOSITE orders, then average per point. A single pass
    // has an ordering bias: whichever point runs while the package is
    // coolest wins on boost clocks, and every later point is progressively
    // heat-soaked at sustained clocks; on a 5950X the argmax can land
    // several VMs below the real optimum, which then under-performs in live
    // mining. Descending pass + ascending pass put the thermal bias at
    // opposite ends, so the per-point mean is a fair steady-state estimate.
    // Descending first still front-loads the most expensive setup point.
    let mut results: Vec<(usize, f64)> = Vec::with_capacity(logical);
    for vm_count in (1..=logical).rev() {
        let rate = mining::bench_rate_on_state(
            &rx_state,
            &nodes,
            vm_count,
            seconds,
            config.randomx.huge_pages,
        )?;
        results.push((vm_count, rate));
    }
    let mut results_asc: Vec<(usize, f64)> = Vec::with_capacity(logical);
    for vm_count in 1..=logical {
        let rate = mining::bench_rate_on_state(
            &rx_state,
            &nodes,
            vm_count,
            seconds,
            config.randomx.huge_pages,
        )?;
        results_asc.push((vm_count, rate));
    }
    // Per-point mean of the two passes; curve is stored in ascending count
    // order (ties keep the FEWER VM count).
    results.reverse();
    for (idx, (count, rate_desc)) in results.iter_mut().enumerate() {
        let rate_asc = results_asc[idx].1;
        debug_assert_eq!(*count, results_asc[idx].0);
        *rate_desc = (*rate_desc + rate_asc) / 2.0;
    }

    // Sweet spot: strictly-higher rate wins, so ties keep the FEWER VM count
    // (results are in ascending count order).
    let winner = results.iter().copied().fold(
        results[0],
        |best, (n, r)| {
            if r > best.1 {
                (n, r)
            } else {
                best
            }
        },
    );
    let (vm_count, rate) = winner;
    let allow_smt = vm_count > physical;
    info!(
        "Sweep verdict: {} VM(s), SMT {}; {} total (curve: {})",
        vm_count,
        if allow_smt { "on" } else { "off" },
        mining::format_hashrate(rate),
        results
            .iter()
            .map(|(n, r)| format!("{n}:{}", mining::format_hashrate(*r)))
            .collect::<Vec<_>>()
            .join(" ")
    );

    let tuning = config::TuningConfig {
        cpu: brand,
        physical_cores: physical,
        logical_cores: logical,
        vm_count,
        allow_smt,
        total_hashrate: (rate * 100.0).round() / 100.0,
        bench_secs: seconds,
        curve_counts: results.iter().map(|(n, _)| *n).collect(),
        curve_rates: results
            .iter()
            .map(|(_, r)| (r * 100.0).round() / 100.0)
            .collect(),
        xtminer_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    let mut section = String::from("[tuning]\n");
    for (key, value) in [
        ("cpu", Some(format!("{:?}", tuning.cpu))),
        ("physical_cores", Some(tuning.physical_cores.to_string())),
        ("logical_cores", Some(tuning.logical_cores.to_string())),
        ("vm_count", Some(tuning.vm_count.to_string())),
        ("allow_smt", Some(tuning.allow_smt.to_string())),
        (
            "total_hashrate",
            Some(format!("{:?}", tuning.total_hashrate)),
        ),
        ("bench_secs", Some(tuning.bench_secs.to_string())),
        (
            "curve_counts",
            Some(format!(
                "[{}]",
                tuning
                    .curve_counts
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        ),
        (
            "curve_rates",
            Some(format!(
                "[{}]",
                tuning
                    .curve_rates
                    .iter()
                    .map(|r| format!("{r:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        ),
        (
            "xtminer_version",
            Some(format!("{:?}", tuning.xtminer_version)),
        ),
    ] {
        if let Some(v) = value {
            section.push_str(&format!("{key} = {v}\n"));
        }
    }

    let existing = std::fs::read_to_string(config_path)
        .map_err(|e| format!("cannot read config file '{config_path}': {e}"))?;
    let updated = replace_tuning_section(&existing, &section);
    // Parse before replacing: a syntactically broken output must never land.
    toml::from_str::<toml::Value>(&updated)
        .map_err(|e| format!("sweep output failed TOML validation: {e}"))?;
    write_config_atomic(config_path, &updated)?;
    info!("Tuning verdict written to [tuning] in {config_path}");
    Ok(())
}

/// Compute the effective tracing filter from the live state: RUST_LOG wins at
/// startup; otherwise --verbose forces debug for this run; else logging.level.
fn effective_filter(
    level: &str,
    rust_log_set: bool,
    verbose: bool,
) -> tracing_subscriber::EnvFilter {
    if rust_log_set {
        return tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    }
    if verbose {
        return tracing_subscriber::EnvFilter::new("debug");
    }
    match level {
        "trace" | "debug" | "info" | "warn" | "error" => tracing_subscriber::EnvFilter::new(level),
        other => {
            eprintln!("WARNING: unknown logging.level '{other}'; falling back to 'info'");
            tracing_subscriber::EnvFilter::new("info")
        }
    }
}

/// Initialize the file-only tracing subscriber (logs/miner.log; the console
/// carries no tracing lines) and return the reload handle that drives live
/// logging.level changes from the config watcher: a level change
/// thins/restores the file. Wiring lives in nexus::logging; console output
/// is curated eprintln! only (nexus::logging::stderr_colored). This function
/// only decides the initial filter.
fn init_logging(
    config: &Config,
    cli_verbose: bool,
) -> reload::Handle<tracing_subscriber::EnvFilter, tracing_subscriber::Registry> {
    let rust_log_set = std::env::var("RUST_LOG").is_ok();
    let initial_filter = effective_filter(&config.logging.level, rust_log_set, cli_verbose);
    nexus::logging::init_file_only(initial_filter)
}

// Single-threaded (current_thread) runtime: the mining loop is one sequential
// async task, and the Ctrl+C handler now runs on its own dedicated std thread
// (signal-hook, see mining::install_shutdown_handler) rather than on a tokio
// worker. A short-lived thread suffices, so no worker stays free for the
// handler (the heavy hashing happens on OS threads
// spawned in mining.rs, not on tokio workers, so a single-threaded runtime
// also avoids spawning one idle worker per core.)
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    // Process start, feeding the fleet heartbeat's uptime field.
    let started_at = std::time::Instant::now();

    // Panic hook: a panic anywhere aborts the process without running guard
    // destructors (dataset build threads panic → shared-mutex poisoning →
    // cascading aborts). Restore the hugepage raise first, then chain to the
    // previous hook (tracing's pretty formatter when installed later; chain
    // whatever exists at this point).
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        hugepages::force_quit_restore();
        // Same reasoning: the WinRing0 service this process installed would
        // otherwise stay behind until a reboot or manual `sc stop`+`sc delete`. Best-effort, no-op on Linux.
        msr::release_on_hard_exit();
        previous_hook(info);
    }));

    // ── --wizard: interactive first-run config, then exit ───────────────────
    // Runs before any config load (it *creates* the file) and never mines.
    if cli.wizard {
        let config_path = cli
            .config
            .clone()
            .unwrap_or_else(|| "./config.toml".to_string());
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        match onboard::run_wizard(&mut lock, &config_path) {
            Ok(tail) => {
                // Post-wizard sweep offer: run it against the freshly
                // written config. The wizard itself never mines or execs.
                if let Some(secs) = tail.sweep_secs {
                    match Config::load(&config_path) {
                        ConfigLoad::Loaded(cfg) => {
                            // The sweep's info!/warn! lines need a tracing
                            // subscriber writing to logs/miner.log; nexus's
                            // init_file_only creates the directory itself.
                            let _filter = init_logging(&cfg, cli.verbose);
                            match run_bench_sweep(&cfg, &config_path, secs) {
                                Ok(()) => eprintln!("Tuning verdict written to {config_path}."),
                                Err(e) => {
                                    eprintln!("Bench sweep error: {e}");
                                    if !tail.mine_now {
                                        process::exit(1);
                                    }
                                    // Mine-now was pre-authorized: the config
                                    // itself is valid, so fall through to it.
                                    eprintln!(
                                        "Starting the mining session anyway (the config \
                                         is valid; the placement verdict can be re-run \
                                         later with --bench-sweep)."
                                    );
                                }
                            }
                        }
                        other => {
                            eprintln!("Error: wizard-written config unusable: {other:?}");
                            process::exit(1);
                        }
                    }
                }
                if tail.mine_now {
                    // Hand off to a live mining session by re-execing this
                    // binary without --wizard (the full, identical startup
                    // path (MSR, hugepages, fleet config) runs for free).
                    exec_into_mining(&config_path);
                }
                process::exit(0)
            }
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
    }

    // Resolve the config path. An explicit -c/--config value is something the
    // user expects to exist, so a missing file is a hard error. The default
    // path may be absent, which is a "run with built-in defaults" case to warn
    // about loudly rather than pretending a file was loaded.
    let (config_path, explicit) = match &cli.config {
        Some(path) => (path.clone(), true),
        None => ("./config.toml".to_string(), false),
    };

    let mut loaded_from_file = false;
    let mut config = match Config::load(&config_path) {
        ConfigLoad::Loaded(cfg) => {
            loaded_from_file = true;
            cfg
        }
        ConfigLoad::NotFound => {
            if explicit {
                eprintln!(
                    "Error: config file '{}' not found (specified via -c/--config).",
                    config_path
                );
                process::exit(1);
            }
            eprintln!(
                "WARNING: default config file '{}' not found; running with built-in \
                 defaults (proxy URL {} and an empty wallet). Run `xtminer --wizard` \
                 to write one, or copy config-sample.toml to '{}' and edit it.",
                config_path,
                Config::default().pools[0].url,
                config_path
            );
            Config::default()
        }
        ConfigLoad::Error(e) => {
            eprintln!("Error loading config '{}': {}", config_path, e);
            process::exit(1);
        }
    };

    // Initialize logging (tracing) BEFORE CentCom startup so its outcome lines
    // reach logs/miner.log: startup notices precede any subscriber, so a
    // file-only subscriber catches them. The console stays
    // curated eprintln!. RUST_LOG wins at startup, else --verbose forces debug
    // for this run, else TOML logging.level, which stays live-adjustable via
    // hot-reload through the returned reload handle.
    let filter_handle = init_logging(&config, cli.verbose);

    // ── CentCom: fetch the managed document BEFORE CLI overrides ────
    // Managed fields win over local file values; CLI flags still outrank the
    // managed document for the whole run (same precedence as on every reload).
    // Unreachable service → last cached document if any, else pure local config.
    let cc_cache_path = {
        let dir = std::path::Path::new(&config_path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        dir.join(centcom::CACHE_FILE_NAME)
    };
    let mut cc_last_updated_at = 0u64;
    if let Some(cc_cfg) = config.centcom.clone() {
        cc_last_updated_at = centcom::startup(&mut config, &cc_cfg, cc_cache_path.clone());
        // The managed document may set [logging] (log_level → logging.level);
        // re-apply the effective filter so that level governs from line one.
        // RUST_LOG/--verbose still outrank it, and effective_filter encodes that.
        if let Err(e) = filter_handle.reload(effective_filter(
            &config.logging.level,
            std::env::var("RUST_LOG").is_ok(),
            cli.verbose,
        )) {
            eprintln!("Warning: failed to apply managed logging.level: {e}");
        }
    }

    // CLI flags override their config keys from the file for the whole run
    // (same precedence rule as --verbose over logging.level). One struct, one
    // apply: the file watcher and the config poller re-apply this same instance
    // onto every freshly parsed config, so startup and reload can't drift.
    let api_token_override = resolve_api_token(&cli);
    // --url/--user describe exactly one destination, so they replace the
    // config's failover chain rather than adding to it. Parsed once, here, so
    // the reload path re-applies the same entry and a malformed pair fails
    // startup instead of quietly mining nowhere.
    let pool_override = match (&cli.url, &cli.user) {
        (Some(url), Some(user)) => {
            let work_source = match effective_work_source(cli.daemon, cli.work_source.as_deref()) {
                Ok(ws) => ws,
                Err(e) => {
                    eprintln!("Error: {e}");
                    process::exit(2);
                }
            };
            match PoolEntry::from_cli(url, user, work_source) {
                Ok(entry) => {
                    // --work-source auto derives the mode from the URL shape,
                    // and a supervisor's local proxy URL has no scheme to
                    // derive it from (`127.0.0.1:18085` looks like a stratum
                    // endpoint). Say so instead of letting stratum login die
                    // against an HTTP proxy.
                    if entry.work_source == "stratum" && config::is_loopback_url(&entry.url) {
                        eprintln!(
                            "Warning: --url {} is a local endpoint but --work-source resolved to \
                             stratum. If it is an xmrig_proxy, pass --daemon (or --work-source \
                             proxy).",
                            entry.url
                        );
                    }
                    Some(entry)
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    process::exit(2);
                }
            }
        }
        _ => None,
    };
    let cli_overrides = config_watch::CliOverrides {
        report_secs: cli.report_secs,
        show_total_hashes: cli.show_total_hashes,
        per_vm_hashrate: cli.per_vm_hashrate,
        api_enabled: cli.api,
        api_port: cli.api_port,
        api_token: api_token_override,
        donation_percent: cli.donation_percent,
        threads: cli.threads,
        randomx_mode: cli.randomx_mode.clone(),
        pool_override,
    };
    // --randomx-mode: parse here so a typo is a hard startup error, never a
    // silently ignored flag (the pattern every other CLI override follows).
    if let Some(mode) = cli.randomx_mode.as_deref() {
        match mode {
            "auto" => config.randomx.mode = crate::config::RandomXMode::Auto,
            "fast" => config.randomx.mode = crate::config::RandomXMode::Fast,
            "light" => config.randomx.mode = crate::config::RandomXMode::Light,
            other => {
                eprintln!("Error: --randomx-mode '{other}' is not one of auto|fast|light");
                std::process::exit(2);
            }
        }
    }
    if let Some(pct) = cli.donation_percent {
        if !(0.0..=100.0).contains(&pct) {
            eprintln!(
                "Warning: --donation-percent {pct} is outside [0, 100]; treated as 0 (no donations)"
            );
        }
    }

    // --stratum-nonce-width does not force a global width; detection is
    // per-pool and automatic. The flag is accepted so existing launch scripts
    // still start, and say so once.
    if cli.stratum_nonce_width.is_some() {
        eprintln!(
            "Note: --stratum-nonce-width is deprecated and ignored; \
             stratum pools are probed for their accepted nonce width at connect."
        );
    }
    cli_overrides.apply_to(&mut config);
    // Fail fast on an unusable pool list: no enabled pools, empty endpoints,
    // or enabled pools that disagree on algorithm (single-engine constraint).
    if let Err(e) = config.validate_pools() {
        eprintln!("Error: {e}");
        process::exit(1);
    }
    // Donations are a pure fraction knob (0 = off); nothing to validate.

    // ── VM placement resolution ────────────────────────────────────────────
    // Explicit max_randomx_vms > tuning verdict > all-logical-cores default.
    // Done early so --check reports the effective value; the L3 cap is a pure
    // CPUID read and is applied here too.
    let mut vm_res = resolve_vm_policy(&config);
    // --threads is an instruction from the caller (a supervisor honouring a
    // user's percentage), so it outranks the tuning verdict AND the L3 cap.
    // Clamp only to hardware: below 1 is meaningless, above the logical count
    // would oversubscribe and thrash.
    if let Some(requested) = cli.threads {
        let total = numa::total_logical_processors().max(1);
        let want = requested.clamp(1, total);
        if want != requested {
            eprintln!(
                "Warning: --threads {requested} clamped to {want} (machine has {total} logical processors)"
            );
        }
        vm_res = VmResolution {
            max_vms: want,
            allow_smt: config.mining.allow_smt,
            note: Some(format!(
                "--threads {want} (explicit; outranks the [tuning] verdict)"
            )),
            bypass_l3_cap: true,
        };
    }

    // ── --check: pre-flight self-test, then exit (never mines) ───────────────
    if cli.check {
        let (capped_vms, _) = apply_l3_cap(&vm_res);
        let report = onboard::run_check(&config, capped_vms);
        println!("{}", report.render());
        process::exit(if report.failures() == 0 { 0 } else { 1 });
    }

    // ── First-run bench-sweep offer ─────────────────────────────────────
    // Mining path only (wizard/check/bench modes exited or are excluded).
    // When the machine has NO matching tuning verdict and VM placement is
    // auto, offer to run --bench-sweep right now with a time estimate. On
    // "yes": sweep, write the verdict to config.toml as normal, then pull
    // the fresh [tuning] section into this run's config and re-resolve
    // placement below, so the miner then continues on the swept verdict
    // (equivalent to a restart on that config, without a second process).
    if let Some(secs) = maybe_offer_bench_sweep(&cli, loaded_from_file, &config) {
        match run_bench_sweep(&config, &config_path, secs) {
            Ok(()) => {
                match Config::load(&config_path) {
                    ConfigLoad::Loaded(reloaded) => {
                        // Only [tuning] was touched by the sweep; taking just
                        // that section preserves the CLI overrides applied
                        // above (report-secs, api flags, …).
                        config.tuning = reloaded.tuning;
                        eprintln!("Tuning verdict loaded; continuing with the swept placement.");
                    }
                    other => {
                        eprintln!("Error: config unusable after sweep: {other:?}");
                        process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("Bench sweep error: {e}; continuing with the default placement.");
            }
        }
        // Re-resolve AFTER a possible sweep so the fresh verdict governs
        // this run (the earlier resolution used the pre-sweep config).
        vm_res = resolve_vm_policy(&config);
    }

    // First-run guidance: the #1 "is it broken?" question from new miners is a
    // quiet first minutes. State the expectation up front so a normal slow
    // start is not mistaken for a dead miner. Console-only: this note exists
    // precisely for people watching the terminal, not the log. Bold magenta
    // ("1;35") is the intentional guidance class: Tari-themed color that must
    // stand out (full SGR taxonomy in crate::console module docs).
    // Skipped under --bench-sweep: a bench run never submits shares, so the
    // live-mining guidance is noise there.
    if cli.bench_sweep.is_none() {
        // Word the guidance per work source: stratum pools accept low-difficulty
        // shares (success line 'Share accepted!'); proxy mode only ever submits
        // blocks at network difficulty, so its success line is 'Block submitted!'
        // and a quiet stretch lasts far longer. A mixed failover chain shows both.
        let has_stratum = config
            .pools
            .iter()
            .any(|p| p.enabled && p.work_source == "stratum");
        let note = if has_stratum {
            "Note: the first accepted share can take some time depending on pool \
             difficulty - a live hashrate with 0 shares for a few minutes is \
             normal - watch for a 'Share accepted!' line before troubleshooting."
        } else {
            "Note: proxy mode submits blocks at network difficulty, so the first \
             one can take much longer than a pool share - a live hashrate with no \
             submissions for a while is normal - watch for a 'Block submitted!' \
             line before troubleshooting."
        };
        nexus::logging::stderr_colored(note, "1;35");
        if has_stratum {
            // Shares and money run on different clocks: a share is minutes, a
            // payout waits for the pool's minimum balance, which is days on
            // desktop hardware.
            nexus::logging::stderr_colored(
                "Note: pools also pay out only once your balance reaches their \
                 minimum, so money arrives days after the first accepted share.",
                "1;35",
            );
        }
    }

    if loaded_from_file {
        info!("Configuration loaded from: {}", config_path);
    } else {
        info!("Running with built-in defaults (no config file)");
    }
    // L3 cap computed here so the banner reports the value mining will
    // actually use; the warn follows immediately instead of appearing
    // several sections later.
    let (max_vms, l3_cap_msg) = apply_l3_cap(&vm_res);
    // Tracing is file-only; the startup console is curated eprintln, mirror
    // this line there too (same pattern as the "VM placement" note below).
    let vm_line = format!(
        "Max RandomX VMs: {} (SMT {})",
        max_vms,
        if vm_res.allow_smt { "on" } else { "off" }
    );
    info!("{vm_line}");
    nexus::logging::stderr_colored(&vm_line, "");
    if let Some(msg) = &l3_cap_msg {
        warn!("L3 cache thread cap: {}", msg);
        // Console twin: without it the reduced count above has no visible
        // reason on L3-constrained boxes (tracing is file-only).
        nexus::logging::stderr_colored(&format!("  L3 cache thread cap: {msg}"), "1;33");
    }
    // Placement explanation (verdict applied / mismatch fallback / SMT cap)
    // (emitted only once logging exists, so it survives into the log file).
    if let Some(note) = &vm_res.note {
        info!("VM placement: {note}");
        nexus::logging::stderr_colored(&format!("  VM placement: {note}"), "");
    }
    info!(
        "Hashrate report interval: {}s (0 = disabled)",
        config.display.hashrate_report_secs
    );

    // ── MSR modulation ──────────────────────────────────────────────────
    // Apply the auto-detected (or custom) power-management MSR writes before
    // mining starts. The guard is created from `&config.randomx` BEFORE
    // `config` is moved into start_mining, and held until the end of this
    // scope so its Drop restores the original register values on every normal
    // exit path (graceful stop, mining error). A hard force-quit (2nd Ctrl+C →
    // process::exit(130)) skips destructors, so that restore is skipped too.
    let (msr_status, _msr_guard) = match msr::apply(&config.randomx) {
        Ok(guard) => (guard.summary().to_string(), Some(guard)),
        Err(e) => {
            // Never fatal: a missing or locked MSR device just means lower
            // hashrate. Mining continues.
            // apply() already logged the specific reason. The banner line
            // carries the remedy too: on a first run the common cause is an
            // unprivileged start, and "FAILED" alone reads as a broken miner.
            warn!("Continuing to mine without MSR modulation (see log above: {e})");
            (
                format!(
                    "not applied; {e}; run as root with the msr module loaded to \
                     enable it (mining continues without it)"
                ),
                None,
            )
        }
    };

    // ── L3 cache–based thread cap (applied at banner time) ──────────────
    // On CPUs with limited L3 (e.g. EPYC 7551P), running all cores causes
    // massive L3 thrashing and hashrate collapse; the cap was computed
    // before the "Max RandomX VMs" line so the banner reports the effective
    // value. Topology is needed here for huge-page sizing.
    let nodes = numa::topology();

    // ── Huge pages ──────────────────────────────────────────────────────
    // Linux: automatically raise vm.nr_hugepages before mining and restore it
    // on graceful shutdown. Best-effort only: requires root, and if the miner
    // write sysctl the miner continues without huge pages (lower hashrate).
    // The guard's Drop restores the original value; process::exit(130) from a
    // hard force-quit skips destructors, so no restore happens there.
    // Windows: no pool to manage; large pages come from the RandomX C
    // allocator's SeLockMemoryPrivilege path. probe() verifies up front whether this process can actually use them, so the
    // status line reports reality instead of a guess.
    // The outcome enum drives both the banner text and its color, never
    // parsed out of the rendered string (C3).
    let (hugepages_status, _hugepages_guard): (
        hugepages::HugePagesStatus,
        Option<hugepages::HugePagesGuard>,
    ) = if config.randomx.huge_pages {
        #[cfg(target_os = "windows")]
        {
            // Without elevation every large-page allocation silently
            // falls back to 4 KB pages, so say so loudly. Nothing to guard:
            // the privilege is per-process and dies with it.
            let probe = hugepages::probe();
            if probe.available {
                (
                    hugepages::HugePagesStatus::Privileged {
                        page_size_kb: probe.page_size_bytes / 1024,
                    },
                    None,
                )
            } else {
                (hugepages::HugePagesStatus::NoPrivilege, None)
            }
        }
        #[cfg(target_os = "linux")]
        {
            hugepages::HugePagesGuard::try_enable(nodes.len(), max_vms)
        }
        // Other platforms (e.g. macOS): no hugepage pool exists to
        // manage, and the RandomX allocator has no large-page path here: it
        // uses regular 4 KB pages. Nothing to guard.
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            (hugepages::HugePagesStatus::Unavailable, None)
        }
    } else {
        debug!("hugepages: disabled in config; skipping");
        (hugepages::HugePagesStatus::Disabled, None)
    };

    // 1 GiB dataset pages: the fork (rev a4191426) maps the ~2080 MB dataset
    // with MAP_HUGE_1GB when a 1 GiB hugetlb pool exists. Provision/raise
    // that pool here (separate sysfs pool from vm.nr_hugepages); Windows has
    // no 1 GiB large pages at all (GetLargePageMinimum() is 2 MB), so this
    // is a no-op there.
    #[cfg(target_os = "linux")]
    let _one_gib_guard: Option<hugepages::OneGibGuard> = if config.randomx.huge_pages {
        hugepages::OneGibGuard::try_enable(nodes.len())
    } else {
        None
    };

    // ── Startup status (MSR / NUMA / huge pages) ────────────────────────
    // The log file carries full detail; these curated lines make a
    // double-clicked console window show whether each feature took effect.
    // ── Process priority ────────────────────────────────────────────────
    // Applied once, before any mining thread exists, so the VMs inherit the
    // class. Never fatal: a rejected level (negative nice without privileges,
    // a locked-down Windows class) warns and the miner runs as it was.
    let priority_level = cli
        .priority
        .unwrap_or(config.mining.priority)
        .min(priority::MAX_LEVEL);
    let (priority_status, priority_code) = match priority::apply(priority_level) {
        Ok(None) => ("default (unchanged)".to_string(), "2"),
        Ok(Some(label)) => (format!("{label} (level {priority_level})"), "32"),
        Err(e) => {
            warn!("Continuing without the requested priority: {e}");
            (format!("FAILED; {e}"), "1;33")
        }
    };

    let section = "SYSTEM TUNING";
    nexus::logging::stderr_colored(section, "1");
    info!("{section}");

    let priority_line = format!("  Priority: {priority_status}");
    nexus::logging::stderr_colored(&priority_line, priority_code);
    info!("{priority_line}");

    // Color from the guard's outcome class, not from parsing `msr_status`
    // "skipped; no known preset" has a real hashrate impact and must
    // be visible, while an explicit config opt-out stays dim. Tuning status
    // uses its own classes: plain green for OK, bold amber for
    // degraded or blocked, never the share accept/reject colors.
    let msr_code = match _msr_guard.as_ref() {
        None => "1;33", // failed; degraded state, warning tier (S1)
        Some(guard) => match guard.state() {
            msr::MsrState::Applied => "32",         // applied; tuning OK (S1)
            msr::MsrState::DisabledByConfig => "2", // off by config/choice; dim
            msr::MsrState::NoKnownPreset => "1;33", // untuned power management; visible (C3)
        },
    };
    let line = format!("  MSR: {msr_status}");
    nexus::logging::stderr_colored(&line, msr_code);
    info!("{line}");

    // One accurate NUMA statement at startup: "logical CPUs", not
    // "cores": cpus.len() counts hyperthreads on SMT machines; and pinning
    // is per core (assign_vms_to_nodes), never per node. The per-node CPU
    // ranges live at debug level in the mining banner, not here.
    let numa_status = if nodes.is_empty() {
        "unavailable; no pinning".to_string()
    } else if nodes.len() >= 2 {
        let cpus: usize = nodes.iter().map(|n| n.cpus.len()).sum();
        format!(
            "{} node(s), {} logical CPUs; one ~2 GiB dataset replica per \
             node, VMs pinned per core",
            nodes.len(),
            cpus
        )
    } else {
        format!(
            "single node ({} logical CPUs); one shared dataset, VMs pinned per core",
            nodes[0].cpus.len()
        )
    };
    let line = format!("  NUMA: {numa_status}");
    nexus::logging::stderr_colored(&line, if nodes.is_empty() { "2" } else { "" });
    info!("{line}");

    // RandomX memory layout: the one line that explains why a hashrate is what
    // it is. Light mode is ~8x slower per thread by design; saying so here
    // avoids that reading as a regression.
    let resolved_mode = config.randomx.mode.resolve();
    let mode_line = match resolved_mode {
        crate::config::RandomXMode::Light => {
            "  RandomX mode: light; no dataset, one shared 256 MiB cache (4-8x slower per thread, instant seed changes)".to_string()
        }
        _ => {
            let detail = if config.randomx.mode == crate::config::RandomXMode::Auto {
                "auto -> fast"
            } else {
                resolved_mode.as_str()
            };
            format!("  RandomX mode: {detail}; full dataset per NUMA node (maximum hashrate)")
        }
    };
    nexus::logging::stderr_colored(&mode_line, "1;34");
    info!("{mode_line}");

    if let Some(msg) = &l3_cap_msg {
        // Already warned to the log above: console only.
        let line = format!("  L3 cache thread cap: {msg}");
        nexus::logging::stderr_colored(&line, "");
    }

    // Color from the outcome variant, not from parsing the status string
    // (C3): partial allocation and blocked/failed states must be visible;
    // only an explicit config opt-out stays dim. Tuning OK is plain green
    // and degraded or blocked is bold amber, its own classes, never the
    // share accept/reject colors.
    let hp_code = match &hugepages_status {
        hugepages::HugePagesStatus::Raised { .. }
        | hugepages::HugePagesStatus::AlreadySufficient { .. }
        | hugepages::HugePagesStatus::Privileged { .. } => "32", // active; tuning OK (S1)
        hugepages::HugePagesStatus::Partial { .. } => "1;33", // partial allocation; visible (C3)
        hugepages::HugePagesStatus::WriteFailed(_)
        | hugepages::HugePagesStatus::Unreadable
        | hugepages::HugePagesStatus::NoPrivilege => "1;33", // blocked/failed; warning tier (S1)
        hugepages::HugePagesStatus::Unavailable => "2", // no mechanism on this platform; dim, not a failure (C3)
        hugepages::HugePagesStatus::Disabled => "2",    // off by config; dim
    };
    let line = format!("  Huge pages: {}", hugepages_status.display());
    nexus::logging::stderr_colored(&line, hp_code);
    info!("{line}");

    // 1 GiB dataset pool status (Linux only; None elsewhere / before probe).
    #[cfg(target_os = "linux")]
    if config.randomx.huge_pages {
        if let Some(s) = hugepages::one_gib_status() {
            let og_code = match s {
                hugepages::OneGibStatus::Raised | hugepages::OneGibStatus::Reserved => "32", // 1 GiB pages in play; tuning OK (S1)
                hugepages::OneGibStatus::NotReserved => "1;33", // dataset on 2 MiB fallback; visible (C3)
                hugepages::OneGibStatus::Unsupported => "2",    // kernel limitation; dim
            };
            let og_line = format!("  1 GiB dataset pages: {}", s.display());
            nexus::logging::stderr_colored(&og_line, og_code);
            info!("{og_line}");
        }
    }

    // ── Notification dispatcher: no local channels; email delivery is
    // CentCom's, events render into its channel-neutral envelope ───────────
    // Miner identity is process-level: the first enabled pool's worker_id,
    // falling back to its wallet address. It does not change on failover:
    // the active pool is surfaced in the API/logs separately.
    let miner_id = config.miner_identity();
    let notifier = Arc::new(notifications::Dispatcher::build(miner_id));

    // ── Pool failover chain (src/pool_failover.rs) ─────────────────────
    // One ordered list of proxy AND stratum pools, shared by the config
    // watcher (live replace on hot-reload), the mining drivers (per-fetch
    // selection + failover accounting), and the API (active-pool display).
    // Startup stamp: seed every entry with the (CLI-overridden) donation
    // percentage: the watcher refreshes the stamp on every hot-reload.
    let mut seeded_pools = config.pools.clone();
    for p in seeded_pools.iter_mut() {
        p.donation_percent = config.donations.percent;
    }
    let pool_manager = Arc::new(crate::pool_failover::PoolManager::new(seeded_pools));

    // Donation status at startup (console + log): share and recipients.
    // The addresses are hard-coded in nexus and verifiable in the binary.
    // Skipped under --bench-sweep: a bench run never mines, so the
    // donation share/recipients are noise there.
    if cli.bench_sweep.is_none() {
        let pct = config.donations.percent;
        let head = format!(
            "Donations: {}; set [donations] percent in config.toml (0 = off)",
            nexus::donation::describe_percent(pct)
        );
        nexus::logging::stderr_colored(&format!("  {head}"), "1;34"); // bold blue; banner head
        info!("{head}");
        if pct > 0.0 && pct <= 100.0 {
            for (label, addr) in [
                ("developers (half)", nexus::donation::DEVELOPERS_ADDRESS),
                (
                    "Tari dev community (half)",
                    nexus::donation::COMMUNITY_ADDRESS,
                ),
            ] {
                let line = format!("Donation to {label}: {addr}");
                nexus::logging::stderr_colored(&format!("  {line}"), "34");
                info!("{line}");
            }
        }
    }

    // ── Config hot-reload ────────────────────────────────────────────────
    // The shared handle is the single source of live values; the watcher
    // thread swaps in reloaded configs (live tier applied, restart-required
    // changes logged). Pool-list edits are applied LIVE to the shared pool
    // manager: no restart. CLI flags outrank the file for the whole run.
    let live_config = config_watch::shared(config.clone());
    // Live logging.level changes (config edit): re-apply the filter through
    // the reload handle. RUST_LOG pins the startup level, and --verbose forces
    // debug for this whole run, and in either case a TOML change can't override
    // it (same rule as edgecase). Unknown values are rejected with a warning
    // and the current level is kept.
    let apply_log_level: Option<config_watch::LogLevelApplier> =
        if std::env::var("RUST_LOG").is_ok() || cli.verbose {
            None
        } else {
            let fh_for_level = filter_handle.clone();
            Some(Arc::new(move |level: String| {
                match level.as_str() {
                    "trace" | "debug" | "info" | "warn" | "error" => {}
                    _ => {
                        tracing::warn!(
                            "ignoring unknown logging.level '{level}' \
                             (expected error|warn|info|debug|trace); keeping current level"
                        );
                        return;
                    }
                }
                match fh_for_level.reload(tracing_subscriber::EnvFilter::new(&level)) {
                    Ok(()) => tracing::info!("logging.level applied live: {level}"),
                    Err(e) => tracing::warn!("failed to apply logging.level '{level}': {e}"),
                }
            }))
        };
    // The CentCom poller (mining path below) needs its own copy: this
    // hands the file watcher one while keeping `apply_log_level` alive for it.
    let (config_watch_shutdown, config_watch_handle) = {
        let shutdown_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let overrides = cli_overrides.clone();
        let handle = config_watch::spawn_watcher(
            config_path.clone(),
            Arc::clone(&live_config),
            Arc::clone(&pool_manager),
            overrides,
            apply_log_level.clone(),
            Arc::clone(&shutdown_flag),
        );
        (shutdown_flag, handle)
    };

    // CentCom re-poll, heartbeat, and event-poster threads are spawned on
    // the mining path below (bench runs are short-lived and never mine;
    // no heartbeats).
    let mut cc_thread_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    // Start the miner (or a benchmark/sweep, which never touches the proxy)
    let exit_code = if let Some(secs) = cli.bench_sweep {
        if !loaded_from_file {
            error!(
                "Bench sweep error: no config file to write the verdict to; \
                 run with a config file (-c/--config) or create one with --wizard"
            );
            1
        } else {
            match run_bench_sweep(&config, &config_path, secs) {
                Ok(()) => 0,
                Err(e) => {
                    error!("Bench sweep error: {}", e);
                    1
                }
            }
        }
    } else if let Some(secs) = cli.bench {
        info!(
            "Bench mode: {} VM(s) for {}s (proxy not used)",
            max_vms, secs
        );
        match mining::bench(
            max_vms,
            secs,
            config.randomx.huge_pages,
            config.randomx.mode,
        ) {
            Ok(()) => 0,
            Err(e) => {
                error!("Bench error: {}", e);
                1
            }
        }
    } else {
        // ── CentCom: re-poll + heartbeat threads (only when enabled) ────
        let hash_counter = mining::HashCounter::new();
        if let Some(cc_cfg) = config.centcom.clone() {
            // Clone for the event poster BEFORE cc_cfg moves into the
            // heartbeat below (audit: no re-unwrap of config.centcom).
            let cc_poster_cfg = cc_cfg.clone();
            // Same CLI overrides the file watcher uses, so a managed update can't
            // clobber an explicit flag either.
            let cc_overrides = cli_overrides.clone();
            cc_thread_handles.push(centcom::spawn_poller(
                cc_cfg.clone(),
                loaded_from_file.then(|| config_path.clone()),
                Arc::clone(&live_config),
                Arc::clone(&pool_manager),
                cc_overrides,
                apply_log_level,
                cc_cache_path,
                cc_last_updated_at,
                Arc::clone(&config_watch_shutdown),
            ));
            cc_thread_handles.push(centcom::spawn_heartbeat(
                cc_cfg,
                started_at,
                hash_counter.clone(),
                Arc::clone(&pool_manager),
                Arc::clone(&config_watch_shutdown),
            ));
            // Event poster: drains the CentCom-dedicated event queue (not the
            // API-visible ring) and posts batches to the fleet service at
            // heartbeat cadence.
            cc_thread_handles.push(centcom::spawn_event_poster(
                cc_poster_cfg,
                notifier.centcom_queue(),
                Arc::clone(&config_watch_shutdown),
            ));
        }

        // Pass NUMA topology to start_mining so it can log node details.
        match mining::start_mining(
            live_config,
            pool_manager,
            max_vms,
            nodes,
            notifier,
            if loaded_from_file {
                Some(config_path.clone())
            } else {
                None
            },
            hash_counter,
        )
        .await
        {
            Ok(_) => {
                info!("Miner stopped gracefully");
                0
            }
            Err(e) => {
                error!("Miner error: {}", e);
                1
            }
        }
    };
    // Stop the watcher before exiting (it observes the same shutdown the
    // miner used, but the mining loop exits on its own timeline: signal it
    // directly so the thread doesn't linger).
    config_watch_shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = config_watch_handle {
        let _ = h.join();
    }
    // CentCom poller/heartbeat threads share the same shutdown flag.
    for h in cc_thread_handles {
        let _ = h.join();
    }
    // Drop the guards explicitly so both restores run on every exit path:
    // process::exit skips destructors (the MSR and hugepage sysctl would
    // otherwise stay modified after a mining error or graceful stop). A hard
    // force-quit (2nd Ctrl+C → process::exit(130) in the signal handler)
    // still skips them (inherent to process::exit).
    drop(_msr_guard);
    // HugePagesGuard carries restore state on Linux only; on Windows it is a
    // unit type with nothing to restore (hugepages.rs), so the explicit drop
    // before process::exit is meaningless there: gate it to keep clippy's
    // drop_non_drop (which only fires under the MSVC leg) happy.
    #[cfg(target_os = "linux")]
    drop(_hugepages_guard);
    process::exit(exit_code);
}

#[cfg(test)]
mod bench_sweep_tests {
    use super::*;

    fn tuning_section() -> String {
        "[tuning]\ncpu = \"Test CPU\"\nphysical_cores = 6\nlogical_cores = 12\nvm_count = 6\nallow_smt = false\ntotal_hashrate = 4500.0\nbench_secs = 45\nxtminer_version = \"0.6.0\"\n".to_string()
    }

    #[test]
    fn tuning_section_replaces_existing() {
        let existing =
            "[donations]\npercent = 1\n\n[tuning]\ncpu = \"Old\"\nvm_count = 99\n\n[api]\nport = 18088\n".to_string();
        let out = replace_tuning_section(&existing, &tuning_section());
        assert!(out.contains("[donations]"));
        assert!(out.contains("[api]"), "later sections must survive: {out}");
        assert!(!out.contains("Old"), "stale verdict must be removed: {out}");
        assert!(out.contains("vm_count = 6"));
        // The replacement lands at EOF, after [api].
        let api_pos = out.find("[api]").unwrap();
        let tun_pos = out.find("[tuning]").unwrap();
        assert!(api_pos < tun_pos);
        // Result must still be valid TOML.
        toml::from_str::<toml::Value>(&out).expect("replaced file must parse");
    }

    #[test]
    fn tuning_section_appends_when_absent() {
        let out = replace_tuning_section("[donations]\npercent = 1\n", &tuning_section());
        assert!(out.contains("percent = 1"));
        assert!(out.contains("[tuning]"));
        toml::from_str::<toml::Value>(&out).expect("appended file must parse");
    }

    #[test]
    fn tuning_section_at_eof_replaced_without_duplication() {
        let existing = "[[pool]]\nurl = \"x\"\n\n[tuning]\nvm_count = 1\n".to_string();
        let out = replace_tuning_section(&existing, &tuning_section());
        assert_eq!(out.matches("[tuning]").count(), 1, "{out}");
        assert!(out.contains("vm_count = 6"));
    }

    #[test]
    fn resolution_no_verdict_defaults_to_logical() {
        let mut cfg = Config::default();
        cfg.mining.max_randomx_vms = 0;
        cfg.tuning = config::TuningConfig::default();
        let res = resolve_vm_policy(&cfg);
        // SMT wins total throughput on every fleet box measured; the
        // no-verdict default is all logical cores.
        assert_eq!(res.max_vms, numa::topology_fingerprint().2.max(1));
        assert!(res.allow_smt);
        assert!(res.note.is_none());
    }

    #[test]
    fn resolution_mismatched_verdict_warns_and_falls_back() {
        let mut cfg = Config::default();
        cfg.mining.max_randomx_vms = 0;
        cfg.tuning = config::TuningConfig {
            cpu: "Definitely Not This CPU".to_string(),
            physical_cores: 2,
            logical_cores: 4,
            vm_count: 2,
            allow_smt: false,
            total_hashrate: 1.0,
            bench_secs: 5,
            curve_counts: vec![],
            curve_rates: vec![],
            xtminer_version: "x".to_string(),
        };
        let res = resolve_vm_policy(&cfg);
        assert_eq!(res.max_vms, numa::topology_fingerprint().2.max(1));
        assert!(res.allow_smt);
        let note = res.note.expect("mismatch must be explained");
        assert!(note.contains("does not match"), "{note}");
    }

    #[test]
    fn resolution_matching_verdict_applies() {
        let (brand, physical, logical) = numa::topology_fingerprint();
        if brand.is_empty() || physical == 0 {
            return; // no fingerprint on this host; nothing to assert
        }
        let mut cfg = Config::default();
        cfg.mining.max_randomx_vms = 0;
        cfg.tuning = config::TuningConfig {
            cpu: brand,
            physical_cores: physical,
            logical_cores: logical,
            vm_count: 3,
            allow_smt: true,
            total_hashrate: 9.0,
            bench_secs: 7,
            curve_counts: vec![],
            curve_rates: vec![],
            xtminer_version: "x".to_string(),
        };
        let res = resolve_vm_policy(&cfg);
        assert_eq!(res.max_vms, 3);
        assert!(res.allow_smt);
        assert!(res.note.unwrap().contains("verdict"));
    }

    #[test]
    fn resolution_explicit_outranks_verdict_and_caps_smt() {
        let (_, physical, _) = numa::topology_fingerprint();
        if physical == 0 {
            return;
        }
        // Explicit count with SMT off must cap to the physical core count,
        // even when a (matching or not) verdict says otherwise.
        let mut cfg = Config {
            tuning: config::TuningConfig {
                cpu: "Whatever".to_string(),
                physical_cores: 1,
                logical_cores: 2,
                vm_count: 1,
                allow_smt: true,
                total_hashrate: 1.0,
                bench_secs: 5,
                curve_counts: vec![],
                curve_rates: vec![],
                xtminer_version: "x".to_string(),
            },
            ..Config::default()
        };
        cfg.mining.max_randomx_vms = physical * 4;
        cfg.mining.allow_smt = false;
        let res = resolve_vm_policy(&cfg);
        assert_eq!(res.max_vms, physical);
        assert!(!res.allow_smt);
        assert!(res.note.unwrap().contains("allow_smt"));
        // SMT opted in: no cap.
        cfg.mining.allow_smt = true;
        let res = resolve_vm_policy(&cfg);
        assert_eq!(res.max_vms, physical * 4);
    }

    #[test]
    fn sweep_choice_maps_and_rejects() {
        assert_eq!(sweep_choice_for("1"), Some(10));
        assert_eq!(sweep_choice_for("2"), Some(20));
        assert_eq!(sweep_choice_for("3"), Some(30));
        assert_eq!(sweep_choice_for(" 3 \n"), Some(30));
        // Enter / EOF / anything else = skip.
        assert_eq!(sweep_choice_for(""), None);
        assert_eq!(sweep_choice_for("\n"), None);
        assert_eq!(sweep_choice_for("4"), None);
        assert_eq!(sweep_choice_for("yes"), None);
        assert_eq!(sweep_choice_for("0"), None);
    }

    #[test]
    fn sweep_estimate_counts_both_passes() {
        // Two passes over every count: 32 logical, 20 s → 32*20*2.
        assert_eq!(sweep_estimate_secs(32, 20), 1280);
        assert_eq!(sweep_estimate_secs(1, 30), 60);
    }

    #[test]
    fn sweep_menu_lists_choices_and_estimates() {
        let text = sweep_menu_text(16, 32, "HDR\n");
        assert!(text.starts_with("HDR\n"), "{text}");
        for secs in [10, 20, 30] {
            assert!(
                text.contains(&format!(
                    "[{}] {} s per point",
                    SWEEP_CHOICES.iter().position(|c| *c == secs).unwrap() + 1,
                    secs
                )),
                "{text}"
            );
        }
        // 32 logical × 10 s × 2 passes = 640 s → ceil 11 min.
        assert!(text.contains("≈11 min"), "{text}");
        assert!(text.contains("[Enter] skip"), "{text}");
        assert!(text.contains("(16P/32L detected)"), "{text}");
    }

    #[test]
    fn atomic_write_roundtrip_and_permissions() {
        let dir = std::env::temp_dir().join(format!("xtminer-sweep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "[donations]\npercent = 1\n").unwrap();
        // Capture the original owner before the replace: the atomic write
        // must not change it (the sudo-run-miner capture bug).
        #[cfg(unix)]
        let (orig_uid, orig_gid) = {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(&path).unwrap();
            (m.uid(), m.gid())
        };
        let updated =
            replace_tuning_section(&std::fs::read_to_string(&path).unwrap(), &tuning_section());
        write_config_atomic(path.to_str().unwrap(), &updated).expect("atomic write");
        let cfg: Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(cfg.tuning.vm_count, 6);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o600, 0o600, "owner rw floor required, got {mode:o}");
        }
        // Ownership must survive the replace (the sudo-run-miner capture bug).
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(&path).unwrap();
            assert_eq!(m.uid(), orig_uid, "uid changed by atomic replace");
            assert_eq!(m.gid(), orig_gid, "gid changed by atomic replace");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod api_token_tests {
    use super::*;

    #[test]
    fn token_file_is_trimmed() {
        let dir = std::env::temp_dir().join(format!("xtminer-token-trim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token.txt");
        std::fs::write(&path, "  secret-token\n").unwrap();
        assert_eq!(
            read_token_file(path.to_str().unwrap()).unwrap(),
            "secret-token"
        );
        assert!(read_token_file(dir.join("missing").to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn precedence_file_beats_flag() {
        let dir = std::env::temp_dir().join(format!("xtminer-token-pre-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token.txt");
        std::fs::write(&path, "from-file\n").unwrap();
        let cli = Cli {
            // Only the token fields matter; the rest are None/off.
            ..clap::Parser::parse_from(["xtminer", "--api-token", "from-flag"])
        };
        let cli = Cli {
            api_token_file: Some(path.to_str().unwrap().to_string()),
            ..cli
        };
        let tok = resolve_api_token(&cli).unwrap();
        assert_eq!(tok, "from-file");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod threads_flag_tests {
    use super::*;

    #[test]
    fn threads_flag_parses_into_the_cli() {
        let cli = <Cli as clap::Parser>::parse_from(["xtminer", "--threads", "48"]);
        assert_eq!(cli.threads, Some(48));
    }

    #[test]
    fn absent_threads_flag_keeps_the_config_policy() {
        let cli = <Cli as clap::Parser>::parse_from(["xtminer"]);
        assert_eq!(cli.threads, None);
    }

    #[test]
    fn url_and_user_parse_into_the_cli() {
        let cli = <Cli as clap::Parser>::parse_from([
            "xtminer",
            "--url",
            "pool.example.com:3333",
            "--user",
            "WALLET.Tari-universe",
        ]);
        assert_eq!(cli.url.as_deref(), Some("pool.example.com:3333"));
        assert_eq!(cli.user.as_deref(), Some("WALLET.Tari-universe"));
        assert_eq!(cli.work_source, None);
    }

    #[test]
    fn url_without_user_is_rejected() {
        // A supervisor that names a pool but no wallet would mine shares that
        // pay nobody; refuse to start instead.
        assert!(<Cli as clap::Parser>::try_parse_from(["xtminer", "--url", "pool:3333"]).is_err());
        assert!(<Cli as clap::Parser>::try_parse_from(["xtminer", "--user", "WALLET"]).is_err());
    }

    #[test]
    fn pool_flags_build_one_stratum_entry() {
        let entry = PoolEntry::from_cli("pool.example.com:3333", "WALLET.Tari-universe", None)
            .expect("valid pair");
        assert_eq!(entry.url, "pool.example.com:3333");
        assert_eq!(entry.wallet_address, "WALLET");
        assert_eq!(entry.work_source, "stratum");
        assert_eq!(entry.worker_separator, ".");
        assert_eq!(entry.worker_id, "Tari-universe");
        assert!(entry.enabled);
    }

    #[test]
    fn an_http_url_is_a_proxy_and_a_bare_address_keeps_the_default_worker() {
        let entry =
            PoolEntry::from_cli("http://127.0.0.1:18085", "WALLET", None).expect("valid pair");
        assert_eq!(entry.work_source, "proxy");
        assert_eq!(entry.wallet_address, "WALLET");
        assert_eq!(entry.worker_id, "XTMiner");
        // No separator in the user string, so the schema default stands.
        assert_eq!(entry.worker_separator, ".");
    }

    #[test]
    fn an_explicit_work_source_outranks_the_url_shape() {
        // A proxy reachable without a scheme is still a proxy when said so.
        let entry =
            PoolEntry::from_cli("127.0.0.1:18085", "WALLET", Some("proxy")).expect("valid pair");
        assert_eq!(entry.work_source, "proxy");
        assert!(PoolEntry::from_cli("pool:3333", "WALLET", Some("stratum")).is_ok());
        assert!(PoolEntry::from_cli("pool:3333", "WALLET", Some("tor")).is_err());
    }

    #[test]
    fn a_pair_without_a_wallet_is_rejected() {
        assert!(PoolEntry::from_cli("pool:3333", "   ", None).is_err());
        assert!(PoolEntry::from_cli("pool:3333", ".Tari-universe", None).is_err());
        assert!(PoolEntry::from_cli("   ", "WALLET", None).is_err());
    }

    #[test]
    fn a_scheme_less_local_url_needs_an_explicit_work_source() {
        // A supervisor's proxy URL is `127.0.0.1:<port>` with no scheme, so
        // auto calls it stratum, which is why main() warns on exactly this
        // combination.
        let inferred = PoolEntry::from_cli("127.0.0.1:18085", "WALLET", None).expect("valid pair");
        assert_eq!(inferred.work_source, "stratum");
        assert!(config::is_loopback_url(&inferred.url));

        let declared =
            PoolEntry::from_cli("127.0.0.1:18085", "WALLET", Some("proxy")).expect("valid pair");
        assert_eq!(declared.work_source, "proxy");
    }

    #[test]
    fn loopback_detection_sees_through_schemes_and_ports() {
        use config::is_loopback_url;
        assert!(is_loopback_url("127.0.0.1:18085"));
        assert!(is_loopback_url("http://127.0.0.1:18085"));
        assert!(is_loopback_url("https://localhost:18085"));
        assert!(is_loopback_url("localhost:18085"));
        assert!(is_loopback_url("[::1]:18085"));
        assert!(!is_loopback_url("pool.example.com:3333"));
        assert!(!is_loopback_url("127.0.0.1.example.com:3333"));
    }

    #[test]
    fn daemon_selects_proxy_mode() {
        let cli = <Cli as clap::Parser>::parse_from([
            "xtminer",
            "--url",
            "127.0.0.1:18085",
            "--user",
            "WALLET",
            "--daemon",
        ]);
        assert!(cli.daemon);
        let entry = PoolEntry::from_cli(
            &cli.url.clone().unwrap(),
            &cli.user.clone().unwrap(),
            effective_work_source(cli.daemon, cli.work_source.as_deref()).expect("no conflict"),
        )
        .expect("valid pair");
        assert_eq!(entry.work_source, "proxy");
        // The scheme-less local endpoint is a proxy here, so no warning path.
        assert_ne!(entry.work_source, "stratum");
    }

    #[test]
    fn daemon_requires_url_and_user() {
        assert!(<Cli as clap::Parser>::try_parse_from(["xtminer", "--daemon"]).is_err());
        assert!(<Cli as clap::Parser>::try_parse_from([
            "xtminer",
            "--daemon",
            "--url",
            "pool:3333"
        ])
        .is_err());
    }

    #[test]
    fn daemon_and_explicit_stratum_are_a_contradiction() {
        assert!(effective_work_source(true, Some("stratum")).is_err());
        assert_eq!(effective_work_source(true, Some("auto")), Ok(Some("proxy")));
        assert_eq!(
            effective_work_source(true, Some("proxy")),
            Ok(Some("proxy"))
        );
        assert_eq!(effective_work_source(true, None), Ok(Some("proxy")));
        // Without --daemon the explicit value passes through untouched, and an
        // unknown one is left for from_cli to reject by name.
        assert_eq!(effective_work_source(false, Some("tor")), Ok(Some("tor")));
        assert_eq!(effective_work_source(false, None), Ok(None));
    }

    /// A supervisor-supplied count is an instruction: it survives the L3 cap
    /// and says so, so the reduced number in the banner can never be mistaken
    /// for the request being honoured.
    #[test]
    fn explicit_threads_outrank_the_l3_cap() {
        let (capped, _) = numa::effective_max_vms(4096);
        if capped == 4096 {
            return; // no CPUID-derived cap on this host; nothing to outrank
        }
        let res = VmResolution {
            max_vms: 4096,
            allow_smt: true,
            note: None,
            bypass_l3_cap: true,
        };
        let (count, msg) = apply_l3_cap(&res);
        assert_eq!(count, 4096, "explicit count must not be trimmed");
        let msg = msg.expect("the override must be reported");
        assert!(msg.contains("--threads 4096"), "message was: {msg}");
        assert!(msg.contains(&capped.to_string()), "message was: {msg}");
    }

    /// The same big number from `max_randomx_vms` in the config is still a
    /// heuristic input, so the cap keeps trimming it.
    #[test]
    fn config_pinned_count_still_obeys_the_l3_cap() {
        let (capped, _) = numa::effective_max_vms(4096);
        if capped == 4096 {
            return;
        }
        let res = VmResolution {
            max_vms: 4096,
            allow_smt: true,
            note: None,
            bypass_l3_cap: false,
        };
        let (count, msg) = apply_l3_cap(&res);
        assert_eq!(count, capped);
        assert!(msg.is_some());
    }
}
