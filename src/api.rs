// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! xmrig-compatible HTTP API for xtminer.
//!
//! Implements the subset of xmrig's HTTP API for Tari Universe, which polls `GET /2/summary` and reads
//! `connection.uptime` and `hashrate.total` ([10s, 60s, 15m]), plus the
//! `pause` / `resume` / `stop` JSON-RPC control methods and the config
//! read/replace endpoints, so xtminer can act as a drop-in replacement.
//!
//! Endpoints:
//!   GET  /1/summary, /2/summary, /api.json: miner summary (v1 = per-thread
//!                                            hashrate, v2 = extra fields)
//!   GET  /2/backends: CPU backend info
//!   GET  /1/config, /2/config: current config (masked)
//!   PUT  /1/config, /2/config: validate + atomically write the
//!                                            config file; the hot-reload watcher
//!                                            (config_watch.rs) applies it within
//!                                            its ~2s poll. Accepts TOML or JSON.
//!   GET  /log?lines=N: tail of logs/miner.log (GUI log
//!                                            pane; N clamped to 50..2000)
//!   GET  /1/events?limit=N: unified-vocabulary event feed
//!                                            (nexus notify::Event JSON; the
//!                                            ring the notifier fills)
//!   POST /json_rpc: methods pause, resume, stop,
//!                                            restart (re-exec in place)
//!
//! Auth: with a token configured, a
//! missing Authorization header is 401 and a wrong one is 403; with no token
//! configured requests are allowed (the server binds loopback only).
//!
//! Transport, routing, auth, request parsing, response writing, the restart
//! scheduler, and the deep-merge/mask helpers are nexus code. xtminer supplies the
//! xtminer-specific payloads via the `ApiHooks` impl below.

use crate::config::ApiConfig;
use crate::mining::HashCounter;
use crate::rate::{prune_samples, window_rate};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::info;

/// Hashrate windows exposed by the API:
/// [ShortInterval 10s, MediumInterval 60s, LargeInterval 15min].
pub(crate) const API_WINDOWS: [(u64, &str); 3] = [(10, "10s"), (60, "60s"), (900, "15m")];

/// Miner-side handles the API observes or controls: the shared counters,
/// flags, and pool chain it reads for /summary and flips via JSON-RPC.
/// Grouped so `ApiState::new` is not a many-argument positional dump where a
/// swapped pair compiles silently.
pub(crate) struct ApiResources {
    pub started: Instant,
    pub hash_counter: HashCounter,
    /// Same field as [`ApiState`].
    pub enabled: Arc<AtomicBool>,
    /// Same field as [`ApiState`].
    pub shutdown: Arc<AtomicBool>,
    pub max_vms: usize,
    pub num_nodes: usize,
    /// Same field as [`ApiState`].
    pub algo_name: &'static str,
    /// Same field as [`ApiState`].
    pub pools: Arc<crate::pool_failover::PoolManager>,
    /// Same field as [`ApiState`].
    pub shares_good: Arc<AtomicU64>,
    /// Same field as [`ApiState`].
    pub shares_bad: Arc<AtomicU64>,
    /// Same field as [`ApiState`].
    pub connected_since_ms: Arc<AtomicU64>,
}

/// The startup config snapshot the API serves when no hot-reload handle is
/// attached (tests, default runs), plus the on-disk path PUT /config writes.
pub(crate) struct ConfigSnapshot {
    /// Serialized config with secrets masked, built once at startup; used as
    /// a fallback when no hot-reload handle is attached (tests, default runs).
    pub config_json: Value,
    /// Path of the on-disk config file (`None` when running from built-in
    /// defaults). PUT /config merges into and rewrites this file; the hot-
    /// reload watcher (config_watch.rs) then applies it within its ~2s poll.
    pub config_path: Option<String>,
}

/// Everything the API server thread needs to answer requests.
pub(crate) struct ApiState {
    started: Instant,
    hash_counter: HashCounter,
    /// pause/resume control (json_rpc), observed by the mining loop.
    enabled: Arc<AtomicBool>,
    /// graceful stop (json_rpc "stop"), same flag as Ctrl+C.
    shutdown: Arc<AtomicBool>,
    max_vms: usize,
    num_nodes: usize,
    /// Active algorithm name (algorithm registry) for the summary/backend payloads.
    algo_name: &'static str,
    /// Pool failover chain. The API reports the active pool live (it changes
    /// on failover and with hot-reloaded config), so it holds a handle to the
    /// shared manager rather than a static url.
    pools: Arc<crate::pool_failover::PoolManager>,
    /// Accepted (200 status) block or share submissions.
    shares_good: Arc<AtomicU64>,
    /// Rejected by the proxy or pool.
    shares_bad: Arc<AtomicU64>,
    /// Unix millis when the CURRENT pool connection was established (0 = not
    /// connected). Owned by the notification dispatcher: stamped on first
    /// fetch success after startup or a confirmed loss, cleared on loss, so
    /// `connection.uptime` means "time since the current connection" (xmrig
    /// semantics) and does not reset per block.
    ///
    connected_since_ms: Arc<AtomicU64>,
    /// Serialized config with secrets masked, built once at startup; used as
    /// a fallback when no hot-reload handle is attached (tests, default runs).
    config_json: Value,
    /// Live shared config from the hot-reload watcher. When present, GET
    /// /config re-serializes the current config on every request, so values
    /// applied by PUT /config show up immediately instead of staying stale
    /// until a restart.
    live_config: Option<crate::config_watch::SharedConfig>,
    /// Path of the on-disk config file (`None` when running from built-in
    /// defaults). PUT /config merges into and rewrites this file; the hot-
    /// reload watcher (config_watch.rs) then applies it within its ~2s poll.
    config_path: Option<String>,
    /// Unified-vocabulary event ring (shared with the notification
    /// dispatcher), backs GET /1/events. Empty until the dispatcher's
    /// first send.
    event_log: Arc<nexus::notify::EventLog>,
}

impl ApiState {
    pub(crate) fn new(resources: ApiResources, snapshot: ConfigSnapshot) -> Self {
        let ApiResources {
            started,
            hash_counter,
            enabled,
            shutdown,
            max_vms,
            num_nodes,
            algo_name,
            pools,
            shares_good,
            shares_bad,
            connected_since_ms,
        } = resources;
        Self {
            started,
            hash_counter,
            enabled,
            shutdown,
            max_vms,
            num_nodes,
            algo_name,
            pools,
            shares_good,
            shares_bad,
            connected_since_ms,
            config_json: snapshot.config_json,
            live_config: None,
            config_path: snapshot.config_path,
            event_log: Arc::new(nexus::notify::EventLog::default()),
        }
    }

    /// Attach the unified event ring (shared with the notification
    /// dispatcher) so GET /1/events serves the live feed.
    pub(crate) fn with_event_log(mut self, log: Arc<nexus::notify::EventLog>) -> Self {
        self.event_log = log;
        self
    }

    /// Attach the hot-reload handle so GET /config reflects live changes.
    pub(crate) fn with_live_config(mut self, shared: crate::config_watch::SharedConfig) -> Self {
        self.live_config = Some(shared);
        self
    }

    /// The masked config document to serve: rebuilt from the live config when
    /// a hot-reload handle is attached (so PUT /config results are visible
    /// without a restart), otherwise the startup snapshot.
    /// The donation percentage actually in force. Read live so a hot reload
    /// or a CentCom push is reported truthfully; a supervisor that displays
    /// "1% donated" must not be reading a startup snapshot while the miner is
    /// donating something else.
    fn donation_percent(&self) -> f64 {
        match &self.live_config {
            Some(live) => live.load().donations.percent,
            None => self
                .config_json
                .get("donations")
                .and_then(|d| d.get("percent"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0),
        }
    }

    fn current_config_json(&self) -> Value {
        match &self.live_config {
            Some(live) => {
                let cfg = live.load();
                let mut v = serde_json::to_value(&**cfg).unwrap_or(Value::Null);
                mask_secrets(&mut v);
                v
            }
            None => self.config_json.clone(),
        }
    }
}

/// Mask every secret before it can leave the process over loopback: pool
/// login passwords, the API token and the CentCom token. GUI/Universe clients
/// never see a real credential in /config output. The mechanics live in nexus;
/// xtminer supplies its secret paths (`pool` is an array of tables, `[[pool]]`).
const SECRET_PATHS: &[(&str, &str)] = &[("pool", "password"), ("centcom", "token")];

pub fn mask_secrets(v: &mut Value) {
    nexus::config_util::mask_secrets(v, SECRET_PATHS);
}

// The auth check is nexus code:
// a configured token is required: missing header → 401,
// malformed or wrong token → 403; no token configured → all loopback requests
// allowed. Imported above as `check_auth`.

fn backend_info(state: &ApiState) -> Value {
    json!({
        "type": "cpu",
        "enabled": state.enabled.load(Ordering::Relaxed),
        "algorithms": [state.algo_name],
        "profile_name": state.algo_name.trim_start_matches("rx/"),
        "threads": state.max_vms,
        "numa_nodes": state.num_nodes,
        "huge_pages": huge_pages_report(),
        "cpu": {
            "brand": cpu_brand(),
            "cores": logical_cores(),
        },
    })
}

/// Best-effort huge-pages status: on Linux the system huge-page pool from
/// /proc/meminfo; on Windows whether this process can use large pages at all
/// (SeLockMemoryPrivilege) plus the page size. `total`/`free` stay in the
/// payload for consumers that expect them; they are 0 on Windows, where
/// there is no global pool to report.
#[cfg(target_os = "windows")]
fn huge_pages_report() -> Value {
    let probe = crate::hugepages::probe();
    json!({
        "total": 0,
        "free": 0,
        "available": probe.available,
        "page_size_kb": probe.page_size_bytes / 1024,
    })
}

#[cfg(not(target_os = "windows"))]
fn huge_pages_report() -> Value {
    let (total, free) = std::fs::read_to_string("/proc/meminfo")
        .map(|content| {
            let mut total = 0u64;
            let mut free = 0u64;
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("HugePages_Total:") {
                    total = v.trim().parse().unwrap_or(0);
                } else if let Some(v) = line.strip_prefix("HugePages_Free:") {
                    free = v.trim().parse().unwrap_or(0);
                }
            }
            (total, free)
        })
        .unwrap_or((0, 0));
    json!({"total": total, "free": free})
}

/// CPU model string from /proc/cpuinfo (Linux only), read ONCE and cached
/// for the process lifetime: the brand is constant, and re-scanning ~240 KB
/// of cpuinfo per summary poll was pure waste.
static CPU_BRAND: OnceLock<String> = OnceLock::new();

fn cpu_brand() -> &'static str {
    CPU_BRAND.get_or_init(|| {
        std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|content| {
                content.lines().find_map(|line| {
                    let rest = line.strip_prefix("model name")?;
                    let rest = rest.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
                    (!rest.is_empty()).then(|| rest.trim().to_string())
                })
            })
            .unwrap_or_else(|| "unknown".to_string())
    })
}

/// Logical CPU count, resolved once: available_parallelism() reads cgroup
/// quota files on Linux, and calling it per summary poll was pure overhead.
static LOGICAL_CORES: OnceLock<usize> = OnceLock::new();

fn logical_cores() -> usize {
    *LOGICAL_CORES.get_or_init(crate::numa::total_logical_processors)
}

// ─── Hashrate sampler ────────────────────────────────────────────────────────

/// One (time, cumulative total) sample per second, shared between the sampler
/// thread and the request handlers. The console reporter samples at the
/// report interval; the API needs a fixed 1 s cadence so its 10 s window is
/// meaningful regardless of the report setting.
static SAMPLES: Mutex<VecDeque<(Instant, u64)>> = Mutex::new(VecDeque::new());
/// Highest 60 s rate seen this session. Stored as `f64::to_bits` in an
/// `AtomicU64` so `fetch_max` can update it lock-free; the all-zero bit
/// pattern doubles as the "never set" sentinel: a literal 0.0 H/s peak is
/// therefore reported as `None` (harmless: a 0 H/s rate carries no
/// information).
static HIGHEST_RATE: AtomicU64 = AtomicU64::new(0);

fn record_sample(state: &ApiState) {
    let mut samples = SAMPLES.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    samples.push_back((now, state.hash_counter.total()));
    // Keep the widest window (15m) plus one tick, the same pruner mining.rs uses.
    prune_samples(&mut samples, now, 1, API_WINDOWS[2].0);
    // Track the highest 60 s rate.
    if let Some(rate) = window_rate(&samples, state.started, now, state.hash_counter.total(), 60) {
        HIGHEST_RATE.fetch_max(rate.to_bits(), Ordering::Relaxed);
    }
}

/// The three summary window rates, computed while holding the samples lock,
/// with no per-request clone of the (up to ~901-entry) vector.
fn summary_rates(state: &ApiState) -> Vec<Option<f64>> {
    let now = Instant::now();
    let total = state.hash_counter.total();
    let samples = SAMPLES.lock().unwrap_or_else(|e| e.into_inner());
    API_WINDOWS
        .iter()
        .map(|&(secs, _)| window_rate(&samples, state.started, now, total, secs))
        .collect()
}

fn highest_rate() -> Option<f64> {
    let bits = HIGHEST_RATE.load(Ordering::Relaxed);
    if bits == 0 {
        None
    } else {
        Some(f64::from_bits(bits))
    }
}

/// Sample once per second until the miner shuts down. Without the flag the
/// thread could never be stopped short of process exit (harmless today, but
/// a leaked hot-Mutex holder if the API is ever torn down independently).
fn sampler_thread(state: Arc<ApiState>) {
    while !state.shutdown.load(Ordering::Relaxed) {
        record_sample(&state);
        // Sleep in short slices so a shutdown request isn't held up a full tick.
        for _ in 0..10 {
            if state.shutdown.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

// ─── Request handlers ────────────────────────────────────────────────────────

fn summary_response(state: &ApiState, version: usize) -> Value {
    let rates = summary_rates(state);
    let total = state.hash_counter.total();
    let highest = highest_rate();

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let shares_good = state.shares_good.load(Ordering::Relaxed);
    let shares_bad = state.shares_bad.load(Ordering::Relaxed);
    // Uptime of the current pool connection: 0 until the first
    // fetch succeeds; does not reset per block and clears on loss.
    let connected_since = state.connected_since_ms.load(Ordering::Relaxed);
    let connection_uptime = if connected_since > 0 && now_ms > connected_since {
        (now_ms - connected_since) / 1000
    } else {
        0
    };

    let mut summary = json!({
        "id": "xtminer",
        "worker_id": "xtminer",
        "uptime": state.started.elapsed().as_secs(),
        "restricted": false,
        "features": ["http"],
        "version": {
            "xtminer": env!("CARGO_PKG_VERSION"),
        },
        "algo": state.algo_name,
        "paused": !state.enabled.load(Ordering::Relaxed),
        "hashrate": {
            "total": [
                rates[0].map(|r| json!(nexus::api::round_rate(r))),
                rates[1].map(|r| json!(nexus::api::round_rate(r))),
                rates[2].map(|r| json!(nexus::api::round_rate(r))),
            ],
            "highest": highest.map(nexus::api::round_rate),
        },
        "results": {
            "shares_good": shares_good,
            "shares_total": shares_good + shares_bad,
            "avg_time": 0,
            "hashes_total": total,
            "best": [],
        },
        // Donation disclosure: the percentage of mining time that goes to the
        // developer, 0 when opted out. Part of the summary because that is the
        // one payload every supervisor already polls, so a UI showing a donation
        // dial needs the number the miner is actually using, not the number it
        // was launched with.
        "donation": {
            "percent": state.donation_percent(),
            "enabled": state.donation_percent() > 0.0,
        },
        "connection": {
            // The active pool: changes on failover and with hot-reloaded config.
            "pool": state.pools.active_pool().map(|p| p.url).unwrap_or_default(),
            "uptime": connection_uptime,
            "ping": 0,
            "retries": 0,
            "error_log": [],
        },
        "backends": [backend_info(state)],
    });

    // v1 includes the (process-wide) per-thread hashrate array in xmrig's
    // format, one flat [short, medium, large] triple per entry. xtminer's
    // sampler is process-wide, so all entries carry the same totals.
    if version == 1 {
        // One flat [short, medium, large] triple per entry (xmrig format). The
        // sampler is process-wide, so every thread carries the same totals, but
        // each slot must be its own window's rate.
        // replicate the 10 s rate into all three slots).
        let triple = json!([
            rates[0].map(nexus::api::round_rate),
            rates[1].map(nexus::api::round_rate),
            rates[2].map(nexus::api::round_rate)
        ]);
        let threads = (0..state.max_vms.max(1))
            .map(|_| triple.clone())
            .collect::<Vec<_>>();
        summary["hashrate"]["threads"] = json!(threads);
    }

    summary
}

/// PUT /config: merge the incoming document into the on-disk config file and
/// write it atomically; the hot-reload watcher (config_watch.rs) then applies
/// it within its ~2s poll. Accepts TOML or JSON (xmrig-compatible).
///
/// Merge semantics: keys absent from the request are left untouched, so a
/// masked GET → edit → PUT round-trip never clobbers secrets that weren't
/// edited. The literal mask token "***" is treated as "unchanged" for the
/// same reason. Arrays (e.g. `[[pool]]`) are replaced wholesale; send the
/// full list, not a fragment. Object-level JSON nulls delete the key (RFC 7386
/// merge-patch semantics), which keeps GET → PUT round-trips idempotent for
/// optional fields that serialize as null. Invalid input is rejected before
/// anything is written to disk.
/// Handle PUT /config: parse the request document, merge it into the
/// current on-disk config, validate the merged result, and atomically
/// replace the file (the hot-reload watcher then applies it within ~2s).
fn put_config_response(state: &ApiState, body: &[u8]) -> (u16, Value) {
    let Some(path) = state.config_path.as_deref() else {
        return (
            501,
            json!({"error":{"code":501,"message":"running without a config file; PUT /config needs one (start with -c/--config)"}}),
        );
    };

    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => {
            return (
                400,
                json!({"error":{"code":400,"message":"body is not UTF-8"}}),
            );
        }
    };
    if text.trim().is_empty() {
        return (400, json!({"error":{"code":400,"message":"empty body"}}));
    }

    // Parse the incoming document as TOML first, then JSON. Object-level nulls
    // in a JSON body are RFC 7386 deletions: GET /config serializes absent
    // optional fields as `null`, and a masked round-trip must not turn them
    // into empty strings (which fail validation for non-string types). Nulls
    // inside arrays become ""; TOML has no null.
    let (doc, null_deletions) = match parse_request_document(text) {
        Ok(parsed) => parsed,
        Err(response) => return response,
    };

    // Base = the current on-disk file (empty table if it's missing).
    let mut merged = match load_base_config(path) {
        Ok(base) => base,
        Err(response) => return response,
    };
    deep_merge_toml(&mut merged, &doc);

    // Apply RFC 7386 deletions (object-level nulls in a JSON body). The merge
    // above may have temporarily clobbered these keys with ""; removing them
    // restores "absent" so Config defaults apply.
    for path in &null_deletions {
        delete_toml_path(&mut merged, path);
    }

    // Validate the merged result before touching disk: a bad edit must never
    // leave an unparseable file behind (the watcher would keep the previous config
    // anyway, but then GET /config and the file would disagree).
    let cfg: crate::config::Config = match merged.clone().try_into() {
        Ok(c) => c,
        Err(e) => {
            return (
                400,
                json!({"error":{"code":400,"message":format!("rejected before write; invalid config after merge: {e}")}}),
            );
        }
    };
    if let Err(e) = cfg.validate_pools() {
        return (
            400,
            json!({"error":{"code":400,"message":format!("rejected before write; {e}")}}),
        );
    }

    if let Err(e) = write_config_atomically(path, &merged) {
        return e;
    }

    info!("API: config PUT applied to {path}; hot-reload watcher will pick it up");
    (
        200,
        json!({"status":"OK","applied":true,
               "message":"config written; live changes apply within ~2s via the hot-reload watcher"}),
    )
}

/// Parse a PUT /config body as TOML, falling back to JSON. Returns the TOML
/// document plus the RFC 7386 deletion paths (object-level nulls) collected
/// from a JSON body, or an empty list for TOML bodies, which have no null.
/// Ok value = the parsed document; Err value = the ready-made error response.
type ParsedDocument = Result<(toml::Value, Vec<Vec<String>>), (u16, Value)>;

fn parse_request_document(text: &str) -> ParsedDocument {
    let mut null_deletions: Vec<Vec<String>> = Vec::new();
    if let Ok(v) = text.parse::<toml::Value>() {
        return Ok((v, null_deletions));
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(jv) => {
            collect_null_deletions(&jv, &[], &mut null_deletions);
            Ok((json_to_toml_value(&jv), null_deletions))
        }
        Err(e) => Err((
            400,
            json!({"error":{"code":400,"message":format!("body is neither valid TOML nor JSON: {e}")}}),
        )),
    }
}

/// Load the on-disk config file as the merge base (an empty table when the
/// file is missing or blank); 500 when the existing file is unparseable,
/// because a merge on top of garbage would silently drop unrelated settings.
fn load_base_config(path: &str) -> Result<toml::Value, (u16, Value)> {
    let base_text = std::fs::read_to_string(path).unwrap_or_default();
    if base_text.trim().is_empty() {
        return Ok(toml::Value::Table(toml::map::Map::new()));
    }
    base_text.parse::<toml::Value>().map_err(|e| {
        (
            500,
            json!({"error":{"code":500,"message":format!("current config file is not valid TOML: {e}")}}),
        )
    })
}

/// Atomic replace via the shared nexus writer, with a unique per-request temp name
/// (pid + counter) prevents concurrent PUTs (the transport is thread-per-
/// connection) from racing one shared temp path and renaming a torn file into
/// place; 0o600 floor on the temp before rename, pre-rename fsync, mode and
/// owner preservation for an existing target. The watcher's mtime poll picks
/// the rename up within ~2s and applies it with its own tiering (logged by
/// config_watch.rs).
fn write_config_atomically(path: &str, merged: &toml::Value) -> Result<(), (u16, Value)> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out = match toml::to_string_pretty(merged) {
        Ok(s) => s,
        Err(e) => {
            return Err((
                500,
                json!({"error":{"code":500,"message":format!("failed serializing merged config: {e}")}}),
            ))
        }
    };
    nexus::config_util::atomic_replace(
        std::path::Path::new(path),
        out.as_bytes(),
        nexus::config_util::PermPolicy::PreserveExisting,
        &format!("put.{seq}"),
    )
    .map_err(|e| {
        (
            500,
            json!({"error":{"code":500,"message":format!("failed replacing config file: {e}")}}),
        )
    })
}

/// Deep-merge, JSON→TOML conversion, null-deletion collection, and path
/// deletion all live in nexus (shared with the other miners).
/// Semantics are frozen: the literal string "***" never
/// overwrites a real value, nulls delete, arrays replace wholesale.
use nexus::config_util::{
    collect_null_deletions, deep_merge_toml, delete_toml_path, json_to_toml_value,
};

fn json_rpc_response(state: &ApiState, body: &[u8]) -> (u16, Value) {
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    let parsed = match parsed {
        Ok(v) => v,
        Err(_) => {
            return (
                400,
                json!({"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}),
            )
        }
    };
    let method = parsed.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = parsed.get("id").cloned().unwrap_or(Value::Null);

    match method {
        "pause" => {
            state.enabled.store(false, Ordering::Relaxed);
            info!("API: mining paused via json_rpc");
            (
                200,
                json!({"jsonrpc":"2.0","id":id,"result":{"status":"OK"}}),
            )
        }
        "resume" => {
            state.enabled.store(true, Ordering::Relaxed);
            info!("API: mining resumed via json_rpc");
            (
                200,
                json!({"jsonrpc":"2.0","id":id,"result":{"status":"OK"}}),
            )
        }
        "stop" => {
            info!("API: miner stop requested via json_rpc");
            state.shutdown.store(true, Ordering::Relaxed);
            (
                200,
                json!({"jsonrpc":"2.0","id":id,"result":{"status":"OK"}}),
            )
        }
        // Re-exec the process in place: same binary, same argv, fresh state.
        // This is how a GUI applies restart-required config changes (VM count,
        // algorithm, API bind) after PUT /config has written them to disk. Under
        // systemd or Task Scheduler the supervisor sees a clean exit, and it can
        // also be used for a plain "bounce". The response is flushed before
        // exec replaces the process image.
        "restart" => {
            info!("API: restart requested via json_rpc");
            schedule_restart();
            (
                200,
                json!({"jsonrpc":"2.0","id":id,"result":{"status":"OK"}}),
            )
        }
        _ => (
            404,
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}}),
        ),
    }
}

/// Re-exec this process with its own argv (same binary, same arguments) so a
/// restart-required config change takes effect without external supervision.
/// Runs on a detached thread after a short delay, long enough for the JSON-
/// RPC response to be flushed and acknowledged before the image is replaced.
/// Unix: `execv` keeps the PID (systemd sees no exit). Windows: spawn a
/// detached child with the same argv, then exit(0); Task Scheduler's
/// restart-on-exit covers it either way.
/// Shared nexus implementation (identical mechanics, "xtminer:" prefix
/// preserved on the execv-failure path for log greppability).
fn schedule_restart() {
    nexus::api::schedule_restart_with_failure_prefix("xtminer");
}

/// Serve until the process exits. Runs on its own dedicated std thread:
/// the mining loop must never be responsible for the API. The transport
/// (thread-per-connection responder over std::net, because tiny_http 0.12's
/// path has an intermittent lost-wakeup hang that made the API unresponsive
/// for minutes at a time on live hosts), routing, and auth are nexus
/// code.
pub(crate) fn spawn_server(
    config: &ApiConfig,
    state: Arc<ApiState>,
) -> Option<std::thread::JoinHandle<()>> {
    // Sampler thread: 1 s cadence for the API's hashrate windows. Spawned
    // only when the API is on; with it disabled there are no consumers and
    // the wakeup would compute window_rate/fetch_max for nobody.
    // api.enabled is restart-required, so a later enable re-runs this path.
    if config.enabled {
        let sampler_state = Arc::clone(&state);
        std::thread::Builder::new()
            .name("api-sampler".to_string())
            .spawn(move || sampler_thread(sampler_state))
            .ok();
    }

    nexus::api::spawn_server(
        config.enabled,
        config.port,
        &config.token,
        state as Arc<dyn nexus::api::ApiHooks>,
    )
}

impl nexus::api::ApiHooks for ApiState {
    fn summary(&self, version: usize) -> Value {
        summary_response(self, version)
    }
    fn backends(&self) -> Value {
        json!([backend_info(self)])
    }
    fn config_json(&self) -> Value {
        self.current_config_json()
    }
    fn put_config(&self, body: &[u8]) -> (u16, Value) {
        put_config_response(self, body)
    }
    fn json_rpc(&self, _method: &str, body: &[u8]) -> (u16, Value) {
        json_rpc_response(self, body)
    }
    fn log_tail(&self, query: &str) -> (u16, Value) {
        nexus::api::log_tail_response(query)
    }
    fn events(&self, query: &str) -> Value {
        let limit = nexus::api::events_limit(query);
        let events = self.event_log.tail(limit);
        serde_json::to_value(&events).unwrap_or_else(|_| json!([]))
    }
}

// The routing is nexus code (`route`, imported above): JSON-RPC and
// /log with their own auth gates, then the method check (GET/PUT only → 405),
// auth, and the xmrig route table. The shared encoding was verified against
// xtminer's route table before extraction, so behavior is unchanged.

#[cfg(test)]
mod tests {
    use super::*;
    use nexus::api::{check_auth, route, ApiHooks, AuthError, Request};

    /// Test request builder: route's Request argument, in the shape the
    /// HTTP reader produces.
    fn req(method: &str, url: &str, headers: &[(String, String)], body: &[u8]) -> Request {
        Request {
            method: method.to_string(),
            url: url.to_string(),
            headers: headers.to_vec(),
            body: body.to_vec(),
        }
    }

    /// A state with default handles; override per-test via `ApiResources`
    /// when a test needs specific counters or start times.
    fn test_state(
        max_vms: usize,
        num_nodes: usize,
        config_json: Value,
        config_path: Option<String>,
    ) -> ApiState {
        ApiState::new(
            ApiResources {
                started: Instant::now(),
                hash_counter: HashCounter::new(),
                enabled: Arc::new(AtomicBool::new(true)),
                shutdown: Arc::new(AtomicBool::new(false)),
                max_vms,
                num_nodes,
                algo_name: "rx/tari",
                pools: test_pools(),
                shares_good: Arc::new(AtomicU64::new(0)),
                shares_bad: Arc::new(AtomicU64::new(0)),
                connected_since_ms: Arc::new(AtomicU64::new(0)),
            },
            ConfigSnapshot {
                config_json,
                config_path,
            },
        )
    }
    #[test]
    fn auth_semantics_match_xmrig() {
        // No token configured → everything allowed.
        assert!(check_auth(&[], "").is_ok());

        let tok = "secret123";
        // Missing header → 401 (like Httpd.cpp).
        assert_eq!(check_auth(&[], tok), Err(AuthError::MissingHeader));

        let mk = |v: &str| vec![("Authorization".to_string(), v.to_string())];
        // Wrong token → 403.
        assert_eq!(
            check_auth(&mk("Bearer wrong1234"), tok),
            Err(AuthError::InvalidToken)
        );
        // Non-Bearer scheme → 403.
        assert_eq!(
            check_auth(&mk("Basic c2VjcmV0"), tok),
            Err(AuthError::InvalidToken)
        );
        // Correct token → OK.
        assert!(check_auth(&mk("Bearer secret123"), tok).is_ok());
    }

    /// A pool manager with one enabled proxy pool (marked active), a test
    /// fixture for the active-pool display (the API reports whatever is
    /// selected live).
    fn test_pools() -> Arc<crate::pool_failover::PoolManager> {
        let p = crate::config::PoolEntry {
            url: "http://127.0.0.1:18081".to_string(),
            ..Default::default()
        };
        let pm = Arc::new(crate::pool_failover::PoolManager::new(vec![p]));
        pm.report_success(0); // mark it the active pool for display purposes
        pm
    }

    #[test]
    fn json_rpc_pause_resume_stop() {
        let state = test_state(2, 1, serde_json::json!({}), None);

        let (status, _) = json_rpc_response(&state, br#"{"method":"pause","id":1}"#);
        assert_eq!(status, 200);
        assert!(!state.enabled.load(Ordering::Relaxed));

        let (status, _) = json_rpc_response(&state, br#"{"method":"resume","id":2}"#);
        assert_eq!(status, 200);
        assert!(state.enabled.load(Ordering::Relaxed));

        let (status, _) = json_rpc_response(&state, br#"{"method":"bogus","id":3}"#);
        assert_eq!(status, 404);

        let (status, _) = json_rpc_response(&state, b"not json");
        assert_eq!(status, 400);
    }

    #[test]
    fn deep_merge_preserves_mask_token_and_missing_keys() {
        // Base has a secret + an untouched key; overlay edits one value and
        // carries the mask token for the password.
        let mut base: toml::Value = "password = \"real-secret\"\nother = 7\n".parse().unwrap();
        let overlay: toml::Value = "password = \"***\"\nnew_key = true\n".parse().unwrap();
        deep_merge_toml(&mut base, &overlay);
        assert_eq!(
            base["password"],
            toml::Value::String("real-secret".to_string())
        );
        assert_eq!(base["other"], toml::Value::Integer(7));
        assert_eq!(base["new_key"], toml::Value::Boolean(true));

        // A real (non-mask) value DOES overwrite.
        let mut base2: toml::Value = "password = \"old\"\n".parse().unwrap();
        let overlay2: toml::Value = "password = \"new\"\n".parse().unwrap();
        deep_merge_toml(&mut base2, &overlay2);
        assert_eq!(base2["password"], toml::Value::String("new".to_string()));

        // Nested tables merge key-by-key.
        let mut base3: toml::Value = "[a]\nx = 1\n".parse().unwrap();
        let overlay3: toml::Value = "[a]\ny = 2\n".parse().unwrap();
        deep_merge_toml(&mut base3, &overlay3);
        assert_eq!(base3["a"]["x"], toml::Value::Integer(1));
        assert_eq!(base3["a"]["y"], toml::Value::Integer(2));

        // Arrays replace wholesale (send the full list).
        let mut base4: toml::Value = "list = [1, 2]\n".parse().unwrap();
        let overlay4: toml::Value = "list = [9]\n".parse().unwrap();
        deep_merge_toml(&mut base4, &overlay4);
        assert_eq!(base4["list"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn json_to_toml_value_round_trips_scalars() {
        let jv: serde_json::Value =
            serde_json::from_str(r#"{"n":5,"f":1.5,"s":"x","b":true,"a":[1,2]}"#).unwrap();
        let tv = json_to_toml_value(&jv);
        assert_eq!(tv["n"], toml::Value::Integer(5));
        assert_eq!(tv["f"], toml::Value::Float(1.5));
        assert_eq!(tv["s"], toml::Value::String("x".to_string()));
        assert_eq!(tv["b"], toml::Value::Boolean(true));
        assert_eq!(tv["a"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn put_config_rejects_without_file_and_on_bad_input() {
        let state = test_state(1, 1, serde_json::json!({}), None); // no config file → 501
        let (status, body) = put_config_response(&state, b"display.hashrate_report_secs = 30");
        assert_eq!(status, 501);
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("config file"));

        // With a real temp file: garbage input is rejected before any write.
        let dir = std::env::temp_dir().join(format!("xtminer-api-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        // A minimal valid config: one enabled pool with a url.
        std::fs::write(&cfg_path, "pool = []\n").unwrap();
        let state2 = test_state(
            1,
            1,
            serde_json::json!({}),
            Some(cfg_path.to_string_lossy().to_string()),
        );
        // Not TOML and not JSON → 400, file untouched.
        let (status, _) = put_config_response(&state2, b"this is { not valid");
        assert_eq!(status, 400);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "pool = []\n");

        // Valid TOML that fails pool validation (no enabled pools) → 400.
        let (status, body) = put_config_response(&state2, b"display.hashrate_report_secs = 30");
        assert_eq!(status, 400);
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("rejected before write"));

        // A valid edit merges and writes atomically.
        let (status, body) = put_config_response(
            &state2,
            b"[display]\nhashrate_report_secs = 30\n\n[[pool]]\nurl = \"http://127.0.0.1:18085\"\nenabled = true\nalgorithm = \"rx/tari\"",
        );
        assert_eq!(status, 200);
        assert_eq!(body["applied"], serde_json::json!(true));
        let written = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(written.contains("hashrate_report_secs = 30"), "{written}");
        assert!(written.contains("127.0.0.1:18085"), "{written}");
        // No temp file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_null_round_trip_deletes_key_not_empty_string() {
        // GET /config serializes absent optional fields as null. Sending the
        // Sending the masked document back must not turn them into empty
        // strings (which fail validation for non-string types like msr).
        let dir = std::env::temp_dir().join(format!("xtminer-api-null-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            "[[pool]]\nurl = \"http://127.0.0.1:18085\"\nenabled = true\nalgorithm = \"rx/tari\"\n",
        )
        .unwrap();
        let state = test_state(
            1,
            1,
            serde_json::json!({}),
            Some(cfg_path.to_string_lossy().to_string()),
        );

        // A masked round-trip document: real values + null for an absent optional.
        let body = r#"{
            "pool": [{"url":"http://127.0.0.1:18085","enabled":true,"algorithm":"rx/tari"}],
            "randomx": {"huge_pages": true, "wrmsr": false, "rdmsr": true, "msr": null},
            "display": {"hashrate_report_secs": 30}
        }"#;
        let (status, resp) = put_config_response(&state, body.as_bytes());
        assert_eq!(status, 200, "{resp}");
        let written = std::fs::read_to_string(&cfg_path).unwrap();
        // msr stays absent, not written as an empty string.
        assert!(
            written.lines().all(|l| !l.trim_start().starts_with("msr")),
            "{written}"
        );
        assert!(written.contains("hashrate_report_secs = 30"), "{written}");

        // An explicit null deletes a key that IS on disk.
        let body2 = r#"{"display": {"hashrate_report_secs": null}}"#;
        let (status, resp) = put_config_response(&state, body2.as_bytes());
        assert_eq!(status, 200, "{resp}");
        let written = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!written.contains("hashrate_report_secs"), "{written}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_config_serves_live_config_with_secrets_masked() {
        // GET /config must reflect the LIVE shared config (so values applied
        // by PUT show up without a restart) and mask secrets on that path too.
        let cfg_toml = r#"
[[pool]]
url = "http://127.0.0.1:18085"
enabled = true
algorithm = "rx/tari"
password = "topsecret"
[api]
token = "apitoken123"
[centcom]
address = "http://127.0.0.1:8090"
miner_id = "test-miner"
token = "cctoken456"
"#;
        let cfg: crate::config::Config = cfg_toml
            .parse::<toml::Value>()
            .unwrap()
            .try_into()
            .expect("valid config");
        let shared = crate::config_watch::shared(cfg);

        // Static snapshot deliberately stale: the live handle must win.
        let state = test_state(1, 0, json!({"stale_marker": true}), None).with_live_config(shared);

        let (status, body) = route(&state, "", &req("GET", "/2/config", &[], b""));
        assert_eq!(status, 200);
        // Live document served, not the stale startup snapshot.
        assert!(body.get("stale_marker").is_none());
        assert_eq!(
            body["pool"][0]["url"].as_str(),
            Some("http://127.0.0.1:18085")
        );
        // Secrets masked on the live path too.
        assert_eq!(body["pool"][0]["password"].as_str(), Some("***"));
        assert_eq!(body["api"]["token"].as_str(), Some("***"));
        // The managed-config bearer token is a secret like any other, so it must never
        // leave via GET /config.
        assert_eq!(body["centcom"]["token"].as_str(), Some("***"));
    }

    #[test]
    fn summary_contains_universe_fields() {
        let started = Instant::now();
        let counter = HashCounter::new();
        let state = ApiState::new(
            ApiResources {
                started,
                hash_counter: counter.clone(),
                enabled: Arc::new(AtomicBool::new(true)),
                shutdown: Arc::new(AtomicBool::new(false)),
                max_vms: 4,
                num_nodes: 2,
                algo_name: "rx/tari",
                pools: test_pools(),
                shares_good: Arc::new(AtomicU64::new(3)),
                shares_bad: Arc::new(AtomicU64::new(1)),
                connected_since_ms: Arc::new(AtomicU64::new(0)),
            },
            ConfigSnapshot {
                config_json: serde_json::json!({"xmrig_proxy": {}}),
                config_path: None,
            },
        );
        let s = summary_response(&state, 2);
        // Tari Universe deserializes connection.uptime and hashrate.total[3].
        assert!(s["hashrate"]["total"].is_array());
        assert_eq!(s["hashrate"]["total"].as_array().unwrap().len(), 3);
        assert!(s["connection"]["uptime"].is_u64());
        assert_eq!(s["results"]["shares_good"], 3);
        assert_eq!(s["results"]["shares_total"], 4);
        assert_eq!(s["backends"].as_array().unwrap().len(), 1);
        assert_eq!(s["algo"], "rx/tari");
        assert_eq!(s["backends"][0]["algorithms"][0], "rx/tari");
        assert_eq!(s["backends"][0]["profile_name"], "tari");
        // v1 adds per-thread hashrate entries.
        let s1 = summary_response(&state, 1);
        assert_eq!(s1["hashrate"]["threads"].as_array().unwrap().len(), 4);
        // Each thread triple must mirror the process-wide windows slot-for-
        // slot. One value must not be replicated into all three slots, so only a
        // value check, not a length check, catches it.
        let total = &s["hashrate"]["total"];
        for t in s1["hashrate"]["threads"].as_array().unwrap() {
            assert_eq!(t[0], total[0]);
            assert_eq!(t[1], total[1]);
            assert_eq!(t[2], total[2]);
        }
    }

    /// Donation disclosure: the summary must carry the percentage in force, and
    /// a live config must win over the startup snapshot (a CentCom push or hot
    /// reload changes what the miner actually donates).
    #[test]
    fn summary_reports_the_donation_percentage() {
        let state = test_state(1, 1, json!({"donations": {"percent": 2.5}}), None);
        let summary = state.summary(2);
        assert_eq!(summary["donation"]["percent"], 2.5);
        assert_eq!(summary["donation"]["enabled"], true);

        // The live config is what the miner is really using.
        let mut cfg = crate::config::Config::default();
        cfg.donations.percent = 0.0;
        let state = test_state(1, 1, json!({"donations": {"percent": 9.0}}), None)
            .with_live_config(crate::config_watch::shared(cfg));
        let summary = state.summary(2);
        assert_eq!(summary["donation"]["percent"], 0.0, "live value wins");
        assert_eq!(summary["donation"]["enabled"], false, "0 = opted out");
    }
}
