// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Pools are an ordered `[[pool]]` array:
//! each entry carries its own endpoint, destination wallet, algorithm, work
//! source (`proxy` or `stratum`) and login keys, plus an `enabled` flag. The
//! miner starts on the first enabled entry and fails over sequentially to the
//! next enabled one when a prior is down: proxy→proxy, stratum→stratum, and
//! across types (proxy↔stratum) in a single chain. Mining behavior lives in
//! `[mining]`, RandomX-specific memory/power tuning in `[randomx]`,
//! output cadence in `[display]`, alert/report policy in `[notifications]`
//! (delivery is CentCom's; the miner raises events only).

use serde::{Deserialize, Serialize};

/// Main configuration structure.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Ordered pool failover chain (xmrig's `pools[]`). Each entry is one work
    /// source + endpoint: proxy URL or stratum pool, destination wallet,
    /// algorithm, and an `enabled` flag. The miner starts on the first enabled
    /// entry and fails over sequentially to later enabled entries when a prior
    /// is down, including across types (proxy↔stratum). TOML form: one
    /// `[[pool]]` array-of-tables entry per pool.
    #[serde(default, rename = "pool")]
    pub pools: Vec<PoolEntry>,
    /// Mining behavior: VM count, template polling. (The algorithm is per-pool.)
    #[serde(default)]
    pub mining: MiningConfig,
    /// Connection behavior shared by every pool: reconnect pacing.
    #[serde(default)]
    pub network: NetworkConfig,
    /// RandomX-specific tuning: huge pages + MSR power-management writes.
    #[serde(default)]
    pub randomx: RandomXConfig,
    /// Output cadence: hashrate report interval/windows/totals, debug-log spacing.
    #[serde(default)]
    pub display: DisplayConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Alert and report policy, `[notifications]`. The miner raises unified
    /// events and leaves delivery to whatever consumes them (the fleet
    /// service, or a chat channel sharing the same Channel trait). Local
    /// channels would slot in behind that trait; see `notifications.rs`.
    #[serde(default)]
    pub notifications: NotificationConfig,
    /// xmrig-compatible HTTP API.
    #[serde(default)]
    pub api: ApiConfig,
    /// Fleet-service connection (optional: off unless this section is
    /// present). When set, the miner fetches its managed config from the
    /// central service at startup and re-polls for changes; see
    /// `src/centcom.rs` for the merge semantics.
    #[serde(default)]
    pub centcom: Option<CentComConfig>,
    /// Donation share: `percent` of mining units is donated; the default is
    /// 1%. Set 0 to opt out entirely. Recipients are hard-coded in nexus and
    /// split 50/50: half to the xtminer/edgecase developers, half to the
    /// Tari development community (see nexus::donation and README).
    #[serde(default)]
    pub donations: DonationsConfig,
    /// Stored `--bench-sweep` verdict (empty/absent = never swept). Applied
    /// only while the fingerprint matches the running machine and
    /// `mining.max_randomx_vms` is 0 (auto). Skipped in serialization when
    /// empty so API output and default configs don't carry a stub section.
    #[serde(default, skip_serializing_if = "TuningConfig::is_empty")]
    pub tuning: TuningConfig,
}

/// The stored `--bench-sweep` verdict: which VM count / SMT policy won the
/// per-point `--bench` sweep on THIS machine. Applied at startup while
/// `cpu`/`physical_cores`/`logical_cores` all match (a config copied to a
/// different box falls back to the heuristic default with a warning) and
/// `mining.max_randomx_vms` is 0. An explicit VM count always outranks it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TuningConfig {
    /// CPU brand string (CPUID) at sweep time; fingerprint component 1.
    #[serde(default)]
    pub cpu: String,
    /// Physical core count at sweep time; fingerprint component 2.
    #[serde(default)]
    pub physical_cores: usize,
    /// Logical core count at sweep time; fingerprint component 3.
    #[serde(default)]
    pub logical_cores: usize,
    /// Winning VM count.
    #[serde(default)]
    pub vm_count: usize,
    /// Whether SMT siblings are engaged (vm_count > physical_cores).
    #[serde(default)]
    pub allow_smt: bool,
    /// Winning point's measured total hashrate (H/s), informational.
    #[serde(default)]
    pub total_hashrate: f64,
    /// Per-point bench seconds used for the sweep, informational.
    #[serde(default)]
    pub bench_secs: u64,
    /// Full VM-count curve from the sweep: counts benched, ascending.
    /// Informational (the applied verdict is `vm_count`); lets a later
    /// re-read or tooling re-derive the sweet spot without re-benching.
    #[serde(default)]
    pub curve_counts: Vec<usize>,
    /// Measured total hashrate (H/s) at each `curve_counts` point.
    #[serde(default)]
    pub curve_rates: Vec<f64>,
    /// xtminer version that produced the verdict, informational.
    #[serde(default)]
    pub xtminer_version: String,
}

impl TuningConfig {
    /// True while the section carries no verdict (never swept), used for
    /// `skip_serializing_if` and to reject application.
    pub fn is_empty(&self) -> bool {
        self.cpu.is_empty() || self.vm_count == 0
    }

    /// Does this verdict's fingerprint match the running machine?
    pub fn fingerprint_matches(&self) -> bool {
        if self.is_empty() {
            return false;
        }
        let (brand, physical, logical) = crate::numa::topology_fingerprint();
        self.cpu == brand && self.physical_cores == physical && self.logical_cores == logical
    }
}

/// The operator's only donation knob: how much, as a human-readable
/// percentage. WHERE the donation goes is hard-coded in nexus (two
/// addresses, even 50/50 split) and cannot be changed by config, so a
/// downstream fork cannot silently redirect funds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DonationsConfig {
    /// Percentage of mining units (templates or sessions) donated, in
    /// (0, 100]. Default 1 (1%). 0 disables donations (the opt-out);
    /// values outside [0, 100] are treated as 0, and the miner never
    /// donates on a nonsense percentage.
    #[serde(default = "default_donation_percent")]
    pub percent: f64,
    /// Stratum pool the miner DONATES on when the selected pool cannot
    /// accept the (Tari) donation address: an XMR pool whose login wallet
    /// is a Monero address would reject the Tari donation login. The first
    /// chain entry whose wallet is not a Monero address is used instead;
    /// when the chain has none, a donation session is opened on THIS pool
    /// (a `host:port` stratum endpoint). The code default is a live-verified
    /// 64-bit Tari pool; override it if that pool is unsuitable for you.
    #[serde(default = "default_donation_pool_url")]
    pub fallback_pool_url: String,
}

fn default_donation_percent() -> f64 {
    1.0
}

/// Fallback donation pool (code default, config-overridable):
/// `ca.lproute.com:9118` (formerly `ca-tarirx.luckypool.io:9118`, before
/// LuckyPool's 2026-12 endpoint migration; the older name still resolves to
/// the same server and keeps working), live-verified 2026-11-11 as a Tari
/// RandomXT pool over the Monero stratum dialect (32-bit submit width,
/// auto-detected by the width probe). LuckyPool vardiffs by default
/// (starting ~100K on 9118) but honors a STATIC login difficulty via the
/// `WALLET=DIFF.WORKER` login-string infix (re-probed 2026-12-20: bare
/// wallet → `c5a70000` ≈ diff 100k; `=1000000` → `c6100000` ≈ 1,000,116;
/// floor observed at ~20k). The static diff lets a donation session carry
/// the operator's most recent job difficulty, so donation share cadence
/// matches the operator pool instead of the pool's vardiff default (the
/// Kryptex default ran vardiff ~400k vs the operator's ~10M, a ~26x share
/// rate that queued superseded-job shares and drove stale rejections).
pub const DEFAULT_DONATION_POOL_URL: &str = "ca.lproute.com:9118";

fn default_donation_pool_url() -> String {
    DEFAULT_DONATION_POOL_URL.to_string()
}

impl Default for DonationsConfig {
    fn default() -> Self {
        Self {
            percent: default_donation_percent(),
            fallback_pool_url: default_donation_pool_url(),
        }
    }
}

/// Heuristic coin classification of a stratum login wallet: Monero standard
/// addresses start with `4` (primary) or `8` (integrated); every Tari wallet
/// form used on stratum pools (`tari:…` URIs and the base58 `12…`/emoji
/// forms) starts with something else. Good enough for donation routing: a
/// pool whose configured wallet is Monero will reject a Tari donation
/// address, which is the case this drives. No checksum validation happens
/// here (config validation deliberately does none either; the pool's login
/// reply is the real gate).
pub fn wallet_is_monero(addr: &str) -> bool {
    let a = addr.trim();
    a.starts_with('4') || a.starts_with('8')
}

/// `[centcom]`: connection to a fleet config service instance.
/// The miner presents its per-miner token (issued by the CentCom GUI)
/// and receives only ITS OWN managed config document; unmanaged fields keep
/// their local file values. If the service is unreachable at startup, the
/// last successfully fetched document (cached next to this file) is used;
/// with no cache either, the miner runs on its local config alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentComConfig {
    /// Service address, e.g. "http://YOUR-CENTCOM-HOST:8090". Plain HTTP on a
    /// trusted LAN: the client has no TLS support by design.
    pub address: String,
    /// The profile id this miner owns in the CentCom (must match the
    /// registered miner; the service rejects any other pairing).
    pub miner_id: String,
    /// Per-miner bearer token shown once when the profile is created/rotated
    /// in the CentCom GUI.
    pub token: String,
    /// Seconds between config re-polls (floor 10). Default `300`.
    #[serde(default = "default_cc_poll_secs")]
    pub poll_secs: u64,
    /// Seconds between fleet-status heartbeats (floor 10). Default `30`.
    #[serde(default = "default_cc_heartbeat_secs")]
    pub heartbeat_secs: u64,
}

fn default_cc_poll_secs() -> u64 {
    300
}

fn default_cc_heartbeat_secs() -> u64 {
    30
}

impl Default for Config {
    fn default() -> Self {
        // The no-config-file path must be a single ENABLED proxy pool on the
        // port a stock Tari node serves its xmrig_proxy on, so a bare run
        // points at a node that is actually there and validates cleanly
        // (see pool_defaults_match_a_stock_node).
        Self {
            pools: vec![PoolEntry::default()],
            mining: MiningConfig::default(),
            network: NetworkConfig::default(),
            randomx: RandomXConfig::default(),
            display: DisplayConfig::default(),
            logging: LoggingConfig::default(),
            notifications: NotificationConfig::default(),
            api: ApiConfig::default(),
            centcom: None,
            donations: DonationsConfig::default(),
            tuning: TuningConfig::default(),
        }
    }
}

/// Outcome of loading configuration from a file: the shared nexus tri-state
/// (see [`nexus::config_util::load_toml_file`]). Distinguishes "the file is
/// absent" from "the file exists but is broken", so the caller can decide
/// whether a missing file is a loud warning (the default path, where running
/// with built-in defaults is reasonable) or a hard error (an explicitly-
/// supplied path that the user expects to exist).
pub type ConfigLoad = nexus::config_util::LoadResult<Config>;

impl Config {
    /// Load configuration from a file.
    ///
    /// Returns `ConfigLoad::NotFound` when the file is absent (the caller
    /// decides whether that's fatal or a "run with defaults" case), and
    /// `ConfigLoad::Error` when the file exists but cannot be read or parsed.
    pub fn load(path: &str) -> ConfigLoad {
        nexus::config_util::load_toml_file(path, |cfg: &mut Config| cfg.normalize_pool_urls())
    }

    /// xmrig_proxy speaks HTTP: reqwest rejects a scheme-less URL at request
    /// construction time (a config that passes `--check`'s TCP probe but can
    /// never fetch a template). Normalize bare host:port proxy
    /// endpoints to http:// so hand-edited and older configs work. Stratum
    /// pools are raw-TCP host:port and must not get a scheme. Idempotent:
    /// an already-prefixed URL is untouched, so PUT /config round-trips stay
    /// stable.
    pub fn normalize_pool_urls(&mut self) {
        for p in &mut self.pools {
            if p.work_source != "proxy" {
                continue;
            }
            let url = p.url.trim();
            if !url.is_empty() && !url.contains("://") {
                p.url = format!("http://{url}");
            }
        }
    }

    /// The enabled pools in config order, i.e. the failover chain. Disabled
    /// entries are skipped entirely (never selected, never failed over to).
    pub fn enabled_pools(&self) -> Vec<&PoolEntry> {
        self.pools.iter().filter(|p| p.enabled).collect()
    }

    /// The algorithm every enabled pool must mine: the first enabled entry's
    /// `algorithm`. xtminer runs a single RandomX dataset + VM set for its whole
    /// lifetime, so all enabled pools share one engine and therefore one
    /// algorithm: mixing algorithms across the chain is rejected at load.
    pub fn active_algorithm(&self) -> Option<&str> {
        self.enabled_pools().first().map(|p| p.algorithm.as_str())
    }

    /// The donation wallet for one unit of work, given the live donation
    /// percentage. Used by the drivers (proxy fetch per template, stratum per
    /// login) and the `--donation-percent` CLI override. `percent` 0 (or out of
    /// range) never donates; when a slot is open the recipients are the
    /// hard-coded nexus addresses, split 50/50 across donation slots.
    pub fn donation_wallet_for(percent: f64, rotation: u64) -> Option<String> {
        use nexus::donation::{builtin_config, resolve, ResolveInput};
        let cfg = builtin_config(percent / 100.0);
        if !cfg.enabled {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        resolve(
            &cfg,
            &ResolveInput {
                now: std::time::UNIX_EPOCH + now,
                rotation,
            },
        )
    }

    /// Time-based rotation for the stratum driver: donation slots are keyed
    /// to wall-clock minutes since the epoch, not to the login counter: a
    /// per-login counter resets on every driver restart (work-source flap,
    /// pool failover), so at low percentages a run could go days without ever
    /// reaching the next donation slot. 1% = 1 donation minute per ~100
    /// minutes of wall-clock, independent of reconnects.
    pub fn donation_rotation_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0)
    }

    /// Validate the pool list for a runnable miner. Returns `Err` with an
    /// operator-facing message on: no enabled pools, an empty endpoint, or
    /// enabled pools that disagree on algorithm (the single-engine constraint).
    pub fn validate_pools(&self) -> Result<(), String> {
        let enabled = self.enabled_pools();
        if enabled.is_empty() {
            return Err(
                "no enabled pools; set `enabled = true` on at least one [[pool]] entry".to_string(),
            );
        }
        for (i, p) in enabled.iter().enumerate() {
            if p.url.trim().is_empty() {
                return Err(format!(
                    "pools[{}].url is empty; every enabled pool needs an endpoint",
                    i
                ));
            }
        }
        // Single RandomX engine ⇒ one algorithm across the whole chain.
        // Compared by RESOLVED engine, not raw string: `rx/0` and `rx/tari`
        // are the same engine, so a chain may name it either way (the blob
        // classifier decides which coin each pool's jobs belong to).
        let engine_name = |name: &str| crate::algo::resolve(name).map(|a| a.name());
        let Some(chain_engine) = engine_name(&enabled[0].algorithm) else {
            return Err(format!(
                "unknown algorithm '{}' (registered: {}, aliases: rx/0, rx/monero)",
                enabled[0].algorithm,
                crate::algo::registry()
                    .iter()
                    .map(|a| a.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        for (i, p) in enabled.iter().enumerate().skip(1) {
            match engine_name(&p.algorithm) {
                None => {
                    return Err(format!(
                        "unknown algorithm '{}' (registered: {}, aliases: rx/0, rx/monero)",
                        p.algorithm,
                        crate::algo::registry()
                            .iter()
                            .map(|a| a.name())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                Some(engine) if engine != chain_engine => {
                    return Err(format!(
                        "enabled pools must share one algorithm: pools[{}] is '{}' but the chain mines '{}'",
                        i, p.algorithm, chain_engine
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The canonical miner identity for notifications: the first enabled pool's
    /// `worker_id`, falling back to its wallet address. A process-level label:
    /// it does not change on failover (the active pool is surfaced separately).
    pub fn miner_identity(&self) -> String {
        match self.enabled_pools().first() {
            Some(p) if !p.worker_id.is_empty() => p.worker_id.clone(),
            Some(p) => p.wallet_address.clone(),
            None => "xtminer".to_string(),
        }
    }
}

/// One pool in the ordered failover chain. Carries
/// everything about WHERE work comes from and WHO it pays: endpoint, destination
/// wallet, algorithm, work-source type + stratum login keys, and an `enabled`
/// flag. Entries are tried in config order; the miner starts on the first
/// enabled one and fails over sequentially to later enabled ones when a prior is
/// down: proxy→proxy, stratum→stratum, and across types (proxy↔stratum).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolEntry {
    /// The endpoint. Proxy mode: Tari node xmrig_proxy URL (e.g. `http://127.0.0.1:18085`).
    /// Stratum mode: pool `host:port`, plain TCP; the xtm-rx fleet serves the
    /// dialect in cleartext and TLS on those ports fails mid-handshake. Required.
    pub url: String,
    /// Destination (payout) wallet address. REQUIRED for stratum: pools reject
    /// logins without one, and shares mined without a wallet pay nobody. For
    /// proxy mode an empty value means the Tari daemon mines to ITS configured
    /// address, so set it or you donate to the node operator.
    #[serde(default)]
    pub wallet_address: String,
    /// Where mining work comes from: `"proxy"` (default: the local
    /// xmrig_proxy on the Tari daemon) or `"stratum"` (speak pool stratum
    /// directly; requires pool login config). See `default_work_source`
    /// and nexus's work-source docs for the full contract.
    #[serde(default = "default_work_source")]
    pub work_source: String,
    /// Which proof-of-work algorithm to mine (algorithm registry, src/algo/).
    /// Default `"rx/tari"`. All ENABLED pools must name the same algorithm,
    /// xtminer runs one RandomX dataset + VM set for its whole lifetime, so a
    /// mixed-algorithm chain is rejected at load. An unknown name is a hard
    /// startup error listing the registered algorithms.
    #[serde(default = "default_algorithm_name")]
    pub algorithm: String,
    /// Include this pool in the failover chain. Default `true`. Set `false` to
    /// keep an entry defined but skip it (never selected, never failed over to),
    /// e.g. a standby pool you don't want active yet. Toggling this is live: it
    /// takes effect at the next selection without a restart.
    #[serde(default = "default_true")]
    pub enabled: bool,
    // ── Stratum-only keys (used when work_source = "stratum") ────────────
    /// Rig name: the worker part of the stratum login string (WALLET/WORKER) and
    /// the "Miner ID" line in notifications; falls back to `wallet_address` when
    /// empty.
    #[serde(default = "default_worker_id")]
    pub worker_id: String,
    /// Separator between wallet and worker in the login string (default `.`;
    /// LuckyPool's Tari port rejects `/`, Kryptex accepts either form).
    #[serde(default = "default_worker_separator")]
    pub worker_separator: String,
    /// Login password.
    #[serde(default = "default_password")]
    pub password: String,
    /// Deprecated: not configurable. The stratum driver auto-detects
    /// each pool's accepted submit width at connect time (a probed 16-hex
    /// dummy submit; a nonce-parse error means the pool only takes the low
    /// u32, e.g. luckypool.io; any other reply means full 64-bit). The key is
    /// still PARSED (and silently ignored) so configs written before
    /// auto-detection keep loading under `deny_unknown_fields`; it never
    /// round-trips back out.
    #[serde(default, skip_serializing)]
    pub nonce_width: Option<u8>,
    /// Donation percentage, stamped from the live config, never set per
    /// pool. The watcher refreshes it on every hot-reload (and startup
    /// stamps it once), so a `donations.percent` edit reaches the drivers:
    /// proxy mode resolves the donation wallet per fetched template, and
    /// being part of the reload key, a change restarts stratum sessions so
    /// the next login carries the new share.
    #[serde(default, skip_serializing)]
    pub donation_percent: f64,
}

impl Default for PoolEntry {
    fn default() -> Self {
        Self {
            url: default_url(),
            wallet_address: String::new(),
            work_source: default_work_source(),
            algorithm: default_algorithm_name(),
            enabled: true,
            worker_id: default_worker_id(),
            worker_separator: default_worker_separator(),
            password: default_password(),
            nonce_width: None,
            donation_percent: 0.0,
        }
    }
}

impl PoolEntry {
    /// One entry built from a supervisor's `--url`/`--user` pair (xmrig's
    /// model). Those flags describe a single destination, so the caller
    /// replaces the config's failover chain with this entry instead of
    /// extending it. Everything the flags cannot express (algorithm,
    /// password, `enabled`) keeps the config default.
    ///
    /// `user` is xmrig's `WALLET[.WORKER]`: the address plus an optional worker
    /// suffix. The split is unambiguous because base58 addresses contain
    /// neither `.` nor `/`. Without a suffix the worker name keeps xtminer's
    /// default, which is what xmrig would have sent as a bare address too.
    ///
    /// `work_source` of `None`/`auto` infers the mode from the URL: `http(s)://`
    /// is a proxy, anything else is stratum. A scheme-less proxy URL, what
    /// a supervisor building `127.0.0.1:<port>` produces, cannot be told apart
    /// that way, so a caller that knows it is a proxy must say so explicitly.
    pub fn from_cli(url: &str, user: &str, work_source: Option<&str>) -> Result<Self, String> {
        let url = url.trim();
        if url.is_empty() {
            return Err("--url is empty".to_string());
        }
        let user = user.trim();
        if user.is_empty() {
            return Err(
                "--user is empty; the pool needs the wallet address to pay out to".to_string(),
            );
        }

        // auto: an http(s) URL is the xmrig_proxy on a Tari node, anything
        // else is pool stratum (the same inference xmrig makes from --url).
        let source = match work_source.map(str::trim) {
            None | Some("") | Some("auto") => {
                if url.starts_with("http://") || url.starts_with("https://") {
                    "proxy"
                } else {
                    "stratum"
                }
            }
            Some("proxy") => "proxy",
            Some("stratum") => "stratum",
            Some(other) => {
                return Err(format!(
                    "--work-source '{other}' is not one of auto|stratum|proxy"
                ))
            }
        };

        let mut entry = PoolEntry {
            url: url.to_string(),
            wallet_address: String::new(),
            work_source: source.to_string(),
            ..PoolEntry::default()
        };

        match user.find(['.', '/']) {
            Some(i) => {
                entry.wallet_address = user[..i].to_string();
                entry.worker_separator = user[i..=i].to_string();
                let worker = &user[i + 1..];
                if !worker.is_empty() {
                    entry.worker_id = worker.to_string();
                }
            }
            None => entry.wallet_address = user.to_string(),
        }

        if entry.wallet_address.is_empty() {
            return Err(format!(
                "--user '{user}' has no wallet address before the worker separator"
            ));
        }
        Ok(entry)
    }
}

/// True when `url` (with or without a scheme) points at this machine.
///
/// Catches the one shape `--work-source auto` cannot tell apart: a
/// supervisor's local proxy URL is usually scheme-less (`127.0.0.1:18085`),
/// which looks exactly like a stratum endpoint, and speaking stratum login to
/// an HTTP proxy fails in a confusing way rather than obviously.
pub fn is_loopback_url(url: &str) -> bool {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = without_scheme
        .rsplit_once(':')
        .map(|(host, _port)| host)
        .unwrap_or(without_scheme)
        .trim_start_matches('[')
        .trim_end_matches(']');
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn default_work_source() -> String {
    // "proxy" (xmrig_proxy on the local Tari node) is the safe bare-run
    // default: it matches default_url() (127.0.0.1:18085, the proxy port).
    // b57a6b5 flipped this to "stratum", which made a no-config run speak
    // stratum login to an HTTP proxy: broken out of the box.
    "proxy".to_string()
}

/// Default algorithm for a pool entry: Tari RandomXT.
fn default_algorithm_name() -> String {
    "rx/tari".to_string()
}

fn default_url() -> String {
    // The port a stock Tari node serves its xmrig_proxy on
    // (`xmrig_proxy_address` in the node's config, /ip4/127.0.0.1/tcp/18085).
    "http://127.0.0.1:18085".to_string()
}

fn default_worker_id() -> String {
    "XTMiner".to_string()
}

fn default_worker_separator() -> String {
    // The dot form is the one both Tari RandomXT pools accept: LuckyPool's
    // port rejects a "/" login outright ("not a base58 Tari address"), and
    // Kryptex takes either form.
    ".".to_string()
}

fn default_password() -> String {
    "x".to_string()
}

/// Mining behavior: what the miner does with its work (endpoint + algorithm
/// settings live per-pool in `[[pool]]`, RandomX tuning in `[randomx]`, output
/// cadence in `[display]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiningConfig {
    /// Number of RandomX VMs to use for mining (determines parallelism).
    /// Default `0` = AUTO: the stored `[tuning]` verdict is used when its
    /// fingerprint matches this machine (written by `--bench-sweep`); with
    /// no verdict, all logical cores (SMT on; across fleet sweeps SMT
    /// wins TOTAL throughput; set `allow_smt = false` for physical-only).
    /// Any value `>= 1` is explicit and outranks the tuning verdict; when
    /// it exceeds the physical core count and `allow_smt` is `false` it is
    /// capped to the physical core count. Either way the L3-cache cap
    /// applies on top. Restart-required (VM count cannot change live).
    #[serde(default = "default_max_randomx_vms")]
    pub max_randomx_vms: usize,
    /// Allow RandomX VMs to land on SMT siblings (two VMs per physical
    /// core). Default `true`, measured across the fleet's `--bench-sweep`
    /// runs, SMT wins TOTAL throughput despite the per-thread L1/L2/L3
    /// loss (the extra threads more than pay for it). Set `false` to
    /// restrict an explicit `max_randomx_vms` to one VM per physical core.
    /// Restart-required (like the VM count).
    #[serde(default = "default_allow_smt")]
    pub allow_smt: bool,
    /// Seconds between background template polls so VMs can stop mid-job when
    /// the chain advances (seed_hash changes). Default `5`. Lower values reduce
    /// stale-work latency at the cost of more RPC calls; set to `0` to disable
    /// the background poller entirely (VMs only poll on job boundaries).
    #[serde(default = "default_template_poll_interval_secs")]
    pub template_poll_interval_secs: u64,
    /// Process priority, 0-5 on xmrig's scale: 0 leaves it alone, 1 idle,
    /// 5 = high / nice -10). Applied once at startup; `--priority` overrides
    /// for a run. Negative nice levels need root or CAP_SYS_NICE: a rejected
    /// level is a warning, and the miner keeps running. Restart-required.
    #[serde(default = "default_priority")]
    pub priority: u8,
}

impl Default for MiningConfig {
    fn default() -> Self {
        Self {
            max_randomx_vms: default_max_randomx_vms(),
            allow_smt: default_allow_smt(),
            template_poll_interval_secs: default_template_poll_interval_secs(),
            priority: default_priority(),
        }
    }
}

fn default_max_randomx_vms() -> usize {
    // 0 = AUTO: the stored --bench-sweep verdict while it matches this
    // machine, otherwise all logical cores (SMT on); see resolve_vm_policy.
    0
}

fn default_allow_smt() -> bool {
    // SMT wins TOTAL throughput on every fleet box measured by --bench-sweep.
    true
}

fn default_template_poll_interval_secs() -> u64 {
    5
}

/// 0 = leave the process priority alone.
fn default_priority() -> u8 {
    0
}

/// Connection pacing shared by every pool in the failover chain. The pause
/// between reconnect attempts is a property of the network, not of a single
/// pool: a pool that rejects this miner and a pool that drops it want the same
/// courtesy, and a rig on a flaky link wants a longer pause than a datacentre.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Seconds to wait before re-dialling after a dropped connection, a login
    /// failure or a selection change. Default `5`, the fixed pause earlier
    /// versions used. Range 1..=300: a value of 0 would earn a hot retry loop
    /// against a pool that is rate-limiting the miner, which is how bans happen.
    #[serde(default = "default_reconnect_delay_secs")]
    pub reconnect_delay_secs: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            reconnect_delay_secs: default_reconnect_delay_secs(),
        }
    }
}

/// The fixed pause kept as the default, so nothing changes for a config
/// configs that never mention `[network]`.
fn default_reconnect_delay_secs() -> u64 {
    crate::stratum::RECONNECT_DELAY.as_secs()
}

impl NetworkConfig {
    /// The configured pause, clamped to a range that cannot become a hot loop.
    pub fn reconnect_delay(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.reconnect_delay_secs.clamp(1, 300))
    }
}

/// RandomX-specific tuning: memory and power management for the dataset +
/// scratchpad.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RandomXConfig {
    /// Huge-page support for RandomX memory (dataset, cache, scratchpads).
    /// Default `true`. Linux: automatically raise `vm.nr_hugepages` before
    /// mining and restore it on shutdown; set to `false` if you manage huge
    /// pages via sysctl or systemd yourself (allocation is still attempted:
    /// a self-managed pool gets used). Requires root privileges; best-effort
    /// only); mining continues without huge pages (lower hashrate) if this
    /// fails. Windows: controls whether large-page allocation is attempted at
    /// all (2 MB pages via SeLockMemoryPrivilege); requires an elevated
    /// process or the "Lock pages in memory" right, otherwise RandomX falls
    /// back to 4 KB pages and warns at startup.
    #[serde(default = "default_true")]
    pub huge_pages: bool,
    /// MSR modulation master switch: apply per-arch power-management register
    /// writes (AMD Zen / Intel EPP) that relax the CPU's caps so sustained
    /// RandomX holds higher clocks.
    ///
    /// Default is platform-dependent: `true` on Linux (needs root or
    /// CAP_SYS_RAWIO + the `msr` kernel module), `false` on Windows. On
    /// Windows it needs an elevated process plus `WinRing0x64.sys` next to
    /// xtminer.exe, and modern Windows refuses to load that driver under
    /// HVCI / Memory Integrity or the Microsoft vulnerable-driver blocklist:
    /// so the default is off until the user asks for it, rather than writing a
    /// kernel driver to disk and loading it on every launch for a tuning step
    /// that will usually fail. Without it xtminer warns "hashrate will be low"
    /// and keeps mining either way.
    #[serde(default = "default_wrmsr")]
    pub wrmsr: bool,
    /// Save original register values and restore them on clean shutdown.
    /// Default `true`: leave the CPU as it was found.
    #[serde(default = "default_true")]
    pub rdmsr: bool,
    /// RandomX memory mode: `auto` (default, resolves to `fast`), `fast` (full
    /// dataset per NUMA node) or `light` (no dataset: 256 MiB shared cache,
    /// 4-8x slower per thread, instant seed changes). RESTART-required.
    #[serde(default)]
    pub mode: RandomXMode,
    /// Optional override of the auto-detected MSR preset: a list of
    /// `"0xREG:0xVALUE"` or `"0xREG:0xVALUE:0xMASK"` strings (xmrig's format).
    /// When set these REPLACE the auto-detected preset (e.g., for a CPU xtminer
    /// doesn't know). `None` = auto-detect.
    #[serde(default)]
    pub msr: Option<Vec<String>>,
}

/// MSR modulation is on by default where it works (Linux) and off where it
/// usually does not (Windows: HVCI / vulnerable-driver blocklist). An explicit
/// `wrmsr = true` in the config still opts in on any platform.
fn default_wrmsr() -> bool {
    !cfg!(target_os = "windows")
}

impl Default for RandomXConfig {
    fn default() -> Self {
        Self {
            huge_pages: default_true(),
            wrmsr: default_wrmsr(),
            rdmsr: default_true(),
            msr: None,
            mode: RandomXMode::default(),
        }
    }
}

/// How RandomX memory is laid out: xmrig's `--randomx-mode` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RandomXMode {
    /// Full dataset, always. This is the layout when the mode is unset.
    /// Kept as a distinct variant so a future memory-aware refinement can
    /// change what "auto" means without changing anyone's explicit setting.
    #[default]
    Auto,
    /// Always build the full ~2 GiB dataset per NUMA node: maximum hashrate.
    Fast,
    /// Never build a dataset: hash straight out of the 256 MiB cache.
    /// 4-8x slower per thread but a fraction of the memory, and nothing to
    /// build when the seed changes. This is the mode that makes an "Eco"
    /// setting honest: a handful of threads on a box that must stay usable.
    Light,
}

impl RandomXMode {
    /// The layout actually used. `auto` resolves to fast until a memory-aware
    /// policy exists; the indirection is what lets that change later without
    /// re-interpreting an operator's explicit `fast`/`light`.
    pub fn resolve(self) -> RandomXMode {
        match self {
            RandomXMode::Auto => RandomXMode::Fast,
            other => other,
        }
    }

    pub fn is_light(self) -> bool {
        self.resolve() == RandomXMode::Light
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RandomXMode::Auto => "auto",
            RandomXMode::Fast => "fast",
            RandomXMode::Light => "light",
        }
    }
}

/// `true` as a serde default (for the on-by-default master switches and the
/// pool `enabled` flag).
pub fn default_true() -> bool {
    true
}

/// What appears on screen and how often.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayConfig {
    /// Seconds between periodic hashrate report lines (rolling window rates
    /// and the current EMA). The line prints from the first tick; windows that
    /// have not fully elapsed yet show "Soon", and the EMA shows ", " until it
    /// populates. Set `0` to disable the periodic report entirely. The
    /// `--report-secs` CLI flag overrides this for the run.
    #[serde(default = "default_hashrate_report_secs")]
    pub hashrate_report_secs: u64,
    /// Hashrate report windows: the rolling averages shown in each periodic
    /// report line (console and the log) and in the periodic report event
    /// that CentCom digests into fleet email. Each
    /// entry is a duration: a bare integer (seconds) or a string with an
    /// `s`/`m`/`h`/`d` suffix. Defaults to four windows:
    ///   hashrate_windows = ["30", "5m", "15m", "1h"]
    /// Shorter views react to hashrate changes faster (noisier); longer views
    /// smooth over job boundaries and dataset rebuilds. Windows that have not yet
    /// filled since startup display "Soon" until they have a full window of data,
    /// e.g. a "24h" window shows Soon for its first 24 hours of uptime. Enter
    /// exactly the views you want; they are sorted narrowest-first and the shortest
    /// one also feeds the "current EMA" display and the hashrate-drop alert.
    #[serde(default = "default_hashrate_windows")]
    pub hashrate_windows: Vec<String>,
    /// Append the cumulative session hash count to each hashrate report line.
    /// Off by default; the `--show-total-hashes` CLI flag turns it on for the run.
    #[serde(default)]
    pub show_total_hashes: bool,
    /// Log a per-VM hashrate breakdown after each periodic hashrate report
    /// line: each VM's rate over the report interval, tagged with the core
    /// it is pinned to. Off by default; `--per-vm-hashrate` turns it on for
    /// the run (same precedence as `--show-total-hashes`).
    #[serde(default)]
    pub per_vm_hashrate: bool,
    /// Hashes between per-VM debug log lines; set 0 to disable progress logging.
    #[serde(default = "default_hash_logging_interval")]
    pub hash_logging_interval: u64,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            hashrate_report_secs: default_hashrate_report_secs(),
            hashrate_windows: default_hashrate_windows(),
            show_total_hashes: false,
            per_vm_hashrate: false,
            hash_logging_interval: default_hash_logging_interval(),
        }
    }
}

/// Default report windows (seconds): 30 s, 5 m, 15 m, 1 h.
fn default_hashrate_windows() -> Vec<String> {
    vec![
        "30".to_string(),
        "5m".to_string(),
        "15m".to_string(),
        "1h".to_string(),
    ]
}

/// Parse one hashrate-window entry: bare integer (seconds) or a string with an
/// `s`/`m`/`h`/`d` suffix. Returns None on an unparseable value.
pub fn parse_window_secs(entry: &str) -> Option<u64> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    // Pure integer first (seconds).
    if let Ok(n) = entry.parse::<u64>() {
        return Some(n);
    }
    // Then digits + unit suffix.
    let split = entry
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(entry.len());
    let (num, suffix) = entry.split_at(split);
    if num.is_empty() {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    let mult = match suffix.to_ascii_lowercase().as_str() {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    n.checked_mul(mult)
}

fn default_hash_logging_interval() -> u64 {
    50000
}

fn default_hashrate_report_secs() -> u64 {
    10
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log level: error, warn, info, debug, trace. Applied at startup and
    /// live via config hot-reload (reloadable tracing EnvFilter layer);
    /// RUST_LOG wins at startup only.
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

/// Alert and report policy. The miner owns only WHEN it raises an event and
/// how often it emits a periodic report; delivery (email, Telegram, …) is
/// CentCom's, so there are no SMTP or channel-credential keys here.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    /// Seconds between periodic detailed reports (hashrate + blocks found).
    /// Set to `0` to disable periodic reports. Default `3600`. Live: the
    /// monitor thread re-reads it every tick, so edits apply without a
    /// restart. Events always land in the event ring / CentCom queue.
    #[serde(default = "default_report_interval_secs")]
    pub report_interval_secs: u64,
    /// Hashrate drop threshold as a fraction of EMA baseline (e.g., 0.9 = 90%).
    /// When the narrow window rate falls below this fraction of the EMA, an alert is sent.
    /// Default `0.9`. Set to `1.0` to disable hashrate-drop alerts.
    #[serde(default = "default_hashrate_drop_threshold")]
    pub hashrate_drop_threshold: f64,
    /// Seconds of no chain-tip advance before a gap alert fires. Default `0` (disabled).
    /// Set to a positive value (e.g., 1800) to enable: one alert event is emitted when
    /// the tip has not moved for at least this many seconds since the last detected advance.
    /// Restart-required (snapshotted into the template poller at startup).
    #[serde(default = "default_block_gap_threshold_secs")]
    pub block_gap_threshold_secs: u64,
    /// Minimum seconds between consecutive gap alerts (prevents flooding). Default `3600`.
    /// Restart-required.
    #[serde(default = "default_block_gap_cooldown_secs")]
    pub block_gap_cooldown_secs: u64,
    /// Confirmation window: a gap alert only fires after the tip has been stalled past
    /// `block_gap_threshold_secs` continuously for this many additional seconds, which prevents
    /// alerts from flapping on slow blocks or transient poll errors. Default `120`. Set to
    /// `0` to alert the moment the threshold is crossed. Restart-required.
    #[serde(default = "default_block_gap_confirm_secs")]
    pub block_gap_confirm_secs: u64,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            report_interval_secs: default_report_interval_secs(),
            hashrate_drop_threshold: default_hashrate_drop_threshold(),
            block_gap_threshold_secs: default_block_gap_threshold_secs(),
            block_gap_cooldown_secs: default_block_gap_cooldown_secs(),
            block_gap_confirm_secs: default_block_gap_confirm_secs(),
        }
    }
}

fn default_report_interval_secs() -> u64 {
    3600
}

fn default_hashrate_drop_threshold() -> f64 {
    0.9
}

/// Default block-gap threshold: disabled (0 seconds).
fn default_block_gap_threshold_secs() -> u64 {
    0
}

/// Default cooldown between consecutive gap alerts: 1 hour.
fn default_block_gap_cooldown_secs() -> u64 {
    3600
}

/// Default gap-alert confirmation window: 120 seconds.
fn default_block_gap_confirm_secs() -> u64 {
    120
}

/// xmrig-compatible HTTP API configuration (xmrig's `http` block: enabled /
/// host / port / access-token). Defaults mirror xmrig: the API is off unless
/// enabled, and binds loopback only regardless of `host`: xtminer's API is a
/// local control surface for Tari Universe and harness tooling.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Serve the API. Default `false` (like xmrig).
    #[serde(default)]
    pub enabled: bool,
    /// Listen port. Default `18088` (xmrig's default 8080 collides with common
    /// web dev ports on desktop machines).
    #[serde(default = "default_api_port")]
    pub port: u16,
    /// Bearer access token. Empty = no auth required (loopback only). Matches
    /// xmrig's `access-token` (sent as `Authorization: Bearer ***
    #[serde(default)]
    pub token: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_api_port(),
            token: String::new(),
        }
    }
}

fn default_api_port() -> u16 {
    18088
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_normalizes_schemeless_proxy_urls() {
        // A bare host:port proxy endpoint must become
        // http://… at load (reqwest rejects scheme-less URLs), stratum pools
        // stay raw host:port, and already-prefixed URLs are untouched.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "\n\
             [[pool]]\n\
             url = \"127.0.0.1:18086\"\n\
             work_source = \"proxy\"\n\
             \n\
             [[pool]]\n\
             url = \"xtm-rx-us.kryptex.network:7038\"\n\
             work_source = \"stratum\"\n\
             \n\
             [[pool]]\n\
             url = \"http://192.168.1.5:18085\"\n\
             work_source = \"proxy\"\n",
        )
        .unwrap();
        let mut cfg = match Config::load(path.to_str().unwrap()) {
            ConfigLoad::Loaded(c) => c,
            other => panic!("config did not parse: {other:?}"),
        };
        assert_eq!(cfg.pools[0].url, "http://127.0.0.1:18086");
        assert_eq!(cfg.pools[1].url, "xtm-rx-us.kryptex.network:7038");
        assert_eq!(cfg.pools[2].url, "http://192.168.1.5:18085");

        // Idempotent on a second pass (PUT /config round-trips).
        cfg.normalize_pool_urls();
        assert_eq!(cfg.pools[0].url, "http://127.0.0.1:18086");
    }

    /// New keys must stay optional in TOML so a bare config keeps parsing:
    /// and the defaults must match the docs.
    #[test]
    fn display_defaults_match_docs() {
        assert_eq!(default_hashrate_report_secs(), 10);

        let cfg: DisplayConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.hashrate_report_secs, 10);
        assert!(!cfg.show_total_hashes);
        assert!(!cfg.per_vm_hashrate);
        assert_eq!(cfg.hash_logging_interval, 50000);

        let cfg: DisplayConfig =
            toml::from_str("hashrate_report_secs = 0\nshow_total_hashes = true").unwrap();
        assert_eq!(cfg.hashrate_report_secs, 0);
        assert!(cfg.show_total_hashes);
    }

    fn donation_cfg(percent: f64) -> DonationsConfig {
        DonationsConfig {
            percent,
            ..DonationsConfig::default()
        }
    }

    #[test]
    fn wallet_coin_heuristic() {
        // Monero standard (4…) and integrated (8…) addresses.
        assert!(wallet_is_monero(
            "48ABk7sLzTJsAr3YfVYe4tn2kkUUTiFQ73LNMBackqvc279muFPgz9ZKVibnu2fb8TUd3KMs7rPGt8L3FvEn8"
        ));
        assert!(wallet_is_monero(" 4ABCDEF "));
        assert!(wallet_is_monero("8BxT.."));
        // Tari forms used on stratum pools: the tari: URI and the base58
        // 12… wallet form (the donation addresses start with 12).
        assert!(!wallet_is_monero("tari:wallet"));
        assert!(!wallet_is_monero(nexus::donation::DEVELOPERS_ADDRESS));
        assert!(!wallet_is_monero(""));
        assert!(!wallet_is_monero("12PV8Y7kBK"));
    }

    #[test]
    fn donation_fallback_pool_url_default_and_override() {
        // Old configs (no fallback_pool_url key) get the code default.
        let cfg: Config = toml::from_str("[donations]\npercent = 2.5").unwrap();
        assert_eq!(cfg.donations.percent, 2.5);
        assert_eq!(cfg.donations.fallback_pool_url, DEFAULT_DONATION_POOL_URL);
        // An explicit override round-trips.
        let cfg: Config =
            toml::from_str("[donations]\nfallback_pool_url = \"xtm-rx-eu.example:7038\"").unwrap();
        assert_eq!(cfg.donations.fallback_pool_url, "xtm-rx-eu.example:7038");
        // Default DonationsConfig carries the code default too.
        assert_eq!(
            DonationsConfig::default().fallback_pool_url,
            DEFAULT_DONATION_POOL_URL
        );
    }

    #[test]
    fn donations_typo_field_is_rejected() {
        // I5: a typo'd key (e.g. `percentage` instead of `percent`) must fail
        // the parse: before deny_unknown_fields it parsed clean and the
        // miner kept donating at the default 1% silently. Money-touching.
        let err = toml::from_str::<Config>("[donations]\npercentage = 0").unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn donations_default_is_one_percent() {
        // Bare config: no [donations] section, so 1% is donated by default and
        // 0 opts out. Default 1% → cycle_len 100, one slot per cycle, so
        // rotation 0 (and every 100th unit) is a donation slot.
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.donations.percent, 1.0);
        assert_eq!(
            Config::donation_wallet_for(cfg.donations.percent, 0).as_deref(),
            Some(nexus::donation::DEVELOPERS_ADDRESS)
        );
        assert!(Config::donation_wallet_for(cfg.donations.percent, 1).is_none());
    }

    #[test]
    fn donations_percent_parses_and_resolves() {
        let cfg: Config = toml::from_str("[donations]\npercent = 10\n").unwrap();
        assert_eq!(cfg.donations.percent, 10.0);
        // 10% -> cycle_len 10, one donation slot per cycle; slots at
        // rotations 0, 10, 20, ... alternate 50/50 between the two hard-coded
        // recipients (see nexus::donation::builtin_config).
        let picks: Vec<&str> = [0u64, 10, 20, 30]
            .iter()
            .map(|r| Config::donation_wallet_for(cfg.donations.percent, *r).unwrap())
            .map(|s| {
                if s == nexus::donation::DEVELOPERS_ADDRESS {
                    "DEV"
                } else if s == nexus::donation::COMMUNITY_ADDRESS {
                    "COMMUNITY"
                } else {
                    "OTHER"
                }
            })
            .collect();
        assert_eq!(picks, vec!["DEV", "COMMUNITY", "DEV", "COMMUNITY"]);
    }

    #[test]
    fn donations_out_of_range_percent_is_treated_as_zero() {
        // The operator's knob can never misfire: nonsense percentages disable
        // donations instead of erroring (recipients are compile-time
        // constants, so there is nothing left to fail loud about).
        for percent in [-0.01, 100.01] {
            let _cfg = Config {
                donations: donation_cfg(percent),
                ..Config::default()
            };
            assert!(
                Config::donation_wallet_for(percent, 0).is_none(),
                "percent {percent} must not donate"
            );
        }
    }

    #[test]
    fn donation_wallet_for_alternates_and_zero_disables() {
        // The driver-facing helper: 100% → every unit alternates DEV/
        // COMMUNITY across the rotation counter; 0 never donates.
        let picks: Vec<&str> = (0..4)
            .map(|r| crate::config::Config::donation_wallet_for(100.0, r).unwrap())
            .map(|s| {
                if s == nexus::donation::DEVELOPERS_ADDRESS {
                    "DEV"
                } else {
                    "COMMUNITY"
                }
            })
            .collect();
        assert_eq!(picks, vec!["DEV", "COMMUNITY", "DEV", "COMMUNITY"]);
        assert!(crate::config::Config::donation_wallet_for(0.0, 0).is_none());
    }

    #[test]
    fn donation_rotation_now_is_time_based_not_session_based() {
        // The stratum rotation is wall-clock minutes since the epoch, so it
        // must be identical across calls (a login counter would keep climbing)
        // and must be monotonically sane (>= epoch minutes at commit time).
        let a = crate::config::Config::donation_rotation_now();
        let b = crate::config::Config::donation_rotation_now();
        assert_eq!(a, b);
        // 2026-11-01 is ~29.8M minutes after the epoch.
        assert!(a > 29_000_000);
        // With the live rotation substituted, percent=100 always donates and
        // percent=0 never does.
        assert!(crate::config::Config::donation_wallet_for(100.0, a).is_some());
        assert!(crate::config::Config::donation_wallet_for(0.0, a).is_none());
    }

    #[test]
    fn pool_defaults_match_a_stock_node() {
        // The programmatic default (no config file) must be a single enabled
        // proxy pool on the port a stock Tari node serves its xmrig_proxy on,
        // so a bare run points at a node that is actually there and validates
        // cleanly.
        let cfg = Config::default();
        assert_eq!(cfg.pools.len(), 1);
        let p = &cfg.pools[0];
        assert!(p.enabled);
        assert_eq!(p.work_source, "proxy");
        assert_eq!(p.url, "http://127.0.0.1:18085");
        assert_eq!(p.algorithm, "rx/tari");
        assert_eq!(p.nonce_width, None);
        assert!(cfg.validate_pools().is_ok());
    }

    #[test]
    fn enabled_pool_chain_and_algorithm_homogeneity() {
        let toml = r#"
[[pool]]
url = "http://a:18085"
enabled = true

[[pool]]
url = "http://b:18085"
enabled = false

[[pool]]
url = "xtm-rx-us.kryptex.network:7038"
work_source = "stratum"
wallet_address = "W"
algorithm = "rx/tari"
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        // Only the two enabled entries form the chain, in config order.
        let en = cfg.enabled_pools();
        assert_eq!(en.len(), 2);
        assert_eq!(en[0].url, "http://a:18085");
        assert_eq!(en[1].work_source, "stratum");
        // Mixed types are allowed in one chain; the algorithm is homogeneous.
        assert_eq!(cfg.active_algorithm(), Some("rx/tari"));
        assert!(cfg.validate_pools().is_ok());

        // A disabled entry with a different algorithm must not trip the check.
        let toml2 = r#"
[[pool]]
url = "http://a:18085"
algorithm = "rx/tari"

[[pool]]
url = "http://b:18085"
enabled = false
algorithm = "rx/other"
"#;
        let cfg2: Config = toml::from_str(toml2).unwrap();
        assert!(cfg2.validate_pools().is_ok());

        // Two ENABLED pools disagreeing on algorithm is a hard error.
        let toml3 = r#"
[[pool]]
url = "http://a:18085"
algorithm = "rx/tari"

[[pool]]
url = "http://b:18085"
algorithm = "rx/other"
"#;
        let cfg3: Config = toml::from_str(toml3).unwrap();
        assert!(cfg3.validate_pools().is_err());

        // No enabled pools is a hard error.
        let toml4 = r#"
[[pool]]
url = "http://a:18085"
enabled = false
"#;
        let cfg4: Config = toml::from_str(toml4).unwrap();
        assert!(cfg4.validate_pools().is_err());

        // An unknown algorithm name is a hard error.
        let toml5 = r#"
[[pool]]
url = "http://a:18085"
algorithm = "rx/bogus"
"#;
        let cfg5: Config = toml::from_str(toml5).unwrap();
        assert!(cfg5.validate_pools().is_err());

        // rx/0 (and rx/monero) are accepted aliases of the one engine; the
        // blob classifier decides which coin a pool's jobs belong to, so a
        // chain may name the engine either way. MIXED alias + canonical
        // names must also pass: they resolve to the same engine.
        let toml_mixed = r#"
[[pool]]
url = "xtm-rx-us.kryptex.network:7038"
work_source = "stratum"
wallet_address = "W"
algorithm = "rx/0"

[[pool]]
url = "http://127.0.0.1:18086"
algorithm = "rx/tari"
"#;
        let cfg_mixed: Config = toml::from_str(toml_mixed).unwrap();
        assert!(
            cfg_mixed.validate_pools().is_ok(),
            "mixed alias/canonical names resolve to one engine; must validate"
        );
        for alias in ["rx/0", "rx/monero"] {
            let toml6 = format!(
                r#"
[[pool]]
url = "xmr.example:3333"
work_source = "stratum"
wallet_address = "W"
algorithm = "{alias}"
"#
            );
            let cfg6: Config = toml::from_str(&toml6).unwrap();
            assert!(cfg6.validate_pools().is_ok(), "alias {alias} must validate");
        }
    }

    /// MSR modulation must not default to "install a kernel driver" on the
    /// platform where that usually fails: Linux defaults on, Windows off.
    /// An explicit `wrmsr = true` still opts in anywhere.
    #[test]
    fn wrmsr_default_follows_the_platform() {
        let expected = !cfg!(target_os = "windows");
        assert_eq!(RandomXConfig::default().wrmsr, expected);

        // Omitting the key must behave like the default, not like `false`.
        let cfg: Config = toml::from_str("[randomx]\nhuge_pages = true\n").unwrap();
        assert_eq!(cfg.randomx.wrmsr, expected);

        // ...and an explicit value always wins, in both directions.
        let cfg: Config = toml::from_str("[randomx]\nwrmsr = true\n").unwrap();
        assert!(cfg.randomx.wrmsr);
        let cfg: Config = toml::from_str("[randomx]\nwrmsr = false\n").unwrap();
        assert!(!cfg.randomx.wrmsr);
    }

    #[test]
    fn full_sample_layout_parses() {
        // The shape of config-sample.toml must parse end-to-end.
        let toml = r#"
[[pool]]
url = "xtm-rx-us.kryptex.network:7038"
work_source = "stratum"
wallet_address = "W"
worker_id = "rig1"
nonce_width = 32   # legacy key: still parses, silently ignored

[mining]
max_randomx_vms = 4
template_poll_interval_secs = 5

[randomx]
huge_pages = true
wrmsr = false

[display]
hashrate_report_secs = 10
hashrate_windows = ["10", "60", "5m"]

[notifications]
report_interval_secs = 3600
hashrate_drop_threshold = 0.9

[api]
enabled = true
port = 18088
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        assert_eq!(cfg.pools.len(), 1);
        assert_eq!(cfg.pools[0].work_source, "stratum");
        // Legacy key parses (ignored), so older configs keep loading.
        assert_eq!(cfg.pools[0].nonce_width, Some(32));
        assert!(!cfg.randomx.wrmsr);
        assert_eq!(cfg.notifications.report_interval_secs, 3600);
        assert!(cfg.api.enabled);
    }

    #[test]
    fn old_section_names_are_rejected() {
        // The pre-reorg single-[pool]-table layout must not parse: no silent
        // half-migration. `[[pool]]` (array) is the only accepted form.
        let legacy = r#"
[pool]
url = "http://x"

[mining]
work_source = "proxy"
enable_huge_pages = true
"#;
        assert!(toml::from_str::<Config>(legacy).is_err());
    }

    #[test]
    fn sample_config_file_parses() {
        // Keep config-sample.toml honest: the shipped sample must parse under
        // deny_unknown_fields (catches a renamed or removed key).
        let text = std::fs::read_to_string("config-sample.toml")
            .expect("config-sample.toml missing from repo root");
        let cfg: Config = toml::from_str(&text).expect("config-sample.toml must parse");
        assert_eq!(cfg.notifications.report_interval_secs, 3600);
        assert_eq!(cfg.notifications.hashrate_drop_threshold, 0.9);
        // The sample is also the hand-edit path for a new miner: it must ship
        // one enabled pool pointing at a real endpoint, so copying it lands on
        // the wallet prompt rather than on "no enabled pools". It cannot ship
        // a wallet (a placeholder would pass --check and pay nobody).
        let enabled = cfg.enabled_pools();
        assert_eq!(
            enabled.len(),
            1,
            "sample must ship exactly one enabled pool"
        );
        assert_eq!(enabled[0].work_source, "stratum");
        assert!(
            enabled[0].url.contains(':') && !enabled[0].url.contains("ADDRESS"),
            "enabled sample pool needs a real endpoint, got {}",
            enabled[0].url
        );
        assert!(
            enabled[0].wallet_address.trim().is_empty(),
            "the sample must leave wallet_address for the operator to fill in"
        );
    }

    #[test]
    fn legacy_notification_email_section_is_rejected() {
        // Delivery lives in CentCom; there is no mailer config in the miner.
        // Old files must fail loudly instead of appearing to configure SMTP.
        for legacy in [
            "[notifications.email]\nenabled = true\nhost = \"smtp.example.com\"\n",
            "[notifications.email]\nreport_interval_secs = 60\n",
            "[notifications]\nhost = \"smtp.example.com\"\n",
        ] {
            assert!(
                toml::from_str::<Config>(legacy).is_err(),
                "legacy mailer config must be rejected: {legacy:?}"
            );
        }
    }

    #[test]
    fn reconnect_delay_defaults_to_the_historical_constant() {
        let cfg = Config::default();
        assert_eq!(
            cfg.network.reconnect_delay(),
            crate::stratum::RECONNECT_DELAY,
            "a config that never mentions [network] must behave exactly as before"
        );
    }

    #[test]
    fn reconnect_delay_is_configurable() {
        let cfg: Config = toml::from_str(
            r#"
            [network]
            reconnect_delay_secs = 30
            "#,
        )
        .expect("parse");
        assert_eq!(
            cfg.network.reconnect_delay(),
            std::time::Duration::from_secs(30)
        );
    }

    #[test]
    fn reconnect_delay_cannot_become_a_hot_loop() {
        // 0 would re-dial instantly against a pool that is rate-limiting the miner
        // (or banning it); cap the other end so a typo cannot park a rig for
        // the night.
        let cfg: Config = toml::from_str(
            "[network]
reconnect_delay_secs = 0
",
        )
        .expect("parse");
        assert_eq!(
            cfg.network.reconnect_delay(),
            std::time::Duration::from_secs(1)
        );
        let cfg: Config = toml::from_str(
            "[network]
reconnect_delay_secs = 100000
",
        )
        .expect("parse");
        assert_eq!(
            cfg.network.reconnect_delay(),
            std::time::Duration::from_secs(300)
        );
    }

    #[test]
    fn network_rejects_unknown_keys() {
        // A typo in the section must be loud, not silently ignored.
        let err = toml::from_str::<Config>(
            "[network]
reconnect_delay_second = 30
",
        )
        .expect_err("unknown key must fail");
        assert!(
            err.to_string().contains("reconnect_delay_second"),
            "got: {err}"
        );
    }

    #[test]
    fn donation_percent_means_percent_of_mining_units() {
        // The M6 parity claim, as a property rather than prose: N% must open
        // roughly N in 100 units, so `--donation-percent 1` means what xmrig's
        // `--donate-level 1` means (1% of time, not 1% of hashes).
        for pct in [1.0_f64, 2.0, 5.0, 10.0] {
            let n = 10_000u64;
            let donated = (0..n)
                .filter(|&r| Config::donation_wallet_for(pct, r).is_some())
                .count();
            let observed = donated as f64 / n as f64 * 100.0;
            assert!(
                (observed - pct).abs() < 0.15,
                "percent {pct} donated {observed:.3}% over {n} units"
            );
        }
        // 0 (and anything out of range) never donates: the opt-out is absolute.
        for pct in [0.0_f64, -1.0, 1000.0] {
            assert!(Config::donation_wallet_for(pct, 0).is_none(), "pct {pct}");
        }
    }

    #[test]
    fn randomx_mode_defaults_to_auto_and_resolves_to_fast() {
        // Existing configs say nothing about mode: they must keep getting the
        // full dataset, and the banner must still say so.
        let cfg: Config = toml::from_str("[randomx]\nhuge_pages = false\n").expect("parse");
        assert_eq!(cfg.randomx.mode, RandomXMode::Auto);
        assert_eq!(cfg.randomx.mode.resolve(), RandomXMode::Fast);
        assert!(!cfg.randomx.mode.is_light());
    }

    #[test]
    fn randomx_mode_parses_the_three_names() {
        for (text, want) in [
            ("auto", RandomXMode::Auto),
            ("fast", RandomXMode::Fast),
            ("light", RandomXMode::Light),
        ] {
            let cfg: Config =
                toml::from_str(&format!("[randomx]\nmode = \"{text}\"\n")).expect("parse");
            assert_eq!(cfg.randomx.mode, want);
        }
        assert!(cfg_randomx_mode_is_light());
    }

    fn cfg_randomx_mode_is_light() -> bool {
        toml::from_str::<Config>("[randomx]\nmode = \"light\"\n")
            .expect("parse")
            .randomx
            .mode
            .is_light()
    }

    #[test]
    fn randomx_mode_rejects_a_typo_instead_of_silently_defaulting() {
        // "lite" must be a load error: silently running the full 2 GiB dataset
        // on a box the operator put in light mode is the worst outcome.
        let err = toml::from_str::<Config>("[randomx]\nmode = \"lite\"\n").expect_err("typo");
        assert!(err.to_string().contains("lite"), "got: {err}");
    }
}
