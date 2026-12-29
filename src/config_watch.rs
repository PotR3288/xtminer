// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Config hot-reload: watches the config file and swaps in reloaded values.
//!
//! The loop mechanics (mtime polling, debouncing, atomic swap, the "vanished
//! file" / "invalid change" handling) are nexus code shared by every miner.
//! What lives here is xtminer's reload tiering (which keys apply live and
//! which need a restart), the pool-failover live swap, and the CLI override
//! override precedence.
//!
//! Reload tiering:
//! - Live: the whole `[[pool]]` list (add/remove/enable/disable/reorder,
//!   url, wallet, worker keys, work_source of any entry. The
//!   mining drivers re-read their selection from the shared pool manager on
//!   every fetch/connection attempt, so a changed chain takes effect at the
//!   next work cycle without a restart (including failing over across types).
//!   display.hashrate_report_secs, hashrate_windows, show_total_hashes,
//!   notifications.report_interval_secs (gates periodic reports),
//!   notifications.hashrate_drop_threshold (the monitor thread re-reads
//!   it every tick), logging.level.
//! - Restart required: everything that rebuilds the mining engine:
//!   algorithm (the RandomX dataset/VM set is built once per process), VM
//!   count, template polling cadence, MSR, hugepages, API bind,
//!   display.hash_logging_interval and the notifications.block_gap_*
//!   keys (snapshotted into the mining loop / template poller at startup;
//!   a running driver never re-reads them). A reload that changes one logs
//!   a loud "restart required" line naming the keys.
//!
//! CLI flags (--report-secs, --show-total-hashes, --per-vm-hashrate, --api,
//! --api-port, --api-token, --donation-percent) take precedence over the file
//! for the whole process lifetime, so a reload cannot override them: the
//! shared watcher re-applies them onto
//! every freshly parsed config.

use crate::config::Config;
use arc_swap::ArcSwap;
use nexus::watch::{diff_line, ReloadHooks};
use std::sync::Arc;

/// Loader callback for [`nexus::watch`]: parse + validate a config file.
type ConfigLoader = Arc<dyn Fn(&str) -> Result<Config, nexus::watch::LoadError> + Send + Sync>;

/// CLI overrides captured at startup; reloads must respect them.
#[derive(Clone, Default)]
pub struct CliOverrides {
    pub report_secs: Option<u64>,
    /// Plain bools on purpose (see main.rs): clap's `Option<bool>` + SetTrue
    /// yields Some(false) for an ABSENT flag, which would overrule the
    /// file's enabled value after every reload. false = flag absent.
    pub show_total_hashes: bool,
    pub per_vm_hashrate: bool,
    /// Plain bool on purpose (see main.rs): clap's `Option<bool>` + SetTrue
    /// yields Some(false) for an ABSENT --api flag, which would overrule the
    /// file's api.enabled=true after every reload. false = flag absent.
    pub api_enabled: bool,
    pub api_port: Option<u16>,
    pub api_token: Option<String>,
    /// Raw CLI value (same semantics as at startup: assigned verbatim;
    /// out-of-range values are handled downstream exactly like the startup
    /// path in main.rs). Absent flag = None = file value wins.
    pub donation_percent: Option<f64>,
    /// `--threads`: an explicit VM count that must survive config reloads and
    /// managed-config pushes, otherwise a live reload would silently revert the
    /// caller's choice to the file's `max_randomx_vms`.
    pub threads: Option<usize>,
    /// `--randomx-mode`: the memory layout is chosen before the VMs exist, so
    /// a reload can only record it, but it must not be quietly replaced by
    /// the file's value, or the banner would describe a run that is not the
    /// one happening.
    pub randomx_mode: Option<String>,
    /// `--url`/`--user`, already parsed into the single entry they describe.
    /// Absent = the file's `[[pool]]` chain governs. Present = it replaces the
    /// chain on startup and after every reload, so a live edit cannot move a
    /// supervised miner somewhere the supervisor did not ask for.
    pub pool_override: Option<crate::config::PoolEntry>,
}

impl CliOverrides {
    /// Apply the overrides onto a freshly parsed config (startup and every
    /// reload go through this single path).
    pub fn apply_to(&self, cfg: &mut Config) {
        if let Some(secs) = self.report_secs {
            cfg.display.hashrate_report_secs = secs;
        }
        if self.show_total_hashes {
            cfg.display.show_total_hashes = true;
        }
        if self.per_vm_hashrate {
            cfg.display.per_vm_hashrate = true;
        }
        // --api / --api-port / --api-token: orthogonal, like at startup; only
        // api_enabled flips enabled (and it can only enable; an absent
        // flag must never override the file value).
        if self.api_enabled {
            cfg.api.enabled = true;
        }
        if let Some(port) = self.api_port {
            cfg.api.port = port;
        }
        if let Some(token) = &self.api_token {
            cfg.api.token = token.clone();
        }
        // --donation-percent: same verbatim assignment as at startup, so a
        // file/managed reload cannot silently undo the CLI override.
        if let Some(pct) = self.donation_percent {
            cfg.donations.percent = pct;
        }
        // --threads: same rule. A live-reload or a CentCom config push must not
        // quietly give the machine back to the automatic placement.
        if let Some(threads) = self.threads {
            cfg.mining.max_randomx_vms = threads;
        }
        if let Some(mode) = self.randomx_mode.as_deref() {
            cfg.randomx.mode = match mode {
                "fast" => crate::config::RandomXMode::Fast,
                "light" => crate::config::RandomXMode::Light,
                _ => crate::config::RandomXMode::Auto,
            };
        }
        // --url/--user: one destination outranks the file's failover chain, on
        // startup and after every reload (same rule as --threads).
        if let Some(entry) = &self.pool_override {
            cfg.pools = vec![entry.clone()];
        }
    }
}

/// Shared handle to the live configuration. Clone the `Arc` freely; reads
/// are wait-free.
pub type SharedConfig = Arc<ArcSwap<Config>>;

/// Live log-level applier, driven by the watcher when logging.level changes
/// in the file (the tracing reload handle lives on the main side).
pub type LogLevelApplier = Arc<dyn Fn(String) + Send + Sync>;

/// Wrap an already-loaded config for sharing.
pub fn shared(config: Config) -> SharedConfig {
    Arc::new(ArcSwap::from_pointee(config))
}

/// Spawn the watcher thread. Runs until `shutdown` is set. Safe to skip when
/// the config came from defaults (no file to watch).
pub fn spawn_watcher(
    path: String,
    shared: SharedConfig,
    pools: Arc<crate::pool_failover::PoolManager>,
    overrides: CliOverrides,
    apply_log_level: Option<LogLevelApplier>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let loader: ConfigLoader = Arc::new(|p: &str| match Config::load(p) {
        crate::config::ConfigLoad::Loaded(cfg) => {
            // An unusable pool list (no enabled pools, empty
            // endpoint, mixed algorithms) must not wipe the running source list;
            // keep the current config and warn. Parse errors surface the
            // same way; this is the semantic tier.
            if let Err(e) = cfg.validate_pools() {
                return Err(nexus::watch::LoadError::Parse(format!(
                    "invalid pool list: {e}"
                )));
            }
            Ok(cfg)
        }
        crate::config::ConfigLoad::NotFound => Err(nexus::watch::LoadError::NotFound),
        crate::config::ConfigLoad::Error(e) => Err(nexus::watch::LoadError::Parse(e)),
    });

    let apply_overrides: Arc<dyn Fn(&mut Config) + Send + Sync> =
        Arc::new(move |cfg: &mut Config| overrides.apply_to(cfg));

    let hooks = build_hooks(pools, apply_log_level);

    nexus::watch::spawn_watcher(path, shared, loader, apply_overrides, hooks, shutdown)
}

/// Build xtminer's reload tiering hooks (live pool swap + live log level).
fn build_hooks(
    pools: Arc<crate::pool_failover::PoolManager>,
    apply_log_level: Option<LogLevelApplier>,
) -> ReloadHooks<Config> {
    ReloadHooks {
        describe_live: Arc::new(|old: &Config, new: &Config| describe_changes(old, new)),
        describe_restart: Arc::new(|old: &Config, new: &Config| {
            describe_restart_required(old, new)
        }),
        on_applied: Some(Arc::new(move |old: &Config, new: &Config| {
            // Pool-list edits are LIVE: swap the list in place. The mining
            // drivers re-read their selection on every work fetch/connection
            // attempt, so this takes effect at the next cycle (including a
            // cross-type failover boundary) without a restart.
            if old.pools != new.pools {
                // Stamp the live donation percentage onto every entry before
                // the swap: percent edits reach the drivers (proxy resolves
                // per template; stratum entries change → sessions restart so
                // the next login carries the new share).
                let mut stamped = new.pools.clone();
                for p in stamped.iter_mut() {
                    p.donation_percent = new.donations.percent;
                }
                pools.replace(stamped);
            }
            // logging.level is live as well: re-apply the tracing filter through
            // the reload handle (the applier validates the value and keeps
            // the current level on unknown ones).
            if old.logging.level != new.logging.level {
                if let Some(apply) = apply_log_level.as_ref() {
                    apply(new.logging.level.clone());
                }
            }
        })),
    }
}

/// Apply an EXTERNALLY produced config (a CentCom merge) through the
/// same pipeline a file reload uses: CLI overrides re-applied, live vs
/// restart-required changes logged, pool-manager + log-level side effects run,
/// atomic swap into `shared`. The caller is responsible for validating the
/// pool list first.
pub fn apply_external(
    shared: &SharedConfig,
    pools: Arc<crate::pool_failover::PoolManager>,
    overrides: &CliOverrides,
    apply_log_level: Option<LogLevelApplier>,
    new_cfg: Config,
) {
    let hooks = build_hooks(pools, apply_log_level);
    nexus::watch::apply_external_reload(
        shared,
        new_cfg,
        &|c| overrides.apply_to(c),
        &hooks,
        "CentCom",
    );
}

// ─── Change description (for the reload log lines) ──────────────────────────

/// Human-readable summary of live-applied changes.
fn describe_changes(old: &Config, new: &Config) -> String {
    let mut out = Vec::new();
    if old.pools != new.pools {
        // The whole [[pool]] chain is live: the drivers re-read their selection
        // from the shared pool manager on every fetch/connection attempt.
        out.push(format!(
            "pools ({} → {} enabled)",
            old.enabled_pools().len(),
            new.enabled_pools().len()
        ));
    }
    diff_line(
        old.display.hashrate_report_secs,
        new.display.hashrate_report_secs,
        "hashrate_report_secs",
        &mut out,
    );
    if old.display.hashrate_windows != new.display.hashrate_windows {
        out.push("hashrate_windows changed".to_string());
    }
    diff_line(
        old.display.show_total_hashes,
        new.display.show_total_hashes,
        "show_total_hashes",
        &mut out,
    );
    diff_line(
        old.display.per_vm_hashrate,
        new.display.per_vm_hashrate,
        "per_vm_hashrate",
        &mut out,
    );
    diff_line(
        old.notifications.report_interval_secs,
        new.notifications.report_interval_secs,
        "notifications.report_interval_secs",
        &mut out,
    );
    // Live: the monitor thread re-reads this from the shared
    // config every tick, so a hot-reload edit applies at the next tick.
    diff_line(
        old.notifications.hashrate_drop_threshold,
        new.notifications.hashrate_drop_threshold,
        "notifications.hashrate_drop_threshold",
        &mut out,
    );
    if (old.donations.percent - new.donations.percent).abs() > f64::EPSILON {
        out.push(format!(
            "donations: {} → {}",
            nexus::donation::describe_percent(old.donations.percent),
            nexus::donation::describe_percent(new.donations.percent)
        ));
    }
    if old.logging.level != new.logging.level {
        out.push(format!(
            "logging.level: {} → {}",
            old.logging.level, new.logging.level
        ));
    }
    out.join(", ")
}

/// Human-readable summary of restart-required changes.
fn describe_restart_required(old: &Config, new: &Config) -> String {
    let mut out = Vec::new();
    // The mining engine (RandomX dataset + VM set) is built once per process
    // from the selected list's algorithm, so changing it needs a restart; the
    // pool list itself is live.
    if old.active_algorithm() != new.active_algorithm() {
        out.push(format!(
            "algorithm: {} → {}",
            old.active_algorithm().unwrap_or("<none>"),
            new.active_algorithm().unwrap_or("<none>")
        ));
    }
    if old.mining.max_randomx_vms != new.mining.max_randomx_vms {
        out.push(format!(
            "max_randomx_vms: {} → {}",
            old.mining.max_randomx_vms, new.mining.max_randomx_vms
        ));
    }
    if old.mining.allow_smt != new.mining.allow_smt {
        out.push("mining.allow_smt".to_string());
    }
    if old.mining.template_poll_interval_secs != new.mining.template_poll_interval_secs {
        out.push("template_poll_interval_secs".to_string());
    }
    if old.randomx.huge_pages != new.randomx.huge_pages {
        out.push("randomx.huge_pages".to_string());
    }
    // The memory layout is chosen before the first VM exists (and priority is
    // applied once at startup), so both are edit-and-restart keys. Without
    // this the operator edits the file, sees no warning, and believes the
    // change took, which is the worst outcome for a knob that decides
    // whether the miner holds 2 GiB of RAM.
    if old.randomx.mode != new.randomx.mode {
        out.push(format!(
            "randomx.mode: {} → {}",
            old.randomx.mode.as_str(),
            new.randomx.mode.as_str()
        ));
    }
    if old.mining.priority != new.mining.priority {
        out.push(format!(
            "mining.priority: {} → {}",
            old.mining.priority, new.mining.priority
        ));
    }
    if old.api.enabled != new.api.enabled
        || old.api.port != new.api.port
        || old.api.token != new.api.token
    {
        out.push("api".to_string());
    }
    let old_notify = &old.notifications;
    let new_notify = &new.notifications;
    // Snapshotted into the mining loop / template poller at startup: a running
    // driver never re-reads them, so edits need a restart.
    if old.display.hash_logging_interval != new.display.hash_logging_interval {
        out.push("display.hash_logging_interval".to_string());
    }
    if old_notify.block_gap_threshold_secs != new_notify.block_gap_threshold_secs
        || old_notify.block_gap_cooldown_secs != new_notify.block_gap_cooldown_secs
        || old_notify.block_gap_confirm_secs != new_notify.block_gap_confirm_secs
    {
        out.push("notifications.block_gap_*".to_string());
    }
    if old.randomx.wrmsr != new.randomx.wrmsr
        || old.randomx.rdmsr != new.randomx.rdmsr
        || old.randomx.msr != new.randomx.msr
    {
        out.push("randomx (MSR)".to_string());
    }
    out.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PoolEntry;

    fn cfg_with(report_secs: u64, windows: &[&str]) -> Config {
        let mut c = Config::default();
        c.display.hashrate_report_secs = report_secs;
        c.display.hashrate_windows = windows.iter().map(|s| s.to_string()).collect();
        c
    }

    #[test]
    fn describe_changes_lists_live_fields() {
        let old = cfg_with(10, &["30", "5m"]);
        let mut new = cfg_with(30, &["10s", "60"]);
        new.display.show_total_hashes = true;
        let s = describe_changes(&old, &new);
        assert!(s.contains("hashrate_report_secs: 10 → 30"), "{s}");
        assert!(s.contains("hashrate_windows changed"), "{s}");
        assert!(s.contains("show_total_hashes: false → true"), "{s}");
        // Unchanged keys are never listed: the threshold is a live key now, but
        // this config pair doesn't change it.
        assert!(!s.contains("hashrate_drop_threshold"), "{s}");
    }

    #[test]
    fn hashrate_drop_threshold_is_live() {
        let old = cfg_with(10, &["30", "5m"]);
        let mut new = old.clone();
        new.notifications.hashrate_drop_threshold = 0.8;
        // The monitor thread re-reads the threshold every tick, so
        // a hot-reload edit is a LIVE change, not restart-required.
        assert!(
            describe_changes(&old, &new).contains("hashrate_drop_threshold: 0.9 → 0.8"),
            "threshold changes are live"
        );
        assert_eq!(describe_restart_required(&old, &new), "");
    }

    #[test]
    fn block_gap_keys_are_restart_required() {
        // Snapshotted into the template poller at startup: a running driver never
        // re-reads them.
        let old = Config::default();
        let mut new = old.clone();
        new.notifications.block_gap_threshold_secs = 90;
        assert!(
            describe_restart_required(&old, &new).contains("block_gap"),
            "gap-key edits must be restart-required"
        );
    }

    #[test]
    fn hash_logging_interval_is_restart_required() {
        let old = Config::default();
        let mut new = old.clone();
        new.display.hash_logging_interval = 10_000;
        assert!(
            describe_restart_required(&old, &new).contains("hash_logging_interval"),
            "the interval is snapshotted into the mining loop at startup"
        );
    }

    #[test]
    fn describe_changes_empty_when_identical() {
        let a = cfg_with(10, &["30"]);
        assert_eq!(describe_changes(&a, &a), "");
    }

    #[test]
    fn describe_restart_required_names_keys() {
        let mut old = Config::default();
        old.mining.max_randomx_vms = 4;
        // The default config has one enabled pool mining rx/tari.
        assert_eq!(old.active_algorithm(), Some("rx/tari"));
        let mut new = old.clone();
        new.pools[0].algorithm = "rx/other".to_string();
        new.mining.max_randomx_vms = 8;
        new.pools[0].url = "http://other:1".to_string();
        let s = describe_restart_required(&old, &new);
        assert!(s.contains("algorithm: rx/tari → rx/other"), "{s}");
        assert!(s.contains("max_randomx_vms: 4 → 8"), "{s}");
        // A pool-list change alone is live: it must not be restart-required.
        let mut live_only = old.clone();
        live_only.pools[0].url = "http://other:1".to_string();
        assert_eq!(describe_restart_required(&old, &live_only), "");
    }

    /// The knobs a supervisor turns must never take effect silently-wrong: an
    /// edit that the running process cannot honour has to be announced, or the
    /// operator believes the box is in light mode while it holds 2 GiB.
    #[test]
    fn memory_mode_and_priority_edits_are_announced_as_restart_required() {
        let old = Config::default();
        let mut new = old.clone();
        new.randomx.mode = crate::config::RandomXMode::Light;
        new.mining.priority = 3;
        let s = describe_restart_required(&old, &new);
        assert!(s.contains("randomx.mode: auto → light"), "got: {s}");
        assert!(s.contains("mining.priority: 0 → 3"), "got: {s}");
    }

    #[test]
    fn pool_list_changes_are_live() {
        let old = Config::default();
        let mut new = old.clone();
        // Add a second enabled pool + disable the first: pure list surgery.
        new.pools[0].enabled = false;
        let extra = crate::config::PoolEntry {
            url: "http://second:18085".to_string(),
            ..Default::default()
        };
        new.pools.push(extra);
        assert!(
            describe_changes(&old, &new).contains("pools"),
            "pool edits are live"
        );
        assert_eq!(describe_restart_required(&old, &new), "");
    }

    #[test]
    fn cli_overrides_survive_reload() {
        let o = CliOverrides {
            report_secs: Some(99),
            show_total_hashes: true,
            per_vm_hashrate: false,
            api_enabled: true,
            api_port: Some(18099),
            api_token: Some("secret".to_string()),
            donation_percent: Some(7.5),
            threads: Some(48),
            randomx_mode: None,
            pool_override: None,
        };
        let mut c = Config::default();
        c.display.hashrate_report_secs = 10;
        c.display.show_total_hashes = false;
        // A reload that flips the file's [api] values must not win over the
        // explicit flags.
        c.api.enabled = false;
        c.api.port = 18088;
        // ...nor a hot-reload edit of donations.percent undo --donation-percent.
        c.donations.percent = 2.0;
        o.apply_to(&mut c);
        assert_eq!(c.display.hashrate_report_secs, 99);
        assert!(c.display.show_total_hashes);
        assert!(c.api.enabled);
        assert_eq!(c.api.port, 18099);
        assert_eq!(c.api.token, "secret");
        assert_eq!(c.donations.percent, 7.5);

        // Absent flag: the file value must survive a reload untouched.
        let mut c2 = Config::default();
        c2.donations.percent = 3.0;
        CliOverrides::default().apply_to(&mut c2);
        assert_eq!(c2.donations.percent, 3.0);
    }

    #[test]
    fn a_cli_pool_override_replaces_the_file_chain_and_survives_a_reload() {
        // `--url/--user` name one destination; the file's chain must not
        // outlive them on startup OR on a live edit.
        let entry = PoolEntry::from_cli("pool.example.com:3333", "WALLET.Tari-universe", None)
            .expect("valid pair");
        let o = CliOverrides {
            pool_override: Some(entry.clone()),
            ..Default::default()
        };

        let mut chain = Config {
            pools: vec![
                PoolEntry::default(),
                PoolEntry {
                    url: "backup.example.com:3334".to_string(),
                    ..PoolEntry::default()
                },
            ],
            ..Config::default()
        };
        o.apply_to(&mut chain);
        assert_eq!(chain.pools, vec![entry.clone()]);

        // A reload hands apply_to a config re-read from the file, chain and
        // all; the override must win again.
        let mut reloaded = Config {
            pools: vec![PoolEntry::default()],
            ..Config::default()
        };
        o.apply_to(&mut reloaded);
        assert_eq!(reloaded.pools.len(), 1);
        assert_eq!(reloaded.pools[0].url, "pool.example.com:3333");
    }

    #[test]
    fn cli_api_port_without_enable_does_not_flip_enabled() {
        // Orthogonal flags: configuring port/token never enables the API.
        let o = CliOverrides {
            api_port: Some(18099),
            ..Default::default()
        };
        let mut c = Config::default();
        o.apply_to(&mut c);
        assert!(!c.api.enabled);
        assert_eq!(c.api.port, 18099);
    }

    #[test]
    fn absent_api_flag_never_disables_file_value() {
        // clap's Option<bool> + SetTrue yielded Some(false) for an
        // ABSENT --api flag, and apply_to reset the file's api.enabled=true to
        // false on every reload (and at startup). Absence must be a no-op.
        let o = CliOverrides::default();
        let mut c = Config::default();
        c.api.enabled = true;
        o.apply_to(&mut c);
        assert!(
            c.api.enabled,
            "absent --api flag must not disable the file value"
        );
    }
}
