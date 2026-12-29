// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! CentCom integration for xtminer.
//!
//! Enabled by a `[centcom]` section in config.toml; without it none of
//! this runs and the dependency cost is one idle module. Behavior:
//!
//! - Startup ([`startup`]): fetch the miner's managed document from the
//!   service, merge it over the local config (managed fields win), and cache
//!   the document next to config.toml. If the service is unreachable, fall
//!   back to the last cached document; with no cache either, continue on the
//!   pure local config; a dead service never blocks mining.
//! - Re-poll ([`spawn_poller`]): every `poll_secs`, re-fetch and compare
//!   `updated_at`. On a change it reloads the current file as the base (so
//!   operator edits to unmanaged fields survive), merges the new document
//!   over it, validates the pool list, and pushes the result through the
//!   same hot-reload pipeline a file edit uses: live vs restart-required
//!   tiering, pool-manager swap, log-level apply. A managed change therefore
//!   behaves exactly like an operator editing config.toml.
//! - Heartbeat ([`spawn_heartbeat`]): every `heartbeat_secs`, post
//!   version/uptime/hashrate to the fleet dashboard. Failures are non-fatal;
//!   the next tick retries and the dashboard shows the miner as stale.
//!
//! Field mapping (schema v1 → xtminer): pool_url/work_source/worker_id/
//! pool_password/wallet_address/failover_urls → `[[pool]]` chain;
//! hashrate_report_secs/hashrate_windows → `[display]`; log_level →
//! `[logging]`; api_* → `[api]`; email_report_interval_secs →
//! `notifications.report_interval_secs`. The fleet-union fields with no
//! xtminer equivalent (coinbase_extra, mining_miner_id, ntrims,
//! hashrate_only) and the earlier email transport fields are ignored, and
//! delivery stays the service's job, so its SMTP settings have no local effect.

use crate::config::{CentComConfig, Config, PoolEntry};
use nexus::centcom as cc;
use nexus::work_source::WorkSourceEntry;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Cache file name (next to config.toml): the last successfully fetched
/// managed document. Lets a miner boot with its fleet config while the
/// CentCom is down.
pub const CACHE_FILE_NAME: &str = "centcom-cache.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheFile {
    updated_at: u64,
    config: cc::ManagedConfig,
}

fn save_cache(path: &Path, updated_at: u64, config: &cc::ManagedConfig) {
    let file = CacheFile {
        updated_at,
        config: config.clone(),
    };
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(dir);
        }
    }
    let json = match serde_json::to_string_pretty(&file) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!("CentCom: could not serialize cache: {e}");
            return;
        }
    };
    // The cache holds pool_password / api_token / email_password; open with
    // owner-only perms (a plain std::fs::write would leave it at umask), and
    // tighten any pre-existing file an older version wrote world-readable.
    let written = open_cache_file(path).and_then(|mut f| {
        use std::io::Write;
        f.write_all(json.as_bytes())
    });
    if let Err(e) = written {
        tracing::warn!("CentCom: could not write cache {}: {e}", path.display());
    }
}

/// Create the CentCom cache file with owner-only permissions on unix (the
/// managed document carries pool/email/API credentials); plain create/truncate
/// elsewhere. Also tightens a pre-existing file to 0o600: older versions
/// wrote it at umask, and `mode()` only applies at creation time.
#[cfg(unix)]
fn open_cache_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    if let Ok(meta) = f.metadata() {
        if meta.permissions().mode() & 0o777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(f)
}

#[cfg(not(unix))]
fn open_cache_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

fn load_cache(path: &Path) -> Option<CacheFile> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Map the fleet work-source vocabulary onto xtminer's (`proxy` | `stratum`).
/// "pool" is the service's spelling for an external stratum pool. Values with no
/// xtminer equivalent (e.g. a direct-node mode) are rejected loudly:
/// silently guessing a work source would send shares to the wrong endpoint.
fn map_work_source(s: &str) -> Option<&'static str> {
    match s {
        "proxy" => Some("proxy"),
        "pool" | "stratum" => Some("stratum"),
        other => {
            tracing::warn!("CentCom work_source '{other}' has no xtminer equivalent; ignored");
            None
        }
    }
}

/// Merge a managed document into the miner's config. Managed fields win over
/// local values; absent fields are left untouched. Pure function of (config,
/// doc) so it is unit-testable without any network.
pub fn apply_managed(cfg: &mut Config, doc: &cc::ManagedConfig) {
    // ── Pool chain ────────────────────────────────────────────────────────
    if let Some(url) = &doc.pool_url {
        if cfg.pools.is_empty() {
            cfg.pools.push(PoolEntry::default());
        }
        cfg.pools[0].url = url.clone();
    }
    // Managed failover list REPLACES the local tail of the chain: when the
    // fleet defines failovers, they are authoritative. New entries inherit
    // the managed work source + wallet (or stratum defaults).
    if !doc.failover_urls.is_empty() {
        let ws = doc
            .work_source
            .as_deref()
            .and_then(map_work_source)
            .unwrap_or("stratum");
        let wallet = doc.wallet_address.clone().unwrap_or_default();
        cfg.pools.truncate(1);
        for url in &doc.failover_urls {
            cfg.pools.push(PoolEntry {
                url: url.clone(),
                work_source: ws.to_string(),
                wallet_address: wallet.clone(),
                ..Default::default()
            });
        }
    }
    if let Some(ws) = doc.work_source.as_deref().and_then(map_work_source) {
        if !cfg.pools.is_empty() {
            cfg.pools[0].work_source = ws.to_string();
        }
    }
    if let Some(w) = &doc.worker_id {
        if !cfg.pools.is_empty() {
            cfg.pools[0].worker_id = w.clone();
        }
    }
    if let Some(pw) = &doc.pool_password {
        if !cfg.pools.is_empty() {
            cfg.pools[0].password = pw.clone();
        }
    }
    if let Some(w) = &doc.wallet_address {
        if !cfg.pools.is_empty() {
            cfg.pools[0].wallet_address = w.clone();
        }
    }

    // ── Reporting / display (live tier) ───────────────────────────────────
    if let Some(secs) = doc.hashrate_report_secs {
        cfg.display.hashrate_report_secs = secs;
    }
    if let Some(windows) = &doc.hashrate_windows {
        cfg.display.hashrate_windows = windows.clone();
    }

    // ── Logging (live tier) ───────────────────────────────────────────────
    if let Some(level) = &doc.log_level {
        cfg.logging.level = level.clone();
    }

    // ── Miner HTTP API (restart-required tier: the reload pipeline says so)
    if let Some(b) = doc.api_enabled {
        cfg.api.enabled = b;
    }
    if let Some(port) = doc.api_port {
        cfg.api.port = port;
    }
    if let Some(token) = &doc.api_token {
        cfg.api.token = token.clone();
    }

    // ── Report cadence (the one deprecated email_* key with a local effect;
    //    delivery and its transport settings are CentCom's) ────────────────
    if let Some(secs) = doc.email_report_interval_secs {
        cfg.notifications.report_interval_secs = secs;
    }

    // Intentionally ignored by xtminer (schema v1 is the fleet union):
    // coinbase_extra, mining_miner_id, ntrims, hashrate_only, node_url,
    // node_network (xtminer mines via proxy/stratum, so no [node] section).
}

/// Startup fetch + merge. Called from main AFTER the local config is loaded
/// and BEFORE CLI overrides are applied, so a flag still outranks the
/// managed document for the whole run (same precedence as on every reload).
/// Returns `updated_at` of the applied document (0 = nothing applied), which
/// seeds the poller's change detection.
pub fn startup(config: &mut Config, cc_cfg: &CentComConfig, cache_path: PathBuf) -> u64 {
    let client = cc::Client::new(&cc_cfg.address, &cc_cfg.miner_id, &cc_cfg.token);
    match client.fetch_config() {
        Ok(doc) => {
            save_cache(&cache_path, doc.updated_at, &doc.config);
            apply_managed(config, &doc.config);
            // Console mirror: the tracing subscriber is file-only
            // (logs/miner.log), so the line above never reaches a terminal
            // without this eprintln!.
            eprintln!(
                "CentCom: applied managed config for '{}' (updated_at={})",
                cc_cfg.miner_id, doc.updated_at
            );
            tracing::info!(
                "CentCom: applied managed config for '{}' (updated_at={})",
                cc_cfg.miner_id,
                doc.updated_at
            );
            doc.updated_at
        }
        Err(e) => match load_cache(&cache_path) {
            Some(cached) => {
                apply_managed(config, &cached.config);
                eprintln!(
                    "CentCom: unreachable ({e}); using cached config from {}",
                    cache_path.display()
                );
                tracing::warn!(
                    "CentCom: unreachable ({e}); using cached config from {}",
                    cache_path.display()
                );
                cached.updated_at
            }
            None => {
                eprintln!(
                    "CentCom: unreachable ({e}) and no local cache at {}; continuing with local config",
                    cache_path.display()
                );
                tracing::warn!(
                    "CentCom: unreachable ({e}) and no local cache at {}; continuing with local config",
                    cache_path.display()
                );
                0
            }
        },
    }
}

/// Sleep in 1s slices so shutdown is honored promptly.
fn sleep_interruptible(d: Duration, shutdown: &AtomicBool) {
    let end = Instant::now() + d;
    while !shutdown.load(Ordering::Relaxed) && Instant::now() < end {
        std::thread::sleep(
            Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
        );
    }
}

/// Periodic re-poll with hot-apply. Runs until `shutdown` is set.
#[allow(clippy::too_many_arguments)] // thread spawner: each arg is a distinct ownership handoff
pub fn spawn_poller(
    cc_cfg: CentComConfig,
    config_path: Option<String>,
    shared: crate::config_watch::SharedConfig,
    pools: Arc<crate::pool_failover::PoolManager>,
    overrides: crate::config_watch::CliOverrides,
    apply_log_level: Option<crate::config_watch::LogLevelApplier>,
    cache_path: PathBuf,
    mut last_updated_at: u64,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let client = cc::Client::new(&cc_cfg.address, &cc_cfg.miner_id, &cc_cfg.token);
    let interval = Duration::from_secs(cc_cfg.poll_secs.max(10));
    tracing::info!(
        "CentCom: polling {} every {}s for miner '{}'",
        cc_cfg.address,
        interval.as_secs(),
        cc_cfg.miner_id
    );
    std::thread::spawn(move || {
        let mut had_error = false;
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            sleep_interruptible(interval, &shutdown);
            match client.fetch_config() {
                Ok(doc) => {
                    if doc.updated_at == last_updated_at {
                        continue; // unchanged document; nothing to apply
                    }
                    if had_error {
                        tracing::info!("CentCom reachable again");
                        had_error = false;
                    }
                    // Fresh file load is the base for UNMANAGED fields: operator
                    // edits to config.toml survive a managed update. A broken
                    // local file must not block applying the fleet document, so fall back
                    // to defaults in that case (loudly).
                    let mut merged = match &config_path {
                        Some(p) => match Config::load(p) {
                            crate::config::ConfigLoad::Loaded(c) => c,
                            crate::config::ConfigLoad::NotFound => Config::default(),
                            crate::config::ConfigLoad::Error(e) => {
                                tracing::warn!(
                                    "CentCom: local config unreadable ({e}); merging over defaults"
                                );
                                Config::default()
                            }
                        },
                        None => Config::default(),
                    };
                    apply_managed(&mut merged, &doc.config);
                    if let Err(e) = merged.validate_pools() {
                        tracing::error!(
                            "CentCom: managed document produced an invalid pool list ({e}); keeping current config"
                        );
                        continue; // don't advance last_updated_at: retry next tick
                    }
                    crate::config_watch::apply_external(
                        &shared,
                        pools.clone(),
                        &overrides,
                        apply_log_level.clone(),
                        merged,
                    );
                    save_cache(&cache_path, doc.updated_at, &doc.config);
                    last_updated_at = doc.updated_at;
                }
                Err(e) => {
                    if !had_error {
                        tracing::warn!("CentCom unreachable ({e}); continuing on current config");
                        had_error = true;
                    } else {
                        tracing::debug!("CentCom still unreachable: {e}");
                    }
                }
            }
        }
    })
}

/// Heartbeat thread. Samples the shared hash counter every 5s and posts a
/// fleet-status report (version, uptime, aggregate MH/s over an honest 60 s
/// window, omitted while that window is still warming up) every
/// `heartbeat_secs`. Runs until `shutdown` is set.
pub fn spawn_heartbeat(
    cc_cfg: CentComConfig,
    started_at: Instant,
    hash_counter: crate::mining::HashCounter,
    pools: Arc<crate::pool_failover::PoolManager>,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let client = cc::Client::new(&cc_cfg.address, &cc_cfg.miner_id, &cc_cfg.token);
    let interval = Duration::from_secs(cc_cfg.heartbeat_secs.max(10));
    tracing::info!(
        "CentCom: heartbeats to {} every {}s",
        cc_cfg.address,
        interval.as_secs()
    );
    std::thread::spawn(move || {
        let mut samples: VecDeque<(Instant, u64)> = VecDeque::new();
        let mut last_post = Instant::now() - interval; // post on the first tick with data
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            sleep_interruptible(Duration::from_secs(5), &shutdown);
            samples.push_back((Instant::now(), hash_counter.total()));
            crate::rate::prune_samples(&mut samples, Instant::now(), 5, 60);
            if last_post.elapsed() < interval {
                continue;
            }
            let now = Instant::now();
            // A 60 s window over this thread's own samples. The API sampler only runs
            // when the API is enabled, so the heartbeat keeps its own ring but shares
            // the rate math. None while the window hasn't elapsed once, posted as an
            // omitted field rather than a misleading 0.0.
            //
            let hashrate_mhs =
                crate::rate::window_rate(&samples, started_at, now, hash_counter.total(), 60)
                    .map(|hps| hps / 1e6);
            let hb = cc::Heartbeat {
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_secs: started_at.elapsed().as_secs(),
                hashrate: hashrate_mhs,
                rate_unit: "MH/s".into(),
                devices: vec![],
                // "kind url" of the pool the miner is currently on, for
                // honest fleet reporting: None until a login succeeds.
                active_endpoint: pools
                    .active_pool()
                    .map(|p| format!("{} {}", p.work_source(), p.url())),
            };
            match client.post_heartbeat(&hb) {
                Ok(()) => {}
                Err(e) => tracing::debug!("CentCom heartbeat failed (will retry): {e}"),
            }
            last_post = now;
        }
    })
}

/// Event-poster thread. Every `interval` seconds, takes all pending events
/// from the CentCom-dedicated queue and posts them to CentCom via
/// POST /v1/miners/{id}/events.
///
/// The queue is separate from the API-visible event ring: the dispatcher
/// pushes every event into both, so posting (success or failure) never
/// drains what `GET /1/events` serves to GUIs. Snapshot-and-retry:
/// drained events are held in a local pending buffer, so a failed post keeps
/// them for the NEXT tick; that buffer (not the ring) is what makes events
/// survive a CentCom outage. The buffer is capped: past `MAX_PENDING_EVENTS`
/// the oldest events are dropped (a flooded queue during a long outage must
/// not grow unboundedly; fresh events are worth more than stale ones).
pub fn spawn_event_poster(
    cc_cfg: CentComConfig,
    events: Arc<Mutex<VecDeque<nexus::notify::Event>>>,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    const MAX_PENDING_EVENTS: usize = 10_000;
    let client = cc::Client::new(&cc_cfg.address, &cc_cfg.miner_id, &cc_cfg.token);
    // Post events at the same cadence as heartbeats (default 30s).
    let interval = Duration::from_secs(cc_cfg.heartbeat_secs.max(10));
    tracing::info!(
        "CentCom: event poster to {} every {}s for miner '{}'",
        cc_cfg.address,
        interval.as_secs(),
        cc_cfg.miner_id
    );
    std::thread::spawn(move || {
        let mut pending: Vec<nexus::notify::Event> = Vec::new();
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            sleep_interruptible(interval, &shutdown);
            // Drain the poster's own queue, not the API-visible ring.
            pending.extend(events.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
            if pending.is_empty() {
                continue;
            }
            if pending.len() > MAX_PENDING_EVENTS {
                let dropped = pending.len() - MAX_PENDING_EVENTS;
                pending.drain(..dropped);
                tracing::debug!("CentCom: pending-event buffer overflow, dropped {dropped} oldest");
            }
            match client.post_events(&pending) {
                Ok(()) => {
                    tracing::debug!(
                        "CentCom: posted {} events for '{}'",
                        pending.len(),
                        cc_cfg.miner_id
                    );
                    pending.clear();
                }
                Err(e) => tracing::debug!(
                    "CentCom event post failed ({} event(s) kept for retry): {e}",
                    pending.len()
                ),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> Config {
        let mut c = Config::default();
        // A stratum primary so the mapping is observable.
        c.pools[0].url = "stratum+tcp://local:32765".to_string();
        c.pools[0].work_source = "stratum".to_string();
        c.pools[0].wallet_address = "tari:testlocal".to_string();
        c
    }

    #[test]
    fn managed_fields_win_over_local() {
        let mut cfg = base_config();
        let doc = cc::ManagedConfig {
            pool_url: Some("stratum+tcp://fleet-pool:32765".into()),
            worker_id: Some("rig-a".into()),
            wallet_address: Some("tari:testwallet".into()),
            hashrate_report_secs: Some(42),
            log_level: Some("debug".into()),
            api_enabled: Some(true),
            email_report_interval_secs: Some(90),
            ..Default::default()
        };
        apply_managed(&mut cfg, &doc);
        assert_eq!(cfg.pools[0].url, "stratum+tcp://fleet-pool:32765");
        assert_eq!(cfg.pools[0].worker_id, "rig-a");
        assert_eq!(cfg.pools[0].wallet_address, "tari:testwallet");
        assert_eq!(cfg.display.hashrate_report_secs, 42);
        assert_eq!(cfg.logging.level, "debug");
        assert!(cfg.api.enabled);
        assert_eq!(cfg.notifications.report_interval_secs, 90);
    }

    #[test]
    fn absent_fields_are_untouched() {
        let mut cfg = base_config();
        apply_managed(&mut cfg, &cc::ManagedConfig::default());
        // Nothing managed → nothing changed.
        assert_eq!(cfg.pools[0].url, "stratum+tcp://local:32765");
        assert_eq!(cfg.display.hashrate_report_secs, 10);
    }

    #[test]
    fn failover_list_replaces_chain_tail() {
        let mut cfg = base_config();
        // A local standby entry that the fleet list must displace.
        cfg.pools.push(PoolEntry {
            url: "stratum+tcp://local-standby:32765".to_string(),
            ..Default::default()
        });
        let doc = cc::ManagedConfig {
            pool_url: Some("stratum+tcp://primary:32765".into()),
            failover_urls: vec![
                "stratum+tcp://fo1:32765".into(),
                "stratum+tcp://fo2:32765".into(),
            ],
            wallet_address: Some("tari:testwallet".into()),
            ..Default::default()
        };
        apply_managed(&mut cfg, &doc);
        assert_eq!(cfg.pools.len(), 3);
        assert_eq!(cfg.pools[0].url, "stratum+tcp://primary:32765");
        assert_eq!(cfg.pools[1].url, "stratum+tcp://fo1:32765");
        assert_eq!(cfg.pools[2].url, "stratum+tcp://fo2:32765");
        // New entries inherit the managed wallet + stratum work source.
        assert_eq!(cfg.pools[1].wallet_address, "tari:testwallet");
        assert_eq!(cfg.pools[1].work_source, "stratum");
    }

    #[test]
    fn fleet_work_source_vocabulary_maps() {
        let mut cfg = base_config();
        // CC's "pool" spelling → xtminer stratum.
        apply_managed(
            &mut cfg,
            &cc::ManagedConfig {
                work_source: Some("pool".into()),
                ..Default::default()
            },
        );
        assert_eq!(cfg.pools[0].work_source, "stratum");
        // Proxy stays proxy.
        apply_managed(
            &mut cfg,
            &cc::ManagedConfig {
                work_source: Some("proxy".into()),
                ..Default::default()
            },
        );
        assert_eq!(cfg.pools[0].work_source, "proxy");
    }

    #[test]
    fn unknown_work_source_is_rejected_not_guessed() {
        let mut cfg = base_config();
        apply_managed(
            &mut cfg,
            &cc::ManagedConfig {
                work_source: Some("node".into()), // edgecase-only concept
                ..Default::default()
            },
        );
        assert_eq!(cfg.pools[0].work_source, "stratum"); // unchanged
    }

    #[test]
    fn cache_round_trips() {
        let dir = std::env::temp_dir().join(format!("xtminer-cc-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CACHE_FILE_NAME);
        let doc = cc::ManagedConfig {
            ntrims: Some(60),
            ..Default::default()
        };
        save_cache(&path, 1234, &doc);
        let loaded = load_cache(&path).unwrap();
        assert_eq!(loaded.updated_at, 1234);
        assert_eq!(loaded.config.ntrims, Some(60));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn cache_file_is_owner_only_even_when_preexisting_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("xtminer-cc-cache-perms-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Simulate a cache an older version wrote at umask 022.
        let path = dir.join(CACHE_FILE_NAME);
        std::fs::write(&path, b"stale").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let doc = cc::ManagedConfig {
            ntrims: Some(60),
            ..Default::default()
        };
        save_cache(&path, 1234, &doc);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Fresh-file path: a brand-new cache must come out owner-only too.
        let fresh = dir.join("fresh.json");
        save_cache(&fresh, 1234, &doc);
        assert_eq!(
            std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
