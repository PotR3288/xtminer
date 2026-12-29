// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Multi-pool failover across the whole `[[pool]]` chain: proxy and stratum
//! in one ordered list.
//!
//! The machinery (thresholds, cooldowns, verified-pool revert, live list
//! edits, the selection watcher) lives in [`nexus::work_source`]. This
//! module is xtminer's adapter: it implements
//! [`WorkSourceEntry`] for the config's [`PoolEntry`] and re-exports the
//! manager under the names the rest of the miner already uses.
//!
//! Two xtminer-specific identity rules preserved exactly (see the tests):
//!
//! - The selection watcher compares [`pool_identity`] (URL and the login
//!   keys, deliberately not `work_source`): switching a pool's work-source
//!   type re-connects through the driver dispatch anyway, while the login
//!   keys are what a re-login must pick up.
//! - Verified-status carryover across a config reload compares everything
//!   except `enabled`, including `work_source` and `algorithm` (but not
//!   `nonce_width`: it is auto-detected per connection, and older configs
//!   that carry the key have it ignored). An edit to any key in the set
//!   makes the entry's behavior unproven; it must re-earn its verified spot.
//!
//! The manager is protocol-agnostic: it only knows entries, indices, and
//! success/failure reports. Building a connection (HTTP client or stratum
//! socket) from a `Selection` is the driver's job, which is what lets one
//! chain mix work sources.

use crate::config::PoolEntry;
use nexus::work_source::{WorkSource, WorkSourceEntry};

// The manager type alias below needs nexus's generic under xtminer's name;
// doc-links for its tuning constants point at `nexus::work_source` directly.
pub use nexus::work_source::PoolManager as GenericPoolManager;

/// The failover manager over xtminer's `[[pool]]` chain.
pub type PoolManager = GenericPoolManager<PoolEntry>;

/// A pool identity: URL plus every login-relevant field. The selection
/// watcher compares this (not just the URL), so editing the wallet, worker
/// or password of the pool the miner is connected to counts as a selection
/// change: the in-flight job window aborts, the connection re-logs in with
/// the new credentials, and an edited pool has to re-earn its verified
/// status instead of silently mining with stale login keys. `work_source` is
/// deliberately excluded: a type switch (proxy↔stratum) re-dispatches
/// through the drivers regardless, while the login keys are what a re-login
/// must pick up.
pub fn pool_identity(p: &PoolEntry) -> String {
    format!(
        "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
        p.url, p.wallet_address, p.worker_id, p.worker_separator, p.password
    )
}

impl WorkSourceEntry for PoolEntry {
    fn url(&self) -> &str {
        &self.url
    }

    fn work_source(&self) -> WorkSource {
        // Validated at config load to "proxy"|"stratum"; the fallback only
        // guards the manager's log lines (the manager never dispatches on the
        // kind; drivers match on the config string).
        WorkSource::parse(&self.work_source, WorkSource::Proxy).unwrap_or(WorkSource::Stratum)
    }

    fn identity(&self) -> String {
        pool_identity(self)
    }

    /// Full fingerprint modulo `enabled`: the hot-reload carryover key.
    /// Deliberately includes work_source and algorithm: any edit there
    /// changes what the entry mines, so its verified status must not carry
    /// over. (Stratum nonce width is auto-detected per connection, so it is
    /// not part of the key.)
    fn reload_key(&self) -> String {
        format!(
            "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
            self.url,
            self.wallet_address,
            self.work_source,
            self.algorithm,
            self.worker_id,
            self.worker_separator,
            self.password,
            self.donation_percent
        )
    }

    fn enabled(&self) -> bool {
        self.enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str, ws: &str, wallet: &str) -> PoolEntry {
        PoolEntry {
            url: url.to_string(),
            wallet_address: wallet.to_string(),
            work_source: ws.to_string(),
            ..PoolEntry::default()
        }
    }

    #[test]
    fn pool_identity_matches_trait_identity() {
        let p = entry("http://a:18086", "proxy", "WALLET.xtr");
        assert_eq!(pool_identity(&p), p.identity());
        // The watcher's five identity fields, in the order xtminer configures them.
        assert_eq!(
            pool_identity(&p),
            format!(
                "{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}",
                p.url, p.wallet_address, p.worker_id, p.worker_separator, p.password
            )
        );
    }

    #[test]
    fn identity_excludes_work_source() {
        // A type switch on the same endpoint with the same login keys is not a
        // selection change for the watcher: the driver re-dispatch covers it and
        // no re-login is required.
        let proxy = entry("http://a:18086", "proxy", "WALLET");
        let stratum = entry("http://a:18086", "stratum", "WALLET");
        assert_eq!(proxy.identity(), stratum.identity());
        // Login-key edits are a selection change.
        let renamed = entry("http://a:18086", "proxy", "WALLET2");
        assert_ne!(proxy.identity(), renamed.identity());
    }

    #[test]
    fn reload_key_covers_everything_except_enabled() {
        let a = entry("http://a:18086", "proxy", "WALLET");
        let mut off = a.clone();
        off.enabled = false;
        assert_eq!(a.reload_key(), off.reload_key()); // standby surgery
        let ws_switch = entry("http://a:18086", "stratum", "WALLET");
        assert_ne!(a.reload_key(), ws_switch.reload_key()); // behavior change
        let algo = PoolEntry {
            algorithm: "rx/0".to_string(),
            ..entry("http://a:18086", "proxy", "WALLET")
        };
        assert_ne!(a.reload_key(), algo.reload_key()); // algorithm change
    }

    #[test]
    fn end_to_end_failover_with_real_pool_entry() {
        // Integration: the generic machinery over xtminer's actual config
        // type: mixed work sources, threshold failover, live edit.
        let pm = PoolManager::new(vec![
            entry("http://a:18086", "proxy", "W"),
            entry("xtm-rx-eu:7038", "stratum", "W"),
        ]);
        assert_eq!(pm.report_failure(0), Some(0));
        assert_eq!(pm.report_failure(0), Some(0));
        assert_eq!(pm.report_failure(0), Some(1)); // threshold trips → stratum
        let sel = pm.select().expect("stratum entry selectable");
        assert_eq!(sel.index, 1);
        assert_eq!(sel.pool.work_source(), WorkSource::Stratum);
        assert!(sel.failed_over);
        assert_eq!(sel.pool.url(), "xtm-rx-eu:7038");

        // Live edit: disabling the stratum entry leaves only the proxy, and the
        // watcher's selection logic still applies.
        let mut pools = vec![
            entry("http://a:18086", "proxy", "W"),
            entry("xtm-rx-eu:7038", "stratum", "W"),
        ];
        pools[1].enabled = false;
        pm.replace(pools);
        assert_eq!(pm.candidate_count(), 1);
    }

    #[test]
    fn selection_watcher_fires_on_login_key_edit() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let pm = Arc::new(PoolManager::new(vec![entry(
            "http://a:18086",
            "proxy",
            "W",
        )]));
        let identity = Arc::new(Mutex::new(Some(pool_identity(&entry(
            "http://a:18086",
            "proxy",
            "W",
        )))));
        let changed = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let Some(handle) = PoolManager::spawn_selection_watcher(
            pm.clone(),
            identity.clone(),
            changed.clone(),
            shutdown.clone(),
        ) else {
            panic!("selection watcher failed to spawn in test");
        };
        // Edit the wallet immediately; the watcher compares identity per tick,
        // so no settle time is needed. Poll to a deadline: fast on a healthy
        // box, bounded on a loaded one.
        *identity.lock().unwrap() = Some(pool_identity(&entry("http://a:18086", "proxy", "W2")));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !changed.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("watcher thread joins cleanly");
        assert!(
            changed.load(Ordering::SeqCst),
            "watcher must fire on a wallet edit"
        );
    }
}
