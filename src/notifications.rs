// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Channel-agnostic mining-event notifications.
//!
//! The [`Event`] enum describes *what happened*. Every event lands in the
//! unified-vocabulary event ring ([`Dispatcher::event_log`], served by the
//! API's `GET /1/events`). That ring is the event feed a fleet service can
//! consume for email delivery; xtminer itself runs no local transport. The
//! [`Dispatcher`] additionally fans an event out to every enabled local
//! *channel* via the shared [`Channel`] trait (re-exported from nexus):
//! zero channels today, but Telegram, Signal and the like can slot in behind
//! same trait without touching any mining code: implement [`Channel`],
//! add a config struct + one arm in [`Dispatcher::build`].

pub mod channels {
    //! No local channel modules today. Delivery is the service's job: the miner
    //! reports unified events and leaves delivery alone. New
    //! carriers (Telegram, Signal, …) would live here as modules
    //! implementing the `Channel` trait from nexus.
}

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tracing::debug;
/// A mining event worth notifying about. Channel-agnostic, so carriers
/// (email, Telegram, …) render it into their own message format.
#[derive(Debug, Clone)]
pub enum Event {
    /// A block was found and submitted to the proxy (or a share to a pool).
    SolutionFound {
        nonce: u64,
        blob_hex_len: usize,
        status: String,
        /// Template height this work targeted. `None` when the source never
        /// reports one; stratum pools' job payloads carry no height field,
        /// so pool shares are notified without a height rather than as 0.
        height: Option<u64>,
    },
    /// Hashrate dropped below the configured fraction of the EMA baseline.
    HashrateDrop {
        current_rate: f64,
        ema_baseline: f64,
        drop_percent: f64,
    },
    /// Connection to the xmrig proxy was lost or failed (get_block_template).
    ProxyConnectionLost { error: String },
    /// Lightweight height poll (/getheight) failed: proxy unreachable.
    /// Triggers immediately and halts mining until recovery or failover.
    ProxyHeightPollFailed { error: String },
    /// Proxy connection has been restored after a failure.
    ProxyConnectionRestored,
    /// Periodic detailed report with hashrate and blocks found summary.
    PeriodicReport {
        /// (rate H/s, window_secs, label) triples, one per configured report
        /// window. The seconds are carried verbatim from the config: re-parsing
        /// labels loses `h`/`d` windows.
        windows: Vec<(f64, u64, String)>,
        ema_rate: f64,
        total_hashes: u64,
        blocks_found: u64,
        uptime_secs: u64,
    },
    /// Miner has started: VMs created and mining loop launched.
    MiningStarted {
        proxy_url: String,
        wallet_address: String,
        max_vms: usize,
        num_nodes: usize,
    },
    /// Miner has stopped after a session (Ctrl+C / signal).
    MinerStopped {
        total_hashes: u64,
        blocks_found: u64,
    },
    /// The chain tip has not advanced for longer than the configured gap threshold.
    BlockGapDetected {
        block_height: u64,
        seconds_since_advance: u64,
        /// The proxy whose tip is stalled (the poller's active pool).
        proxy_url: String,
    },
    /// The miner switched into or out of a donation slot (boundary
    /// re-login swaps the login wallet).
    DonationSwitch {
        /// true = this session donates; false = back to the operator wallet.
        donating: bool,
        /// The wallet now in effect (donation address when donating,
        /// operator's payout wallet otherwise).
        wallet: String,
    },
}

impl Event {
    /// Short human-readable title for the event (used in message subjects
    /// and console summaries).
    pub fn subject(&self) -> &'static str {
        match self {
            Event::SolutionFound { status, .. } => {
                if status.contains("accepted") || status.contains("ok") {
                    "Block Accepted!"
                } else {
                    "Block Submitted"
                }
            }
            Event::HashrateDrop { .. } => "Hashrate Alert",
            Event::ProxyConnectionLost { .. } => "Proxy Connection Lost",
            Event::ProxyHeightPollFailed { .. } => "Proxy Height Poll Failed",
            Event::ProxyConnectionRestored => "Proxy Restored",
            Event::PeriodicReport { .. } => "Mining Report",
            Event::MiningStarted { .. } => "Miner Started",
            Event::MinerStopped { .. } => "Miner Stopped",
            Event::BlockGapDetected { .. } => "Chain Gap Detected",
            Event::DonationSwitch { .. } => "Donation Switch",
        }
    }

    /// Plain-text rendering of the event body, the channel-neutral default
    /// each carrier starts from (email wraps it in a Message; a chat channel
    /// could send it verbatim or reformat).
    pub fn body(&self, miner_id: &str) -> String {
        match self {
            Event::SolutionFound {
                nonce,
                blob_hex_len,
                status,
                height,
            } => {
                let height_line = match height {
                    Some(h) => format!("Height:   {}\n", h),
                    None => String::new(), // source reports no height (stratum pools)
                };
                format!(
                    "Block found and submitted!\n\n\
                     Miner ID: {}\n\
                     {}Nonce:    {}\n\
                     Blob len: {} bytes\n\
                     Status:   {}\n",
                    miner_id, height_line, nonce, blob_hex_len, status
                )
            }
            Event::HashrateDrop {
                current_rate,
                ema_baseline,
                drop_percent,
            } => format!(
                "Hashrate dropped below threshold of EMA baseline!\n\n\
                 Miner ID:           {}\n\
                 Current rate:       {:.2} H/s\n\
                 EMA baseline:       {:.2} H/s\n\
                 Drop from baseline: {:.1}%\n\n\
                 This may indicate hardware issues, thermal throttling, or proxy problems.\n",
                miner_id, current_rate, ema_baseline, drop_percent
            ),
            Event::ProxyConnectionLost { error } => format!(
                "Connection to xmrig proxy lost!\n\n\
                 Miner ID: {}\n\
                 Error:    {}\n\n\
                 Mining will continue with stale work until connection is restored.\n",
                miner_id, error
            ),
            Event::ProxyHeightPollFailed { error } => format!(
                "Lightweight height poll (/getheight) failed - proxy unreachable!\n\n\
                 Miner ID: {}\n\
                 Error:    {}\n\n\
                 Mining has been halted. The miner will not attempt new jobs until the proxy connection is restored or failover to an alternative proxy/pool occurs.",
                miner_id, error
            ),
            Event::ProxyConnectionRestored => format!(
                "Proxy connection restored!\n\n\
                 Miner ID: {}\n\n\
                 Connection to xmrig proxy has been re-established. Mining will resume normally.",
                miner_id
            ),
            Event::PeriodicReport {
                windows,
                ema_rate,
                total_hashes,
                blocks_found,
                uptime_secs,
            } => {
                let hours = uptime_secs / 3600;
                let mins = (uptime_secs % 3600) / 60;

                let mut windows_str = String::new();
                for (rate, _secs, label) in windows {
                    use std::fmt::Write;
                    writeln!(&mut windows_str, "  {:>8} H/s ({})", rate, label).ok();
                }

                format!(
                    "Periodic mining report\n\n\
                     Miner ID:          {}\n\
                     Uptime:            {}h {}m\n\
                     Total hashes:      {}\n\
                     Blocks found:      {}\n\
                     EMA hashrate:      {:.2} H/s\n\n\
                     Windowed hashrates:\n{}\n",
                    miner_id, hours, mins, total_hashes, blocks_found, ema_rate, windows_str
                )
            }
            Event::MiningStarted {
                proxy_url,
                wallet_address,
                max_vms,
                num_nodes,
            } => format!(
                "Miner started!\n\n\
                 Miner ID:         {}\n\
                 Proxy URL:        {}\n\
                 Wallet Address:   {}\n\
                 RandomX VMs:      {}\n\
                 NUMA Nodes:       {}\n",
                miner_id, proxy_url, wallet_address, max_vms, num_nodes
            ),
            Event::MinerStopped {
                total_hashes,
                blocks_found,
            } => format!(
                "Miner stopped.\n\n\
                 Miner ID:         {}\n\
                 Total hashes:     {}\n\
                 Blocks found:     {}",
                miner_id, total_hashes, blocks_found
            ),
            Event::BlockGapDetected {
                block_height,
                seconds_since_advance,
                proxy_url,
            } => {
                let mins = seconds_since_advance / 60;
                let secs = seconds_since_advance % 60;
                format!(
                    "Chain tip has not advanced for {}m{}s!\n\n\
                     Miner ID:         {}\n\
                     Proxy URL:        {}\n\
                     Block height:     {}\n\
                     Time since last advance: {}m{}s\n\n\
                     The chain may be stalled or the proxy connection is stale.\n",
                    mins, secs, miner_id, proxy_url, block_height, mins, secs
                )
            },
            Event::DonationSwitch { donating, wallet } => {
                let state = if *donating {
                    "NOW DONATING"
                } else {
                    "donation ended"
                };
                format!(
                    "Donation state changed.\n\n\
                     Miner ID:         {}\n\
                     State:            {}\n\
                     Active wallet:    {}\n",
                    miner_id, state, wallet
                )
            }
        }
    }
}

/// The shared [`Channel`] trait and the channel-neutral event envelope are
/// shared nexus transport code. xtminer keeps
/// the `Event` vocabulary above and its rendering; channels adapt it into an
/// [`EmailEvent`].
pub use nexus::notify::{Channel, EmailEvent};

/// Map xtminer's internal event onto the unified machine-readable
/// vocabulary in nexus ([`nexus::notify::Event`]). xtminer's half of the
/// shared vocabulary contract: every variant must map, units stay H/s
/// (never coerced to graphs/s), and "unknown" stays `None`, never 0.
impl From<&Event> for nexus::notify::Event {
    fn from(e: &Event) -> Self {
        use nexus::notify::{EventKind, Rate, RateUnit};
        let hps = |value: f64, window: Option<u64>| Rate {
            value,
            unit: RateUnit::HashesPerSecond,
            window_secs: window,
        };
        match e {
            Event::SolutionFound {
                nonce,
                blob_hex_len,
                status,
                height,
            } => {
                // Same acceptance rule as Event::subject() (substring match,
                // pool responses vary in phrasing).
                let accepted = status.contains("accepted") || status.contains("ok");
                Self::now(if accepted {
                    EventKind::SolutionAccepted
                } else {
                    EventKind::SolutionRejected
                })
                .with_nonce(*nonce)
                .with_height_opt(*height)
                .with_detail(format!("status: {status} (blob {blob_hex_len} bytes)"))
            }
            Event::HashrateDrop {
                current_rate,
                ema_baseline,
                drop_percent,
            } => Self::now(EventKind::HashrateDrop)
                .with_rate(hps(*current_rate, None))
                .with_rate(hps(*ema_baseline, None))
                .with_detail(format!("dropped {:.1}% from baseline", drop_percent)),
            Event::ProxyConnectionLost { error } => {
                Self::now(EventKind::WorkSourceLost).with_detail(error.clone())
            }
            Event::ProxyHeightPollFailed { error } => Self::now(EventKind::WorkSourceLost)
                .with_detail(format!("height poll failed: {error}")),
            Event::ProxyConnectionRestored => Self::now(EventKind::WorkSourceRestored),
            Event::PeriodicReport {
                windows, ema_rate, ..
            } => {
                let mut ev = Self::now(EventKind::PeriodicReport);
                // Window seconds are carried in the event, so there is no
                // label re-parsing, so h/d windows keep their window.
                for (rate, window_secs, _label) in windows {
                    ev = ev.with_rate(hps(*rate, Some(*window_secs)));
                }
                // EMA is instantaneous (no window).
                ev.with_rate(hps(*ema_rate, None))
            }
            Event::MiningStarted { proxy_url, .. } => {
                Self::now(EventKind::MiningStarted).with_work_source(proxy_url.clone())
            }
            Event::MinerStopped { .. } => Self::now(EventKind::MinerStopped),
            Event::BlockGapDetected {
                block_height,
                seconds_since_advance,
                proxy_url,
            } => Self::now(EventKind::BlockGapDetected)
                .with_height(*block_height)
                .with_detail(format!(
                    "no tip advance for {seconds_since_advance}s at {proxy_url}"
                )),
            Event::DonationSwitch { donating, wallet } => Self::now(EventKind::DonationSwitch)
                .with_detail(format!(
                    "{}; wallet {wallet}",
                    if *donating {
                        "donating"
                    } else {
                        "donation ended"
                    }
                )),
        }
    }
}

/// xtminer's dispatcher: the shared fan-out (nexus) plus the event-generation
/// policy that lives with xtminer's event stream, the proxy-outage dedup
/// marker. (The hashrate-drop threshold is not snapshotted here: the monitor
/// thread re-reads it from the live config every tick.)
pub struct Dispatcher {
    inner: nexus::notify::Dispatcher,
    /// Global proxy-outage episode flag, shared across channels so a single
    /// outage produces one notification per channel, not one per tick.
    proxy_lost_sent: Arc<AtomicBool>,
    /// Miner identity used in message bodies (miner_id or wallet fallback).
    miner_id: String,
    /// Unified-vocabulary event ring (nexus), shared with the API's
    /// GET /1/events surface. Every sent event lands here regardless of
    /// whether any channel is enabled.
    event_log: Arc<nexus::notify::EventLog>,
    /// Unix millis when the CURRENT pool connection was established; 0 = not
    /// connected. Stamped by both drivers on first success after startup or a
    /// confirmed loss. It feeds the API's `connection.uptime` with xmrig
    /// semantics ("time since the current connection"); a last-template stamp
    /// would reset every block and is never set on the stratum path.
    ///
    connected_since_ms: Arc<AtomicU64>,
    /// The poster's own event queue: every sent event is pushed here too, and
    /// the poster drains this instead of the API-visible ring, so posting
    /// (success or failure) never empties GET /1/events. Outage durability lives
    /// in the poster's pending buffer, not the ring.
    centcom_queue: Arc<Mutex<VecDeque<nexus::notify::Event>>>,
}

/// Render an [`Event`] into the channel-neutral [`EmailEvent`] envelope
/// (subject + body) that the shared transports carry.
pub fn email_event(event: &Event, miner_id: &str) -> EmailEvent {
    EmailEvent {
        subject: event.subject().to_string(),
        body: event.body(miner_id),
    }
}

impl Dispatcher {
    /// Build a dispatcher. No local channels are registered: event delivery
    /// (email, Telegram, …) lives in CentCom, which consumes the unified
    /// events these miners report. The type remains for the event ring and
    /// future channels.
    pub fn build(miner_id: String) -> Self {
        // Email is deliberately not a miner channel: the fleet's email
        // delivery lives in CentCom, which consumes the unified events
        // these miners report.
        // The dispatcher still exists for the event ring and future
        // channels (Telegram, Signal, … constructed here).
        let channels: Vec<Box<dyn Channel>> = Vec::new();

        // Future channels are constructed here, e.g.:
        //   if telegram.enabled { channels.push(Box::new(TelegramChannel::new(...))); }

        if channels.is_empty() {
            debug!("Notifications: no local channels (email delivery is CentCom's)");
        }

        Self {
            inner: nexus::notify::Dispatcher::new(miner_id.clone(), channels),
            proxy_lost_sent: Arc::new(AtomicBool::new(false)),
            miner_id,
            event_log: Arc::new(nexus::notify::EventLog::default()),
            connected_since_ms: Arc::new(AtomicU64::new(0)),
            centcom_queue: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// The unified-vocabulary event ring (shared with the API's GET /1/events).
    pub fn event_log(&self) -> Arc<nexus::notify::EventLog> {
        Arc::clone(&self.event_log)
    }

    /// Unix millis when the current pool connection was established (0 = not
    /// connected); see the field docs for the stamping/clearing contract.
    pub fn connected_since(&self) -> &Arc<AtomicU64> {
        &self.connected_since_ms
    }

    /// The poster's own event queue, drained by the poster.
    pub fn centcom_queue(&self) -> Arc<Mutex<VecDeque<nexus::notify::Event>>> {
        Arc::clone(&self.centcom_queue)
    }

    /// Send a notification for the given event to every enabled channel.
    /// Non-blocking: each channel does its own async or thread dispatch, and
    /// errors are logged, never propagated. The event also lands in the
    /// poster's own queue so the posting cadence is
    /// independent of the API-visible ring.
    pub fn send(&self, event: Event) {
        self.event_log.push(nexus::notify::Event::from(&event));
        self.centcom_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(nexus::notify::Event::from(&event));
        self.inner.send(&email_event(&event, &self.miner_id));
    }

    /// Send a notification for the given event to every enabled channel,
    /// BLOCKING until each channel has actually delivered (or timed out).
    /// Use for shutdown-time events (MinerStopped): the process may exit
    /// right after, and detached dispatch tasks would be killed by
    /// `process::exit` before the email leaves.
    pub fn send_blocking(&self, event: Event) {
        self.event_log.push(nexus::notify::Event::from(&event));
        self.centcom_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(nexus::notify::Event::from(&event));
        self.inner
            .send_blocking(&email_event(&event, &self.miner_id));
    }

    /// Signal that a proxy connection loss has been reported (dedup marker).
    pub fn mark_proxy_lost_sent(&self) {
        self.proxy_lost_sent.store(true, Ordering::Relaxed);
    }

    /// Reset the proxy-lost marker when connection is restored.
    pub fn mark_proxy_restored(&self) {
        self.proxy_lost_sent.store(false, Ordering::Relaxed);
    }

    /// Whether a proxy-lost notification has already gone out this episode.
    pub fn is_proxy_lost_sent(&self) -> bool {
        self.proxy_lost_sent.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dispatcher with zero channels, as in production (delivery is the
    /// service's job); the unified ring still fills.
    fn silent_dispatcher() -> Dispatcher {
        Dispatcher::build("id".to_string())
    }

    #[test]
    fn maps_solution_found_by_status_word() {
        let accepted = nexus::notify::Event::from(&Event::SolutionFound {
            nonce: 7,
            blob_hex_len: 76,
            status: "block accepted".to_string(),
            height: Some(940635),
        });
        assert_eq!(accepted.kind, nexus::notify::EventKind::SolutionAccepted);
        assert_eq!(accepted.nonce, Some(7));
        assert_eq!(accepted.height, Some(940635));

        // Same acceptance rule as Event::subject(); "ok" counts too.
        let ok = nexus::notify::Event::from(&Event::SolutionFound {
            nonce: 1,
            blob_hex_len: 76,
            status: "ok".to_string(),
            height: None,
        });
        assert_eq!(ok.kind, nexus::notify::EventKind::SolutionAccepted);
        // Height absent (stratum shares) stays None, never 0.
        assert_eq!(ok.height, None);

        let rejected = nexus::notify::Event::from(&Event::SolutionFound {
            nonce: 2,
            blob_hex_len: 76,
            status: "rejected: low difficulty".to_string(),
            height: None,
        });
        assert_eq!(rejected.kind, nexus::notify::EventKind::SolutionRejected);
        assert!(rejected.detail.as_deref().unwrap().contains("rejected"));
    }

    #[test]
    fn maps_rates_with_hashrate_unit_and_windows() {
        let ev = nexus::notify::Event::from(&Event::PeriodicReport {
            windows: vec![
                (1234.5, 30, "30s".to_string()),
                (1100.0, 300, "5m".to_string()),
            ],
            ema_rate: 1200.0,
            total_hashes: 9,
            blocks_found: 1,
            uptime_secs: 60,
        });
        assert_eq!(ev.kind, nexus::notify::EventKind::PeriodicReport);
        assert_eq!(ev.rates.len(), 3);
        assert!(ev
            .rates
            .iter()
            .all(|r| r.unit == nexus::notify::RateUnit::HashesPerSecond));
        // Window labels parsed back to seconds.
        assert_eq!(ev.rates[0].window_secs, Some(30));
        assert_eq!(ev.rates[1].window_secs, Some(300));
        // EMA is instantaneous: no window.
        assert_eq!(ev.rates[2].window_secs, None);

        // HashrateDrop carries the two rates + detail.
        let drop = nexus::notify::Event::from(&Event::HashrateDrop {
            current_rate: 500.0,
            ema_baseline: 1000.0,
            drop_percent: 50.0,
        });
        assert_eq!(drop.kind, nexus::notify::EventKind::HashrateDrop);
        assert_eq!(drop.rates.len(), 2);
        assert_eq!(drop.rates[0].value, 500.0);
        assert_eq!(drop.rates[1].value, 1000.0);
    }

    #[test]
    fn maps_connection_and_lifecycle_events() {
        let lost = nexus::notify::Event::from(&Event::ProxyConnectionLost {
            error: "timeout".to_string(),
        });
        assert_eq!(lost.kind, nexus::notify::EventKind::WorkSourceLost);
        assert_eq!(lost.detail.as_deref(), Some("timeout"));

        let poll = nexus::notify::Event::from(&Event::ProxyHeightPollFailed {
            error: "connect refused".to_string(),
        });
        assert_eq!(poll.kind, nexus::notify::EventKind::WorkSourceLost);
        assert!(poll
            .detail
            .as_deref()
            .unwrap()
            .starts_with("height poll failed"));

        let restored = nexus::notify::Event::from(&Event::ProxyConnectionRestored);
        assert_eq!(restored.kind, nexus::notify::EventKind::WorkSourceRestored);

        let started = nexus::notify::Event::from(&Event::MiningStarted {
            proxy_url: "http://127.0.0.1:18081".to_string(),
            wallet_address: "w".to_string(),
            max_vms: 8,
            num_nodes: 1,
        });
        assert_eq!(started.kind, nexus::notify::EventKind::MiningStarted);
        assert_eq!(
            started.work_source.as_deref(),
            Some("http://127.0.0.1:18081")
        );

        let stopped = nexus::notify::Event::from(&Event::MinerStopped {
            total_hashes: 10,
            blocks_found: 2,
        });
        assert_eq!(stopped.kind, nexus::notify::EventKind::MinerStopped);

        let donation_on = nexus::notify::Event::from(&Event::DonationSwitch {
            donating: true,
            wallet: "WALLET".to_string(),
        });
        assert_eq!(donation_on.kind, nexus::notify::EventKind::DonationSwitch);
        let donation_off = nexus::notify::Event::from(&Event::DonationSwitch {
            donating: false,
            wallet: "WALLET".to_string(),
        });
        assert_eq!(donation_off.kind, nexus::notify::EventKind::DonationSwitch);
        let gap = nexus::notify::Event::from(&Event::BlockGapDetected {
            block_height: 940000,
            seconds_since_advance: 600,
            proxy_url: "http://127.0.0.1:18081".to_string(),
        });
        assert_eq!(gap.kind, nexus::notify::EventKind::BlockGapDetected);
        assert_eq!(gap.height, Some(940000));
        assert!(gap.detail.as_deref().unwrap().contains("600"));
    }

    #[test]
    fn dispatcher_send_records_every_event_in_the_unified_ring() {
        let d = silent_dispatcher();
        d.send(Event::MiningStarted {
            proxy_url: "http://127.0.0.1:18081".to_string(),
            wallet_address: "w".to_string(),
            max_vms: 1,
            num_nodes: 1,
        });
        d.send(Event::ProxyConnectionLost {
            error: "boom".to_string(),
        });
        // send_blocking records too (the MinerStopped path).
        d.send_blocking(Event::MinerStopped {
            total_hashes: 0,
            blocks_found: 0,
        });

        let log = d.event_log();
        assert_eq!(log.len(), 3);
        let tail = log.tail(10);
        assert_eq!(tail[0].kind, nexus::notify::EventKind::MiningStarted);
        assert_eq!(tail[1].kind, nexus::notify::EventKind::WorkSourceLost);
        assert_eq!(tail[2].kind, nexus::notify::EventKind::MinerStopped);
    }

    #[test]
    fn unified_events_serialize_with_snake_case_kinds() {
        let ev = nexus::notify::Event::from(&Event::SolutionFound {
            nonce: 5,
            blob_hex_len: 76,
            status: "accepted".to_string(),
            height: Some(1),
        });
        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["kind"], "solution_accepted");
        assert_eq!(v["nonce"], 5);
        assert_eq!(v["height"], 1);
        // Rate objects carry unit + value (window omitted when None).
        let rep = nexus::notify::Event::from(&Event::PeriodicReport {
            windows: vec![(10.0, 30, "30s".to_string())],
            ema_rate: 9.0,
            total_hashes: 0,
            blocks_found: 0,
            uptime_secs: 0,
        });
        let v = serde_json::to_value(&rep).unwrap();
        assert_eq!(v["rates"][0]["unit"], "hashes_per_second");
        assert_eq!(v["rates"][0]["value"], 10.0);
        assert_eq!(v["rates"][0]["window_secs"], 30);
    }

    #[test]
    fn periodic_report_h_and_d_windows_keep_their_seconds() {
        // Window labels are never re-parsed here: parsing only s/m suffixes would
        // drop the seconds of "1h" (the default window) and of any d-window, so
        // the event carries them verbatim.
        let rep = nexus::notify::Event::from(&Event::PeriodicReport {
            windows: vec![
                (100.0, 3600, "1h".to_string()),
                (50.0, 86_400, "1d".to_string()),
            ],
            ema_rate: 9.0,
            total_hashes: 0,
            blocks_found: 0,
            uptime_secs: 0,
        });
        let v = serde_json::to_value(&rep).unwrap();
        assert_eq!(v["rates"][0]["window_secs"], 3600);
        assert_eq!(v["rates"][1]["window_secs"], 86_400);
    }

    #[test]
    fn block_gap_body_carries_the_proxy_url() {
        // The body carries the poller's active pool URL in the event, rather than
        // printing an always-empty "Proxy URL:" line.
        let body = Event::BlockGapDetected {
            block_height: 940_635,
            seconds_since_advance: 754,
            proxy_url: "http://127.0.0.1:18086".to_string(),
        }
        .body("rig-1");
        assert!(
            body.contains("Proxy URL:        http://127.0.0.1:18086"),
            "{body}"
        );
    }
}
