// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Hashrate-window math shared by the console reporter (mining.rs) and the
//! xmrig-compatible API (api.rs): one implementation, not two hand-synced
//! copies.

use std::collections::VecDeque;
use std::time::Instant;

/// Hashes per second over the last `window_secs`, or `None` while that
/// window has not yet fully elapsed since the miner started (`Soon`).
///
/// Measured between `(timestamp, cumulative total)` samples recorded once
/// per report tick. The newest sample at or before the window boundary
/// anchors the rate, so the span is `window_secs` up to `window_secs +
/// interval` (with regular sampling cadence) rather than a shorter ramp-up
/// slice pretending to be the window.
pub fn window_rate(
    samples: &VecDeque<(Instant, u64)>,
    started: Instant,
    now: Instant,
    current_total: u64,
    window_secs: u64,
) -> Option<f64> {
    // Until the window has elapsed once there is no rate for it.
    if now.duration_since(started).as_secs_f64() < window_secs as f64 {
        return None;
    }
    // The first sample qualifies by construction, so this cannot fail after
    // the readiness check above, so treat any miss as Soon regardless.
    let &(anchor_time, anchor_total) = samples
        .iter()
        .rev()
        .find(|&&(st, _)| now.duration_since(st).as_secs_f64() >= window_secs as f64)?;
    let elapsed = now.duration_since(anchor_time).as_secs_f64();
    Some((current_total - anchor_total) as f64 / elapsed)
}

/// Drop samples older than the widest report window plus one tick: they
/// cannot anchor any window. The margin matters: [`window_rate`]
/// anchors on a sample AT or BEFORE the window boundary, so without it the
/// pruned frontier (age <= window) could never satisfy that anchor and the
/// widest window would flicker to Soon forever. One sample is always
/// kept regardless of age.
///
/// `VecDeque` + `pop_front`: `Vec::remove(0)` was an O(n) memmove per pruned
/// element, every monitor tick.
pub fn prune_samples(
    samples: &mut VecDeque<(Instant, u64)>,
    now: Instant,
    interval_secs: u64,
    widest_window_secs: u64,
) {
    let keep_secs = widest_window_secs as f64 + interval_secs as f64;
    while samples.len() > 1 && now.duration_since(samples[0].0).as_secs_f64() > keep_secs {
        samples.pop_front();
    }
}
