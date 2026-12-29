// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! MSR modulation: orchestration and RAII restore.
//!
//! Applies an auto-detected (or user-supplied) preset of power-management MSR
//! writes across all cores, saving the originals so [`MsrGuard`] can restore
//! them on drop.
//!
//! Design goals:
//! - On by default (`wrmsr = true`): a bare run applies the detected preset.
//! - Never fatal: if the `msr` module isn't writable (no root, not loaded),
//!   xtminer logs "hashrate will be low" and the caller continues mining.
//! - Always restored on the graceful path: `MsrGuard::drop` writes the
//!   saved originals back. (A hard force-quit skips destructors.)
//!
//! Separation of concerns:
//! - [`presets`]: the register tables (pure data)
//! - [`detect`]: CPU identity → preset (reads `/proc/cpuinfo`)
//! - [`io`]: the low-level per-core MSR read/write + `enable_writes`
//! - this module: resolve the preset, apply it, hand out the restore guard

pub mod detect;
pub mod io;
pub mod presets;

use crate::config::RandomXConfig;
use std::collections::{BTreeMap, BTreeSet};
use tracing::{debug, info, warn};

use detect::detect_preset;
pub use io::release_on_hard_exit;
use io::{all_cpus, enable_writes, MsrDevice};
use presets::{preset_for, MsrItem, MsrMod, NO_MASK};

/// Prepare `device` for access to core `cpu`'s registers.
///
/// Linux: nothing to do; each `/dev/cpu/N/msr` node targets its own core.
/// Windows: the driver acts on the core the current thread runs on, so the
/// thread is pinned to `cpu` first (see `MsrDevice::pin_self_to` in the
/// `winring` submodule).
fn target_core(device: &mut MsrDevice, cpu: usize) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        device.pin_self_to(cpu);
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (device, cpu);
        Ok(())
    }
}

/// Render a list of MSR items as `0xreg:0xval` / `0xreg:0xval:0xmask`
/// entries joined by `", "` for debug logging (via `MsrItem`'s `Display`).
fn items_list(items: &[MsrItem]) -> String {
    items
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Why MSR modulation is in its current state. Drives the SYSTEM TUNING
/// banner color: `main.rs` matches on this instead of prefix-parsing
/// [`MsrGuard::summary`], because "skipped; no known preset" has a real
/// hashrate impact and must not render dim like a deliberate opt-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsrState {
    /// Preset applied across cores (possibly partially; see the summary).
    Applied,
    /// Off by explicit config: `wrmsr = false` or an intentionally empty
    /// custom list.
    DisabledByConfig,
    /// No known preset for this CPU: skipped, power management stays untuned
    /// and hashrate will be low (warned in the log).
    NoKnownPreset,
}

/// Applied MSR modulation, holding the saved original values. Dropping this
/// restores those values (when `rdmsr` was on), leaving the CPU as it was found.
#[derive(Debug)]
pub struct MsrGuard {
    /// Saved originals as `(cpu, item)` where `item.value` is the ORIGINAL
    /// register contents (reg/mask are carried over from the preset item).
    saved: Vec<(usize, MsrItem)>,
    /// Whether to restore on drop (false when nothing was applied).
    restore: bool,
    /// One-line status for the startup console banner.
    summary: String,
    /// Outcome class; banner color is derived from this, not `summary`.
    state: MsrState,
}

impl MsrGuard {
    fn disabled(summary: impl Into<String>, state: MsrState) -> Self {
        Self {
            saved: Vec::new(),
            restore: false,
            summary: summary.into(),
            state,
        }
    }

    /// One-line status for the startup console banner (e.g. preset name and
    /// write count, or why modulation was skipped).
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// The guard's outcome class: the SYSTEM TUNING banner color is derived
    /// from this, never parsed out of [`MsrGuard::summary`].
    pub fn state(&self) -> MsrState {
        self.state
    }
}

impl Drop for MsrGuard {
    fn drop(&mut self) {
        if !self.restore {
            // Nothing to write back, but the Windows driver still has to go
            // (see the release at the end of this function).
            release_windows_driver();
            return;
        }
        // Group saved values by core so each device is reopened once. The
        // restore writes the saved full register value directly: the preset's
        // partial-write mask only governs the forward write, while the restore is
        // the original contents verbatim.
        let mut by_cpu: BTreeMap<usize, Vec<MsrItem>> = BTreeMap::new();
        for (cpu, item) in &self.saved {
            by_cpu.entry(*cpu).or_default().push(*item);
        }
        let mut restored = 0usize;
        for (cpu, items) in by_cpu {
            match MsrDevice::open(cpu) {
                Ok(mut dev) => {
                    if let Err(e) = target_core(&mut dev, cpu) {
                        warn!("MSR restore: cpu {cpu}: {e}");
                        continue;
                    }
                    for item in items {
                        if dev.write(item.reg, item.value).is_ok() {
                            restored += 1;
                        } else {
                            warn!("MSR restore failed: cpu {cpu} reg 0x{:x}", item.reg);
                        }
                    }
                }
                Err(e) => {
                    warn!("MSR restore: could not open core {cpu}'s MSR device: {e}");
                }
            }
        }
        debug!("Restored {} original MSR value(s) across cores", restored);
        release_windows_driver();
    }
}

/// Stop and remove the WinRing0 service this process installed, if any.
///
/// Called on *every* drop path, including the one with nothing to restore:
/// with `rdmsr = false` the guard keeps no saved values, and returning early
/// there would leave a ring-0 service running with its driver registered
/// after the miner exited. The restore writes need the driver, so this must
/// run after them, never before.
fn release_windows_driver() {
    #[cfg(target_os = "windows")]
    io::release_driver();
}

/// Banner text for `wrmsr = false`. Windows states the platform default and
/// the opt-in, because there the switch is off unless the user turns it on.
fn wrmsr_off_summary() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "off (Windows default; needs an elevated process + WinRing0x64.sys; \
         set [randomx] wrmsr = true to opt in)"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "disabled (wrmsr = false)"
    }
}

/// Resolve the preset for this run and apply it across all cores.
///
/// Returns an `Ok(MsrGuard)` that must be held until the miner exits so its
/// `Drop` restores the originals. Returns `Err` when nothing could be written
/// (already logged here as "hashrate will be low", so the caller just
/// continues mining); or an early `Err` on a malformed custom item, which is
/// config mistake.
pub fn apply(cfg: &RandomXConfig) -> Result<MsrGuard, String> {
    // Master switch off: explicitly do nothing. On Windows this is also the
    // *default* state, so name the reason and the way back in; a silent
    // "disabled" reads as a bug to anyone who expects xmrig's Linux default.
    if !cfg.wrmsr {
        debug!("MSR modulation disabled (wrmsr = false)");
        return Ok(MsrGuard::disabled(
            wrmsr_off_summary(),
            MsrState::DisabledByConfig,
        ));
    }

    let (items, status, state) = resolve_items(cfg)?;

    // An empty custom list or missing preset means modulation is off.
    if items.is_empty() {
        return Ok(MsrGuard::disabled(status, state));
    }

    // Best-effort enable writes, then apply per core.
    if let Err(e) = enable_writes() {
        debug!("MSR modulation: {e}; will still attempt writes");
    }

    let cpus = all_cpus();
    let (saved, applied, ok_cpus, first_err) = apply_items(&cpus, &items, cfg);

    if applied == 0 {
        // Wrote nothing: nothing to restore, so surface the first problem.
        let msg = first_err.unwrap_or_else(|| {
            "no MSRs could be written (on Linux: root + `msr` kernel module; on Windows: \
             Run as Administrator with WinRing0x64.sys next to the exe)"
                .to_string()
        });
        warn!("FAILED TO APPLY MSR MOD, HASHRATE WILL BE LOW ({msg})");
        // Windows: release the driver probing may have loaded;
        // nothing was written, so nothing to restore.
        #[cfg(target_os = "windows")]
        io::release_driver();
        return Err(msg);
    }

    info!(
        "Applied MSR modulation: {} write(s) across {} of {} core(s)",
        applied,
        ok_cpus.len(),
        cpus.len()
    );
    if let Some(err) = first_err {
        warn!("MSR modulation partially applied: {err}");
    }
    Ok(MsrGuard {
        saved,
        restore: cfg.rdmsr,
        summary: format!(
            "{status}; applied {} write(s) across {} of {} core(s)",
            applied,
            ok_cpus.len(),
            cpus.len()
        ),
        state,
    })
}

/// Decide which MSR items this run writes. A custom `msr` list overrides the
/// auto-detected preset; every custom entry must parse (a typo is a real
/// config error, unlike an unavailable MSR device). Returns the items plus a
/// short status string for the startup console banner and the [`MsrState`]
/// that classifies the outcome when no items end up being written.
fn resolve_items(cfg: &RandomXConfig) -> Result<(Vec<MsrItem>, String, MsrState), String> {
    if let Some(custom) = &cfg.msr {
        let mut parsed = Vec::with_capacity(custom.len());
        for item_spec in custom {
            match MsrItem::parse(item_spec) {
                Some(item) => parsed.push(item),
                None => {
                    return Err(format!(
                        "invalid custom MSR item '{item_spec}' (expected 0xREG:0xVALUE[:0xMASK])"
                    ))
                }
            }
        }
        if parsed.is_empty() {
            // An explicitly empty custom list is a deliberate off, not a config error.
            info!("MSR modulation: custom msr list is empty; skipping");
            return Ok((
                Vec::new(),
                "skipped; custom msr list is empty".to_string(),
                MsrState::DisabledByConfig,
            ));
        }
        info!(
            "MSR modulation preset: {} ({} item(s))",
            MsrMod::Custom.name(),
            parsed.len()
        );
        debug!("  items: {}", items_list(&parsed));
        return Ok((
            parsed,
            format!("custom list ({} item(s))", custom.len()),
            MsrState::Applied,
        ));
    }

    let detected = detect_preset();
    let preset = preset_for(detected).to_vec();
    if preset.is_empty() {
        // Visible at the default log level: an unsupported CPU means
        // untuned power management, which is the "hashrate will be low"
        // case users must know about.
        warn!(
            "MSR modulation: no known preset for this CPU ({}); skipping, hashrate will be low",
            detected.name()
        );
        return Ok((
            Vec::new(),
            format!("skipped; no known preset for {}", detected.name()),
            MsrState::NoKnownPreset,
        ));
    }
    info!("MSR modulation preset: {}", detected.name());
    debug!("  items: {}", items_list(&preset));
    let count = preset.len();
    Ok((
        preset,
        format!("preset {} ({count} item(s))", detected.name()),
        MsrState::Applied,
    ))
}

/// Write every item to every core, saving originals per [`RandomXConfig::rdmsr`].
/// Returns (saved originals, write count, cores with ≥1 write, first error).
type ApplySummary = (
    Vec<(usize, MsrItem)>,
    usize,
    BTreeSet<usize>,
    Option<String>,
);
fn apply_items(cpus: &[usize], items: &[MsrItem], cfg: &RandomXConfig) -> ApplySummary {
    let mut saved: Vec<(usize, MsrItem)> = Vec::new();
    let mut applied = 0usize;
    let mut ok_cpus: BTreeSet<usize> = BTreeSet::new();
    let mut first_err: Option<String> = None;

    for &cpu in cpus {
        match MsrDevice::open(cpu) {
            Ok(mut device) => {
                // Windows: pin the calling thread to this core: the driver
                // acts on the current core. Linux: each device node already
                // targets its own core.
                if let Err(e) = target_core(&mut device, cpu) {
                    if first_err.is_none() {
                        first_err = Some(format!("cpu {cpu}: {e}"));
                    }
                    continue;
                }
                for item in items {
                    // The register's current contents are only needed to save
                    // them (rdmsr) or to compute a masked write. A full-value
                    // write with saving disabled skips the read, so a failing
                    // read cannot block an otherwise-writable item.
                    let current = if cfg.rdmsr || item.mask != NO_MASK {
                        match device.read(item.reg) {
                            Ok(current) => Some(current),
                            Err(e) => {
                                if first_err.is_none() {
                                    first_err =
                                        Some(format!("cpu {cpu}: read 0x{:x}: {e}", item.reg));
                                }
                                continue;
                            }
                        }
                    } else {
                        None
                    };

                    if let Some(current) = current {
                        if cfg.rdmsr {
                            saved.push((
                                cpu,
                                MsrItem {
                                    value: current,
                                    ..*item
                                },
                            ));
                        }
                    }
                    let new_value = current.map(|c| item.masked_value(c)).unwrap_or(item.value);
                    if device.write(item.reg, new_value).is_ok() {
                        applied += 1;
                        ok_cpus.insert(cpu);
                    } else if first_err.is_none() {
                        first_err = Some(format!("cpu {cpu}: write 0x{:x} failed", item.reg));
                    }
                }
            }
            Err(e) if first_err.is_none() => {
                first_err = Some(format!("failed to open core {cpu}'s MSR device: {e}"));
            }
            _ => {}
        }
    }
    (saved, applied, ok_cpus, first_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(wrmsr: bool, rdmsr: bool, msr: Option<Vec<String>>) -> RandomXConfig {
        RandomXConfig {
            wrmsr,
            rdmsr,
            msr,
            ..Default::default()
        }
    }

    #[test]
    fn wrmsr_false_returns_disabled_guard() {
        let guard = apply(&cfg(false, true, None)).expect("wrmsr=false must be a no-op Ok");
        // A disabled guard has no saved values and won't restore.
        assert!(!guard.restore);
        assert!(guard.saved.is_empty());
        // The banner color comes from this state: an explicit config
        // opt-out is DisabledByConfig (dim), not NoKnownPreset (visible).
        assert_eq!(guard.state(), MsrState::DisabledByConfig);
    }

    #[test]
    fn empty_custom_list_is_deliberate_opt_out() {
        // An explicitly empty list is a deliberate choice, not the "no known preset"
        // hashrate-impact case, so the two keep their banner colors apart via
        // MsrState.
        let guard = apply(&cfg(true, true, Some(Vec::new())))
            .expect("empty custom list must be a no-op Ok");
        assert_eq!(guard.state(), MsrState::DisabledByConfig);
    }

    #[test]
    fn custom_item_must_parse_or_error() {
        // A malformed custom item is a config error, not a silent skip. This
        // path returns BEFORE any MSR I/O, so it is safe to call apply().
        let result = apply(&cfg(true, true, Some(vec!["not-a-reg".into()])));
        assert!(result.is_err(), "malformed custom item must be an Err");
        let err = result.unwrap_err();
        assert!(
            err.starts_with("invalid custom MSR item"),
            "expected the 'invalid custom MSR item' error, got: {err}"
        );

        // A well-formed custom item must parse. The parse is asserted directly
        // rather than by calling apply() on the valid case: apply() would write
        // to the real CPU, which a unit test must not do.
        assert!(
            MsrItem::parse("0x1a4:0xf").is_some(),
            "a well-formed custom item must parse"
        );
    }
}
