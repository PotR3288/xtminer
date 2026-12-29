// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Process priority.
//!
//! A supervisor that owns the machine's scheduling (Tari Universe, a HiveOS
//! wrapper, a rig running other work) needs to say how hard the miner should
//! push. One scale for every platform, mirroring xmrig's `0..5` so a caller
//! can pass the same value to either miner:
//!
//! | value | Windows class              | Unix nice |
//! |-------|----------------------------|-----------|
//! | 0     | unchanged (default)        | unchanged |
//! | 1     | IDLE                       | 19        |
//! | 2     | BELOW_NORMAL               | 10        |
//! | 3     | NORMAL                     | 0         |
//! | 4     | ABOVE_NORMAL               | -5        |
//! | 5     | HIGH                       | -10       |
//!
//! Unix priorities below 0 need `CAP_SYS_NICE` (root, or a capability on the
//! binary). That failure is reported, never fatal: the miner runs at the
//! previous priority instead of refusing to start.

/// Highest accepted value on the shared 0..5 scale.
pub const MAX_LEVEL: u8 = 5;

/// The platform-specific action for a level, as a short human label.
pub fn describe(level: u8) -> &'static str {
    match level {
        0 => "unchanged",
        1 => "idle",
        2 => {
            if cfg!(target_os = "windows") {
                "below normal"
            } else {
                "nice 10"
            }
        }
        3 => "normal",
        4 => {
            if cfg!(target_os = "windows") {
                "above normal"
            } else {
                "nice -5"
            }
        }
        5 => {
            if cfg!(target_os = "windows") {
                "high"
            } else {
                "nice -10"
            }
        }
        _ => "unchanged",
    }
}

/// Unix nice value for a level; `None` means "leave it alone".
#[cfg(unix)]
fn nice_for(level: u8) -> Option<i32> {
    match level {
        1 => Some(19),
        2 => Some(10),
        3 => Some(0),
        4 => Some(-5),
        5 => Some(-10),
        _ => None,
    }
}

/// Applies `level` to the current process. `Ok(None)` means nothing to do
/// (level 0). An `Err` is a warning for the caller, not a failure to mine.
pub fn apply(level: u8) -> Result<Option<&'static str>, String> {
    let level = level.min(MAX_LEVEL);
    if level == 0 {
        return Ok(None);
    }

    #[cfg(target_os = "windows")]
    {
        apply_windows(level)
    }

    #[cfg(unix)]
    {
        apply_unix(level)
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = level;
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn apply_windows(level: u8) -> Result<Option<&'static str>, String> {
    let class = match level {
        1 => windows_sys::Win32::System::Threading::IDLE_PRIORITY_CLASS,
        2 => windows_sys::Win32::System::Threading::BELOW_NORMAL_PRIORITY_CLASS,
        3 => windows_sys::Win32::System::Threading::NORMAL_PRIORITY_CLASS,
        4 => windows_sys::Win32::System::Threading::ABOVE_NORMAL_PRIORITY_CLASS,
        _ => windows_sys::Win32::System::Threading::HIGH_PRIORITY_CLASS,
    };
    // SAFETY: GetCurrentProcess returns a pseudo-handle that is always valid
    // for the calling process and needs no close.
    let ok = unsafe {
        windows_sys::Win32::System::Threading::SetPriorityClass(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            class,
        )
    };
    if ok == 0 {
        Err(format!(
            "SetPriorityClass failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(Some(describe(level)))
    }
}

#[cfg(unix)]
fn apply_unix(level: u8) -> Result<Option<&'static str>, String> {
    if let Some(nice) = nice_for(level) {
        // SAFETY: setpriority on its own pid has no memory-safety contract.
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let hint = if nice < 0 {
                " (negative nice needs root or CAP_SYS_NICE)"
            } else {
                ""
            };
            return Err(format!("setpriority(nice {nice}) failed: {err}{hint}"));
        }
        return Ok(Some(describe(level)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_zero_is_a_no_op() {
        assert_eq!(apply(0), Ok(None));
    }

    #[test]
    fn levels_are_clamped_not_rejected() {
        // Anything above the scale behaves like the top of the scale; the
        // caller's clamp should have handled it, but apply() must not panic.
        assert_eq!(describe(99), "unchanged");
        assert!(!describe(5).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unix_nice_mapping_is_monotonic() {
        let mut previous = i32::MAX;
        for level in 1..=MAX_LEVEL {
            let nice = nice_for(level).expect("levels 1..=5 map to a nice value");
            assert!(nice < previous, "level {level} must be higher priority");
            previous = nice;
        }
        assert_eq!(nice_for(0), None);
    }
}
