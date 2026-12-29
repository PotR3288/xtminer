// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Low-level per-core MSR I/O: the only leaf that talks to the kernel.
//!
//! Linux: the `msr` driver maps a file's position to the MSR address and
//! treats 8-byte `read`/`write` as a register access, so `std::fs::File` with
//! `seek(Start(reg))` + `read`/`write_all` is sufficient; no `libc` needed.
//!
//! Windows: the same operations go through the WinRing0 ring-0 driver (see
//! the `winring` submodule). The driver has no per-core handle: each access
//! acts on the core the calling thread is scheduled on, so `MsrDevice` there
//! the current thread (`pin_self_to`) and callers drive one core at a time.
//!
//! Other platforms (e.g. macOS): no MSR access mechanism exists: neither a
//! `/dev/cpu/N/msr` device nor a ring-0 driver to install. Every operation
//! fails with an actionable message; the caller treats that as "MSR
//! modulation unavailable" and continues mining untuned ("never fatal").

#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::{Read, Seek, SeekFrom, Write};

/// A single core's MSR device, opened for both reading and writing.
///
/// Not `Sync`: access is stateful (the OS file position on Linux; "current
/// core" targeting on Windows), so all access goes through `&mut self`. The
/// miner drives one core at a time, so this is fine in practice.
#[cfg(target_os = "linux")]
pub struct MsrDevice {
    file: File,
}

#[cfg(target_os = "linux")]
impl MsrDevice {
    /// Open `/dev/cpu/{cpu}/msr`. Fails if the `msr` module isn't loaded, the
    /// path is missing, or permission is lacking; the caller should treat that
    /// as "MSR modulation unavailable" rather than fatal.
    pub fn open(cpu: usize) -> std::io::Result<Self> {
        let path = format!("/dev/cpu/{cpu}/msr");
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        Ok(MsrDevice { file })
    }

    /// Read the 8-byte MSR at `reg` (little-endian).
    pub fn read(&mut self, reg: u32) -> std::io::Result<u64> {
        self.file.seek(SeekFrom::Start(reg as u64))?;
        let mut buf = [0u8; 8];
        self.file.read_exact(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Write the 8-byte value to the MSR at `reg` (little-endian).
    pub fn write(&mut self, reg: u32, value: u64) -> std::io::Result<()> {
        self.file.seek(SeekFrom::Start(reg as u64))?;
        self.file.write_all(&value.to_le_bytes())?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub use winring::MsrDevice;

/// The set of logical CPUs to write MSRs to.
///
/// Linux: enumerated from `/dev/cpu/`. Each numeric entry `N` exists exactly
/// when logical CPU `N` is online and has an msr device node. Deriving ids
/// from the device tree (rather than assuming `0..num_cpus`, which reports a
/// *count* allowed by the affinity mask) stays correct under e.g.
/// `taskset -c 4-7` and under CPU hotplug. A missing/unreadable directory
/// yields an empty vec; the caller treats every subsequent open failure as
/// warn-and-continue anyway.
#[cfg(target_os = "linux")]
pub fn all_cpus() -> Vec<usize> {
    let mut cpus: Vec<usize> = std::fs::read_dir("/dev/cpu")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|name| name.parse::<usize>().ok())
                })
                .collect()
        })
        .unwrap_or_default();
    cpus.sort_unstable();
    cpus
}

/// Windows: every online logical processor across all processor groups, as
/// group-aware global ordinals (see `crate::numa::all_cpu_ordinals`).
#[cfg(target_os = "windows")]
pub fn all_cpus() -> Vec<usize> {
    winring::all_cpus()
}

/// Best-effort enable MSR writes before they are attempted.
///
/// First try the sysfs knob
/// (`/sys/module/msr/parameters/allow_writes`), which works when the `msr`
/// module is already loaded; otherwise shell out to
/// `modprobe msr allow_writes=on` (needs root + a `modprobe` on PATH).
///
/// Windows: load the WinRing0 driver and probe RDMSR(0); see the
/// `winring` submodule.
///
/// Returns `Ok(())` if the writes should now be possible, or `Err` with an
/// actionable message; the caller should log a "hashrate will be low" warning
/// and still attempt the writes (the platform may permit them regardless).
#[cfg(target_os = "linux")]
pub fn enable_writes() -> Result<(), String> {
    const SYSFS_ALLOW_WRITES: &str = "/sys/module/msr/parameters/allow_writes";

    // 1) Sysfs toggle: no subprocess, works if the module is already loaded.
    if std::fs::write(SYSFS_ALLOW_WRITES, "on").is_ok() {
        return Ok(());
    }

    // 2) modprobe fallback: load the module with allow_writes=on (root).
    match std::process::Command::new("modprobe")
        .args(["msr", "allow_writes=on"])
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        _ => Err(format!(
            "could not enable MSR writes: failed to set {SYSFS_ALLOW_WRITES} and `modprobe \
             msr allow_writes=on` did not succeed. Run as root (or grant CAP_SYS_RAWIO) \
             with the `msr` kernel module loaded."
        )),
    }
}

#[cfg(target_os = "windows")]
pub fn enable_writes() -> Result<(), String> {
    winring::enable_writes()
}

/// Other platforms (e.g. macOS): no MSR access mechanism exists: there is
/// neither a `/dev/cpu/N/msr` device nor a ring-0 driver to install. Every
/// operation fails with an actionable message; the caller treats that as
/// "MSR modulation unavailable" and continues mining untuned ("never fatal").
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub struct MsrDevice {}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl MsrDevice {
    fn unsupported() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "MSR access is not available on this platform (Linux needs the `msr` kernel \
             module; Windows uses WinRing0)",
        )
    }

    pub fn open(_cpu: usize) -> std::io::Result<Self> {
        Err(Self::unsupported())
    }

    pub fn read(&mut self, _reg: u32) -> std::io::Result<u64> {
        Err(Self::unsupported())
    }

    pub fn write(&mut self, _reg: u32, _value: u64) -> std::io::Result<()> {
        Err(Self::unsupported())
    }
}

/// Other platforms (e.g. macOS): report the online logical CPU count so the
/// per-core apply loop surfaces a clear first error; every open fails anyway
/// (see [`MsrDevice::open`]).
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn all_cpus() -> Vec<usize> {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n <= 0 {
        return Vec::new();
    }
    (0..n as usize).collect()
}

/// Other platforms (e.g. macOS): MSR writes are impossible: no kernel
/// module, no ring-0 driver. The caller logs "hashrate will be low" and
/// continues mining untuned.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn enable_writes() -> Result<(), String> {
    Err(
        "MSR modulation is not available on this platform (no /dev/cpu/*/msr, no \
         ring-0 driver); power management stays untuned"
            .to_string(),
    )
}

/// Stop + remove the WinRing0 service this process may have installed.
/// Called on every clean-exit path; a hard force-quit leaves the demand-start
/// service in place, where the next run reuses it. No-op on Linux.
#[cfg(target_os = "windows")]
pub fn release_driver() {
    winring::release();
}

/// Abnormal-exit variant (panic hook, force-quit, console ctrl handler):
/// stop + delete-mark only, no device-handle close. No-op on Linux.
#[cfg(target_os = "windows")]
pub fn release_on_hard_exit() {
    winring::release_on_hard_exit();
}

#[cfg(not(target_os = "windows"))]
/// Nothing to release: the `msr` module is system state, not this crate's.
pub fn release_on_hard_exit() {}

#[cfg(target_os = "linux")]
/// Nothing to release: the `msr` module is system state, not this crate's.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn release_driver() {
    // Nothing to release: the `msr` module is system state, not this crate's.
}

#[cfg(target_os = "windows")]
#[path = "winring.rs"]
mod winring;
