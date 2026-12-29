// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! CPU detection → MSR preset.
//!
//! Reads the already-decoded `vendor_id` / `cpu family` / `model` fields from
//! `/proc/cpuinfo` (so no CPUID bit-math is needed) and maps them to an
//! [`MsrMod`]:
//!
//! - AMD family `0x17` → `Ryzen17h`
//! - AMD family `0x19` → `Ryzen19hZen4` if model `0x61`/`0x75`, else `Ryzen19h`
//! - AMD family `0x1a` → `Ryzen1ahZen5`
//! - Intel (any)       → `Intel`
//! - anything else     → `None`

use super::presets::MsrMod;

/// The vendor of the CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    Amd,
    Intel,
    Other,
}

/// Decoded CPU identity fields (the same values `/proc/cpuinfo` reports).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuId {
    pub vendor: Vendor,
    pub family: u32,
    pub model: u32,
}

/// Map a CPU's identity to the MSR preset that fits it. Pure (no I/O), so
/// is trivially unit-testable against a table of known CPUs.
pub fn preset_for_cpu(cpu: &CpuId) -> MsrMod {
    match cpu.vendor {
        Vendor::Amd => match cpu.family {
            0x17 => MsrMod::Ryzen17h,
            0x19 => {
                if cpu.model == 0x61 || cpu.model == 0x75 {
                    MsrMod::Ryzen19hZen4
                } else {
                    MsrMod::Ryzen19h
                }
            }
            0x1a => MsrMod::Ryzen1ahZen5,
            // Any other AMD family (older than 0x17, e.g. Bulldozer's 0x15,
            // or a future family beyond 0x1a) has no known-good preset.
            _ => MsrMod::None,
        },
        Vendor::Intel => MsrMod::Intel,
        Vendor::Other => MsrMod::None,
    }
}

/// Read the CPU's vendor, family, and model.
///
/// Linux: parses the already-decoded fields from `/proc/cpuinfo` (so no CPUID
/// bit-math is needed there).
///
/// Any platform (incl. Windows, which has no /proc/cpuinfo): CPUID leaf 1,
/// EBX:EDX:ECX hold the vendor string, EAX the version/family/model bits.
///
/// Returns `None` if neither source is available. Callers should treat that
/// as "cannot auto-detect" and fall back to `MsrMod::None`.
pub fn read_cpu() -> Option<CpuId> {
    read_cpu_procfs().or_else(read_cpu_cpuid)
}

fn read_cpu_procfs() -> Option<CpuId> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let mut vendor: Option<Vendor> = None;
    let mut family: Option<u32> = None;
    let mut model: Option<u32> = None;

    for line in text.lines() {
        // Lines look like "vendor_id\t: AuthenticAMD" / "cpu family\t: 25".
        let (key, value) = match line.split_once(':') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => continue,
        };
        match key {
            "vendor_id" if vendor.is_none() => {
                vendor = Some(match value {
                    "AuthenticAMD" => Vendor::Amd,
                    "GenuineIntel" => Vendor::Intel,
                    _ => Vendor::Other,
                })
            }
            "cpu family" if family.is_none() => family = value.parse().ok(),
            "model" if model.is_none() => model = value.parse().ok(),
            _ => {}
        }
    }

    Some(CpuId {
        vendor: vendor?,
        family: family?,
        model: model?,
    })
}

/// Convenience: read the CPU and resolve its preset in one call.
pub fn detect_preset() -> MsrMod {
    match read_cpu() {
        Some(cpu) => preset_for_cpu(&cpu),
        None => MsrMod::None,
    }
}

/// CPUID fallback: vendor string (leaf 0, EBX:EDX:ECX) and version bits
/// (leaf 1, EAX).
///
/// Version decode (the standard Intel/AMD layout):
/// - base family = `EAX[11:8]`; base model = `EAX[7:4]`;
/// - base family 0xF ⇒ family = base + `EAX[27:20]` (extended family);
/// - base family 0xF or 0x6 ⇒ model = base | `EAX[19:16] << 4` (extended model).
///
/// Produces the same family/model values /proc/cpuinfo reports (e.g. AMD
/// Zen 4 = family 0x19, model 0x61), so `preset_for_cpu` is shared unchanged.
#[cfg(target_arch = "x86_64")]
fn read_cpu_cpuid() -> Option<CpuId> {
    use std::arch::x86_64::__cpuid_count;

    // `__cpuid_count` is unsafe on older std (newer std relaxed it); explicit
    // unsafe blocks keep this compiling on the declared MSRV (1.88).
    #[allow(unused_unsafe)]
    let leaf0 = unsafe { __cpuid_count(0, 0) };
    // Vendor string lives in EBX:EDX:ECX (in that order, not EBX:ECX:EDX).
    let vendor_bytes = [
        leaf0.ebx.to_le_bytes(),
        leaf0.edx.to_le_bytes(),
        leaf0.ecx.to_le_bytes(),
    ]
    .concat();
    let vendor = match vendor_bytes.as_slice() {
        b"AuthenticAMD" => Vendor::Amd,
        b"GenuineIntel" => Vendor::Intel,
        _ => Vendor::Other,
    };

    #[allow(unused_unsafe)]
    let leaf1 = unsafe { __cpuid_count(1, 0) };
    let (family, model) = decode_version(leaf1.eax);

    Some(CpuId {
        vendor,
        family,
        model,
    })
}

/// Pure CPUID-leaf-1 version decode → (family, model). Separated from the
/// CPUID call so it is unit-testable on any host. Only the x86_64
/// `read_cpu_cpuid` uses it in production code; non-x86 builds compile it
/// out (tests still exercise it).
#[cfg(any(target_arch = "x86_64", test))]
fn decode_version(eax: u32) -> (u32, u32) {
    let base_family = (eax >> 8) & 0xF;
    let base_model = (eax >> 4) & 0xF;
    let family = if base_family == 0xF {
        base_family + ((eax >> 20) & 0xFF)
    } else {
        base_family
    };
    let model = if base_family == 0xF || base_family == 0x6 {
        base_model | (((eax >> 16) & 0xF) << 4)
    } else {
        base_model
    };
    (family, model)
}

#[cfg(not(target_arch = "x86_64"))]
fn read_cpu_cpuid() -> Option<CpuId> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amd(family: u32, model: u32) -> CpuId {
        CpuId {
            vendor: Vendor::Amd,
            family,
            model,
        }
    }

    fn intel(model: u32) -> CpuId {
        CpuId {
            vendor: Vendor::Intel,
            family: 6,
            model,
        }
    }

    #[test]
    fn amd_family_maps_to_expected_preset() {
        assert_eq!(preset_for_cpu(&amd(0x17, 1)), MsrMod::Ryzen17h); // Zen
        assert_eq!(preset_for_cpu(&amd(0x17, 49)), MsrMod::Ryzen17h); // Zen2
        assert_eq!(preset_for_cpu(&amd(0x19, 0x1)), MsrMod::Ryzen19h); // Zen3 (non-0x61/0x75)
        assert_eq!(preset_for_cpu(&amd(0x19, 0x61)), MsrMod::Ryzen19hZen4);
        assert_eq!(preset_for_cpu(&amd(0x19, 0x75)), MsrMod::Ryzen19hZen4);
        assert_eq!(preset_for_cpu(&amd(0x1a, 0x0)), MsrMod::Ryzen1ahZen5);
    }

    #[test]
    fn intel_always_maps_to_intel_preset() {
        assert_eq!(preset_for_cpu(&intel(0x8c)), MsrMod::Intel);
        assert_eq!(preset_for_cpu(&intel(0x9f)), MsrMod::Intel);
    }

    #[test]
    fn unknown_vendor_and_old_amd_map_to_none() {
        let other = CpuId {
            vendor: Vendor::Other,
            family: 0x17,
            model: 1,
        };
        assert_eq!(preset_for_cpu(&other), MsrMod::None);
        let old_amd = CpuId {
            vendor: Vendor::Amd,
            family: 0x15,
            model: 2,
        };
        assert_eq!(preset_for_cpu(&old_amd), MsrMod::None);
    }

    #[test]
    fn cpuid_version_decode_matches_procfs_values() {
        // AMD Zen 4 (family 0x19, model 0x61): base family 0xF + ext family 0xA
        // (= 25 - 15); model 0x61 = base 1 | ext 6 << 4.
        let zen4 = 0x00A6_0F11;
        assert_eq!(decode_version(zen4), (0x19, 0x61));
        // AMD Zen 3 (family 0x19, model 0x21).
        assert_eq!(decode_version(0x00A2_0F10), (0x19, 0x21));
        // Intel Raptor Lake (family 6, model 0xB7): family 6 keeps its base
        // value, model takes the extended nibble.
        assert_eq!(decode_version(0x000B_0671), (0x6, 0xB7));
        // Pre-ext families/models pass through untouched (e.g. Sandy Bridge
        // family 6 model 0x2A).
        assert_eq!(decode_version(0x0002_06A7), (0x6, 0x2A));
    }
}
