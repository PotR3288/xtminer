// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! MSR modulation presets: pure data, no I/O, fully unit-testable.
//!
//! Per-architecture MSR power-management presets. The static table below is
//! keyed by [`MsrMod`] (a `match`, one arm per architecture family). Each
//! preset is a list of `{reg, value, mask}` writes to the CPU's
//! Machine-Specific Registers that tune power management so sustained
//! RandomX load holds higher clocks.
/// Which preset of MSR writes to apply. `None` means "don't touch any MSR";
/// `Custom` means "use the user-supplied items from config".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsrMod {
    /// No MSR modulation.
    None,
    /// AMD Zen / Zen+ / Zen2 (family 0x17).
    Ryzen17h,
    /// AMD Zen3 (family 0x19, non-Zen4 models).
    Ryzen19h,
    /// AMD Zen4 (family 0x19, models 0x61 / 0x75).
    Ryzen19hZen4,
    /// AMD Zen5 (family 0x1a).
    Ryzen1ahZen5,
    /// Intel (IA32_ENERGY_PERF_BIAS / Speed EPP).
    Intel,
    /// User-supplied custom items (from config `msr` array).
    Custom,
}

impl MsrMod {
    /// Human-readable name for logging.
    pub fn name(self) -> &'static str {
        match self {
            MsrMod::None => "none",
            MsrMod::Ryzen17h => "ryzen_17h",
            MsrMod::Ryzen19h => "ryzen_19h",
            MsrMod::Ryzen19hZen4 => "ryzen_19h_zen4",
            MsrMod::Ryzen1ahZen5 => "ryzen_1Ah_zen5",
            MsrMod::Intel => "intel",
            MsrMod::Custom => "custom",
        }
    }
}

/// "Write the full value"; used when an `MsrItem` has no partial-write mask.
pub const NO_MASK: u64 = u64::MAX;

/// A single MSR write: register `reg`, value `value`, and a `mask` selecting
/// which bits to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsrItem {
    pub reg: u32,
    pub value: u64,
    pub mask: u64,
}

impl MsrItem {
    /// Parse xmrig's config string form: `"0xREG:0xVALUE"` or
    /// `"0xREG:0xVALUE:0xMASK"` (see xmrig `hw/msr/MsrItem.cpp`).
    ///
    /// Returns `None` on any malformed input (wrong part count, non-numeric).
    /// Numbers may be `0x`-prefixed hex (the xmrig config format) or bare
    /// decimal (a convenience fallback).
    pub fn parse(s: &str) -> Option<MsrItem> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return None;
        }
        let reg = parse_num_u32(parts[0])?;
        let value = parse_num_u64(parts[1])?;
        let mask = match parts.get(2) {
            Some(m) => parse_num_u64(m)?,
            None => NO_MASK,
        };
        Some(MsrItem { reg, value, mask })
    }

    /// Read-modify-write value to apply against the register's current
    /// contents: change only the bits selected by `mask`.
    /// `(new & mask) | (old & !mask)`
    pub fn masked_value(&self, old: u64) -> u64 {
        (self.value & self.mask) | (old & !self.mask)
    }
}

/// `0xREG:0xVALUE` or `0xREG:0xVALUE:0xMASK`; the inverse of
/// [`MsrItem::parse`], used for logging and config round-trip. Lowercase hex.
impl std::fmt::Display for MsrItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.mask == NO_MASK {
            write!(f, "{:#x}:{:#x}", self.reg, self.value)
        } else {
            write!(f, "{:#x}:{:#x}:{:#x}", self.reg, self.value, self.mask)
        }
    }
}

/// Parse a register token into `u32`. Accepts `0x`-prefixed hex (the xmrig
/// config format) or a bare decimal number. Returns `None` if unparseable.
fn parse_num_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Parse a value/mask token into `u64`. Accepts `0x`-prefixed hex or bare
/// decimal. Returns `None` if unparseable.
fn parse_num_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// The static preset table, keyed by [`MsrMod`] (see xmrig `msrPresets`: a
/// fixed array where index N corresponds to `MsrMod` variant N).
///
/// The AMD entries all target the `0xC001102x` power-management registers
/// (COF / dynamic-frequency control). The single Intel entry biases Speed
/// EPP toward performance. `None` and `Custom` are empty; `Custom`'s real
/// items come from user config.
pub fn preset_for(mod_: MsrMod) -> &'static [MsrItem] {
    static RYZEN_17H: [MsrItem; 4] = [
        MsrItem {
            reg: 0xc0011020,
            value: 0x0,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc0011021,
            value: 0x40,
            mask: !0x20,
        },
        MsrItem {
            reg: 0xc0011022,
            value: 0x1510000,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc001102b,
            value: 0x2000cc16,
            mask: NO_MASK,
        },
    ];

    static RYZEN_19H: [MsrItem; 4] = [
        MsrItem {
            reg: 0xc0011020,
            value: 0x0004_4800_0000_0000,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc0011021,
            value: 0x001c_0002_0000_0040,
            mask: !0x20,
        },
        MsrItem {
            reg: 0xc0011022,
            value: 0xc000_0004_0157_0000,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc001102b,
            value: 0x2000cc10,
            mask: NO_MASK,
        },
    ];

    static RYZEN_ZEN4_ZEN5: [MsrItem; 4] = [
        MsrItem {
            reg: 0xc0011020,
            value: 0x0004_4000_0000_0000,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc0011021,
            value: 0x0004_0000_0000_0040,
            mask: !0x20,
        },
        MsrItem {
            reg: 0xc0011022,
            value: 0x8680_0004_0157_0000,
            mask: NO_MASK,
        },
        MsrItem {
            reg: 0xc001102b,
            value: 0x2040cc10,
            mask: NO_MASK,
        },
    ];

    static INTEL: [MsrItem; 1] = [MsrItem {
        reg: 0x1a4,
        value: 0xf,
        mask: NO_MASK,
    }];

    static EMPTY: [MsrItem; 0] = [];

    match mod_ {
        MsrMod::None => &EMPTY,
        MsrMod::Ryzen17h => &RYZEN_17H,
        MsrMod::Ryzen19h => &RYZEN_19H,
        MsrMod::Ryzen19hZen4 | MsrMod::Ryzen1ahZen5 => &RYZEN_ZEN4_ZEN5,
        MsrMod::Intel => &INTEL,
        MsrMod::Custom => &EMPTY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_value_writes_only_selected_bits() {
        // Full-value write (NO_MASK): result is exactly the new value.
        let item = MsrItem {
            reg: 0x1A4,
            value: 0xF,
            mask: NO_MASK,
        };
        assert_eq!(item.masked_value(0xDEAD_BEEF), 0xF);

        // Partial write: only the masked bits change.
        let item = MsrItem {
            reg: 0xC0011021,
            value: 0x40,
            mask: !0x20,
        };
        // mask = ...1111 1111 1111 1101 (all bits except bit 5)
        // value = 0x40 (bit 6). old bit 5 = 1 → preserved; old bit 6 = 0 → set.
        let old = 0x20u64; // bit 5 set
        let result = item.masked_value(old);
        assert_eq!(result & 0x40, 0x40, "bit 6 must be set");
        assert_eq!(result & 0x20, 0x20, "bit 5 must be preserved from old");

        // old bit 5 clear → stays clear (value's bit 5 is 0, masked in).
        let old2 = 0u64;
        let result2 = item.masked_value(old2);
        assert_eq!(result2 & 0x20, 0x0, "bit 5 must stay clear");
        assert_eq!(result2 & 0x40, 0x40, "bit 6 must be set");
    }

    #[test]
    fn parse_roundtrips_reg_value_and_reg_value_mask() {
        let a = MsrItem::parse("0x1a4:0xf").unwrap();
        assert_eq!(
            a,
            MsrItem {
                reg: 0x1A4,
                value: 0xF,
                mask: NO_MASK
            }
        );
        assert_eq!(a.to_string(), "0x1a4:0xf");

        let b = MsrItem::parse("0xc0011021:0x40:0xffffffffffffffdf").unwrap();
        assert_eq!(
            b,
            MsrItem {
                reg: 0xC0011021,
                value: 0x40,
                mask: !0x20
            }
        );
        assert_eq!(b.to_string(), "0xc0011021:0x40:0xffffffffffffffdf");

        // Bare (non-hex-prefixed) numbers are parsed as decimal.
        let c = MsrItem::parse("260:15").unwrap();
        assert_eq!(c.reg, 260);
        assert_eq!(c.value, 15);
    }

    #[test]
    fn parse_rejects_malformed_input() {
        assert!(MsrItem::parse("").is_none());
        assert!(MsrItem::parse("0x1a4").is_none(), "needs a value");
        assert!(
            MsrItem::parse("0x1a4:0xf:0x:0xzz").is_none(),
            "too many parts"
        );
        assert!(MsrItem::parse("zz:0xf").is_none(), "non-numeric reg");
        assert!(MsrItem::parse("0x1a4:zz").is_none(), "non-numeric value");
    }

    #[test]
    fn preset_table_spot_checks() {
        // Spot-check the distinctive register writes, so a typo in the
        // table is caught even if the register set is right.
        let r19 = preset_for(MsrMod::Ryzen19h);
        assert_eq!(r19.len(), 4);
        assert_eq!(
            r19[0],
            MsrItem {
                reg: 0xC0011020,
                value: 0x0004_4800_0000_0000,
                mask: NO_MASK
            }
        );
        assert_eq!(
            r19[1].mask, !0x20,
            "0xC0011021 must use a partial-write mask"
        );

        let r17 = preset_for(MsrMod::Ryzen17h);
        assert_eq!(
            r17[1],
            MsrItem {
                reg: 0xC0011021,
                value: 0x40,
                mask: !0x20
            }
        );
        assert_eq!(
            r17[3],
            MsrItem {
                reg: 0xc001102b,
                value: 0x2000cc16,
                mask: NO_MASK
            }
        );

        // Zen4 and Zen5 share the same table in xmrig.
        assert_eq!(
            preset_for(MsrMod::Ryzen19hZen4),
            preset_for(MsrMod::Ryzen1ahZen5)
        );

        let intel = preset_for(MsrMod::Intel);
        assert_eq!(
            intel,
            &[MsrItem {
                reg: 0x1A4,
                value: 0xF,
                mask: NO_MASK
            }]
        );

        assert!(preset_for(MsrMod::None).is_empty());
        assert!(preset_for(MsrMod::Custom).is_empty());
    }
}
