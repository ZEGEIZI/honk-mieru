//! Bit manipulation and numeric helpers mirroring `enfein/mieru/v3/pkg/mathext`.

/// Return a `u64` whose high and low 32 bits are both `v`.
#[inline]
pub const fn repeat_u32(v: u32) -> u64 {
    ((v as u64) << 32) | (v as u64)
}

/// Deposit the low bits of `x` into the bit positions selected by `mask`.
#[inline]
pub fn pdep(x: u64, mut mask: u64) -> u64 {
    let mut result = 0u64;
    let mut src_bit = 1u64;
    while mask != 0 {
        let mask_bit = mask.isolate_lowest_one();
        if (x & src_bit) != 0 {
            result |= mask_bit;
        }
        mask &= mask - 1;
        src_bit <<= 1;
    }
    result
}

/// Extract the bits of `x` selected by `mask` and pack them into the low bits.
#[inline]
pub fn pext(x: u64, mut mask: u64) -> u64 {
    let mut result = 0u64;
    let mut result_bit = 1u64;
    while mask != 0 {
        let mask_bit = mask.isolate_lowest_one();
        if (x & mask_bit) != 0 {
            result |= result_bit;
        }
        mask &= mask - 1;
        result_bit <<= 1;
    }
    result
}

/// Return true if `v` is within `[target - margin, target + margin]` (saturating at ends).
#[inline]
pub const fn within_range_u32(v: u32, target: u32, margin: u32) -> bool {
    let lo = target.saturating_sub(margin);
    let hi = target.saturating_add(margin);
    v >= lo && v <= hi
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdep_pext_roundtrip_and_spec_example() {
        let mask = repeat_u32(0x0f0f_0f0f);
        assert_eq!(mask, 0x0f0f_0f0f_0f0f_0f0f);
        let encoded = pdep(0x1234_5678, mask);
        assert_eq!(encoded, 0x0102_0304_0506_0708);
        assert_eq!(pext(encoded, mask), 0x1234_5678);
        assert_eq!(pext(encoded | !mask, mask), 0x1234_5678);
    }

    #[test]
    fn within_range_handles_boundaries() {
        assert!(within_range_u32(100, 100, 1));
        assert!(within_range_u32(99, 100, 1));
        assert!(within_range_u32(101, 100, 1));
        assert!(!within_range_u32(98, 100, 1));
        assert!(!within_range_u32(102, 100, 1));
        assert!(within_range_u32(0, 0, 1));
        assert!(within_range_u32(u32::MAX, u32::MAX, 1));
    }
}
