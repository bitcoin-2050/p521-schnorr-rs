// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Numbers of 521 bits in nine words of 58 bits ("limbs"), shared by the field and the scalars.
//!
//! Limb `i` holds the bits `58 i` to `58 i + 57`: a number is the sum of `limbs[i] * 2^(58 i)`. The
//! top limb of a reduced number holds 57 bits. Only the position of a byte decides the work of the
//! conversions, never its value, so they serve secrets too.

/// Bytes of a 521-bit number, the first one weighing the most (SEC 1 v2.0, section 2.3.5).
pub const NUMBER_BYTES: usize = 66;
/// Limbs of an element of the field or of a scalar.
pub const LIMB_COUNT: usize = 9;
/// Bits of a limb.
pub(crate) const LIMB_BITS: u32 = 58;
pub(crate) const LIMB_MASK: u64 = (1 << LIMB_BITS) - 1;
/// The top limb of a reduced number: 521 - 8 * 58 bits.
pub(crate) const TOP_LIMB: usize = LIMB_COUNT - 1;
pub(crate) const TOP_LIMB_BITS: u32 = 57;
pub(crate) const TOP_LIMB_MASK: u64 = (1 << TOP_LIMB_BITS) - 1;

const BITS_PER_BYTE: usize = 8;

/// The low 64 bits of a 128-bit value.
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeps the low word on purpose: the caller carries the rest"
)]
#[inline]
pub(crate) const fn low_word(value: u128) -> u64 {
    value as u64
}

/// The low 8 bits of a word.
#[allow(
    clippy::cast_possible_truncation,
    reason = "keeps the low byte on purpose"
)]
pub(crate) const fn low_byte(value: u64) -> u8 {
    (value & 0xff) as u8
}

/// The product of two words, whole.
#[inline(always)]
#[allow(
    clippy::inline_always,
    reason = "two instructions of the kernels of the field"
)]
pub(crate) fn wide_product(left: u64, right: u64) -> u128 {
    u128::from(left) * u128::from(right)
}

/// Splits a big-endian number into limbs, the lowest first. Bits beyond the last limb are dropped:
/// the callers check, or know, that the number fits.
#[allow(
    clippy::cast_lossless,
    reason = "u64::from is not callable in a const fn"
)]
pub(crate) const fn limbs_from_bytes<const COUNT: usize>(bytes: &[u8]) -> [u64; COUNT] {
    let mut limbs = [0; COUNT];
    let mut position = 0;
    while position < bytes.len() {
        let byte = bytes[bytes.len() - 1 - position] as u64;
        let bit_position = BITS_PER_BYTE * position;
        let limb_index = bit_position / LIMB_BITS as usize;
        let offset_bits = bit_position % LIMB_BITS as usize;
        if limb_index < COUNT {
            limbs[limb_index] |= (byte << offset_bits) & LIMB_MASK;
        }
        let spans_next_limb = offset_bits + BITS_PER_BYTE > LIMB_BITS as usize;
        if spans_next_limb && limb_index + 1 < COUNT {
            limbs[limb_index + 1] |= byte >> (LIMB_BITS as usize - offset_bits);
        }
        position += 1;
    }
    limbs
}

/// Joins nine limbs, each below `2^58`, into 66 bytes.
pub(crate) fn bytes_from_limbs(limbs: &[u64; LIMB_COUNT]) -> [u8; NUMBER_BYTES] {
    let mut bytes = [0; NUMBER_BYTES];
    let mut position = 0;
    while position < NUMBER_BYTES {
        let bit_position = BITS_PER_BYTE * position;
        let limb_index = bit_position / LIMB_BITS as usize;
        let offset_bits = bit_position % LIMB_BITS as usize;
        let mut byte_bits = limbs[limb_index] >> offset_bits;
        let spans_next_limb = offset_bits + BITS_PER_BYTE > LIMB_BITS as usize;
        if spans_next_limb && limb_index + 1 < LIMB_COUNT {
            byte_bits |= limbs[limb_index + 1] << (LIMB_BITS as usize - offset_bits);
        }
        bytes[NUMBER_BYTES - 1 - position] = low_byte(byte_bits);
        position += 1;
    }
    bytes
}
