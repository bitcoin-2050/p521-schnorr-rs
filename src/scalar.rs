// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Arithmetic modulo n, the order of the base point (SEC 2 v2.0, section 2.6.1).
//!
//! A scalar is always reduced: nine limbs of 58 bits that hold a number below n. Since
//! `n = 2^521 - d` with d of 259 bits, `2^521 = d` modulo n: a wide number `low + 2^521 high` becomes
//! `low + high d`, 262 bits shorter. Three such folds bring any product of two scalars below
//! `2^521`, and one subtraction of n, kept or dropped by a mask, finishes.
//!
//! No sequence of operations depends on a value: these functions serve the secrets of the signer.

use crate::constant_time::Mask;
use crate::curve::{COMPLEMENT_LIMB_COUNT, ORDER_COMPLEMENT_LIMBS, ORDER_LIMBS};
use crate::kept::Wipe;
use crate::limb_layout::{
    LIMB_BITS, LIMB_COUNT, LIMB_MASK, NUMBER_BYTES, TOP_LIMB, TOP_LIMB_BITS, TOP_LIMB_MASK,
    bytes_from_limbs, limbs_from_bytes, low_word, wide_product,
};
use crate::wipe::wipe_words;

/// Bytes of a scalar.
pub const SCALAR_BYTES: usize = NUMBER_BYTES;
/// The longest number the reduction reads: 1040 bits.
pub const WIDE_INPUT_MAX_BYTES: usize = 130;

/// Limbs of a wide number: a product of two scalars has at most 1042 bits, and 18 * 58 = 1044.
const WIDE_LIMB_COUNT: usize = 2 * LIMB_COUNT;
/// Limbs of the part of a wide number from bit 521 up: 1044 - 521 = 523 bits.
const HIGH_PART_LIMB_COUNT: usize = 10;
/// The folds that bring a product below `2^521`: 1042, 781, 522, then 521 bits.
const FOLD_COUNT: usize = 3;
/// The position of the highest bit of a word.
const WORD_TOP_BIT: u32 = 63;

/// A number modulo n, below n. It may be a secret: it cannot be printed or compared with `==`.
#[derive(Clone)]
pub struct Scalar {
    limbs: [u64; LIMB_COUNT],
}

impl Wipe for Scalar {
    fn wipe(&mut self) {
        wipe_words(&mut self.limbs);
    }
}

impl Scalar {
    /// 0.
    pub const ZERO: Self = Self {
        limbs: [0; LIMB_COUNT],
    };
    /// 1.
    pub const ONE: Self = Self {
        limbs: [1, 0, 0, 0, 0, 0, 0, 0, 0],
    };

    /// Reads 66 bytes, or nothing when they are n or more: a number received is never reduced. Only
    /// the answer is revealed, so a secret key can be read with it.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SCALAR_BYTES]) -> Option<Self> {
        // The first byte of a number below 2^521 is 0 or 1.
        let has_no_extra_bit = Mask::if_zero(u64::from(bytes[0] >> 1));
        let limbs = limbs_from_bytes(bytes);
        let (_, borrow) = subtract_limbs(&limbs, &ORDER_LIMBS);
        let is_below_order = Mask::from_bit(borrow);
        if has_no_extra_bit.and(is_below_order).is_yes() {
            Some(Self { limbs })
        } else {
            None
        }
    }

    /// Reads a number of at most [`WIDE_INPUT_MAX_BYTES`] bytes and reduces it modulo n.
    #[must_use]
    pub fn from_bytes_reduced(bytes: &[u8]) -> Self {
        Self::reduce_wide(&limbs_from_bytes(bytes))
    }

    /// The 66 bytes of the scalar.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SCALAR_BYTES] {
        bytes_from_limbs(&self.limbs)
    }

    fn zero_mask(&self) -> Mask {
        let mut any_bit = 0;
        let mut i = 0;
        while i < LIMB_COUNT {
            any_bit |= self.limbs[i];
            i += 1;
        }
        Mask::if_zero(any_bit)
    }

    /// Whether the scalar is zero. Reveals the answer.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.zero_mask().is_yes()
    }

    /// Whether the scalar is odd, as a mask.
    pub(crate) fn odd_mask(&self) -> Mask {
        Mask::from_bit(self.limbs[0] & 1)
    }

    /// `self + other` modulo n. The sum is below 2n, below `2^522`: it fits, and one subtraction of n
    /// is enough.
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let mut limbs = [0; LIMB_COUNT];
        let mut carry = 0;
        let mut i = 0;
        while i < LIMB_COUNT {
            let limb_sum = self.limbs[i] + other.limbs[i] + carry;
            limbs[i] = limb_sum & LIMB_MASK;
            carry = limb_sum >> LIMB_BITS;
            i += 1;
        }
        Self {
            limbs: subtract_order_once(&limbs),
        }
    }

    /// `-self` modulo n. `n - 0 = n` is not reduced, so zero is put back by a mask.
    #[must_use]
    pub fn negate(&self) -> Self {
        let (difference, _) = subtract_limbs(&ORDER_LIMBS, &self.limbs);
        Self {
            limbs: self
                .zero_mask()
                .select_words(&Self::ZERO.limbs, &difference),
        }
    }

    /// `self * other` modulo n: 81 products into 18 columns, then the reduction.
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        let mut columns = [0; WIDE_LIMB_COUNT];
        let mut i = 0;
        while i < LIMB_COUNT {
            let mut other_index = 0;
            while other_index < LIMB_COUNT {
                columns[i + other_index] += wide_product(self.limbs[i], other.limbs[other_index]);
                other_index += 1;
            }
            i += 1;
        }
        Self::reduce_wide(&carry_wide_columns(&columns))
    }

    /// `if_yes` or `if_no`, without a branch.
    pub(crate) fn select(mask: Mask, if_yes: &Self, if_no: &Self) -> Self {
        Self {
            limbs: mask.select_words(&if_yes.limbs, &if_no.limbs),
        }
    }

    /// Reduces a wide number, in limbs of exactly 58 bits, modulo n.
    fn reduce_wide(wide: &[u64; WIDE_LIMB_COUNT]) -> Self {
        let mut folded = *wide;
        let mut fold = 0;
        while fold < FOLD_COUNT {
            folded = fold_at_bit_521(&folded);
            fold += 1;
        }
        let mut limbs = [0; LIMB_COUNT];
        let mut i = 0;
        while i < LIMB_COUNT {
            limbs[i] = folded[i];
            i += 1;
        }
        Self {
            limbs: subtract_order_once(&limbs),
        }
    }
}

/// `minuend - subtrahend`, and the final borrow: 1 when the subtrahend is the larger. A difference of
/// limbs below zero wraps in 64 bits: its top bit is the borrow, its low 58 bits the limb.
fn subtract_limbs(
    minuend: &[u64; LIMB_COUNT],
    subtrahend: &[u64; LIMB_COUNT],
) -> ([u64; LIMB_COUNT], u64) {
    let mut difference = [0; LIMB_COUNT];
    let mut borrow = 0;
    let mut i = 0;
    while i < LIMB_COUNT {
        let wrapped = minuend[i].wrapping_sub(subtrahend[i]).wrapping_sub(borrow);
        borrow = wrapped >> WORD_TOP_BIT;
        difference[i] = wrapped & LIMB_MASK;
        i += 1;
    }
    (difference, borrow)
}

/// Subtracts n from a number below 2n, unless it is already below n.
fn subtract_order_once(limbs: &[u64; LIMB_COUNT]) -> [u64; LIMB_COUNT] {
    let (difference, borrow) = subtract_limbs(limbs, &ORDER_LIMBS);
    Mask::from_bit(borrow).select_words(limbs, &difference)
}

/// Carries 128-bit columns into limbs of exactly 58 bits. They hold a number below `2^1044`: nothing
/// is left over.
fn carry_wide_columns(columns: &[u128; WIDE_LIMB_COUNT]) -> [u64; WIDE_LIMB_COUNT] {
    let mut limbs = [0; WIDE_LIMB_COUNT];
    let mut carry = 0;
    let mut i = 0;
    while i < WIDE_LIMB_COUNT {
        let column = columns[i] + carry;
        limbs[i] = low_word(column) & LIMB_MASK;
        carry = column >> LIMB_BITS;
        i += 1;
    }
    limbs
}

/// The bits of a wide number from bit 521 up. Bit 521 is bit 57 of limb 8, so each limb of the high
/// part takes the top bit of one limb and the 57 low bits of the next.
fn bits_from_521(wide: &[u64; WIDE_LIMB_COUNT]) -> [u64; HIGH_PART_LIMB_COUNT] {
    let mut high = [0; HIGH_PART_LIMB_COUNT];
    let mut i = 0;
    while i < HIGH_PART_LIMB_COUNT {
        let lower_index = TOP_LIMB + i;
        let upper_limb = if lower_index + 1 < WIDE_LIMB_COUNT {
            wide[lower_index + 1]
        } else {
            0
        };
        high[i] = (wide[lower_index] >> TOP_LIMB_BITS) | ((upper_limb & TOP_LIMB_MASK) << 1);
        i += 1;
    }
    high
}

/// One fold: the bits 0 to 520, plus the bits from 521 up times d. The same number modulo n.
fn fold_at_bit_521(wide: &[u64; WIDE_LIMB_COUNT]) -> [u64; WIDE_LIMB_COUNT] {
    let high = bits_from_521(wide);
    let mut columns = [0; WIDE_LIMB_COUNT];
    let mut i = 0;
    while i < TOP_LIMB {
        columns[i] = u128::from(wide[i]);
        i += 1;
    }
    columns[TOP_LIMB] = u128::from(wide[TOP_LIMB] & TOP_LIMB_MASK);
    i = 0;
    while i < HIGH_PART_LIMB_COUNT {
        let mut factor_index = 0;
        while factor_index < COMPLEMENT_LIMB_COUNT {
            columns[i + factor_index] +=
                wide_product(high[i], ORDER_COMPLEMENT_LIMBS[factor_index]);
            factor_index += 1;
        }
        i += 1;
    }
    carry_wide_columns(&columns)
}

/// What a memory that fails does to a scalar, and how it is seen.
impl Scalar {
    /// Whether each limb is below `2^58`, and the last one below `2^57`, as every scalar made here has them. A bit
    /// above is one that the memory changed: `to_bytes` may drop it, and `add` carries it.
    pub(crate) fn has_no_extra_bit(&self) -> bool {
        let mut extra_bits = self.limbs[TOP_LIMB] >> TOP_LIMB_BITS;
        let mut i = 0;
        while i < TOP_LIMB {
            extra_bits |= self.limbs[i] >> LIMB_BITS;
            i += 1;
        }
        Mask::if_zero(extra_bits).is_yes()
    }

    /// Flips one of the 576 bits of the limbs, those that a limb does not use included.
    #[cfg(test)]
    pub(crate) fn lose_a_bit(&mut self, bit: usize) {
        self.limbs[bit / 64] ^= 1 << (bit % 64);
    }
}
