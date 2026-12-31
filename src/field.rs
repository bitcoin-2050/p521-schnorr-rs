// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Arithmetic modulo `p = 2^521 - 1`, the field of secp521r1 (SEC 2 v2.0, section 2.6.1).
//!
//! An element is nine limbs of 58 bits, and stands for its value modulo p. Since `2^521 = 1` and
//! `2^522 = 2` modulo p, a product of limbs i and j with `i + j >= 9` folds back onto column
//! `i + j - 9` with a factor 2, taken from a doubled copy of the right operand: the reduction costs
//! no multiplication. The six spare bits of a word let sums wait for one carry.
//!
//! The "tight" rule: limbs 0 to 7 are below `2^59` and limb 8 below `2^58`. Every function takes tight
//! elements and gives a tight one. Only the canonical form (encoding, comparison, parity) is fully
//! reduced.
//!
//! Every function runs the same instructions on the same memory whatever the values are, except
//! those whose comment says "public". The loops have an index, and the products are written line by
//! line, so that the tools that translate this file for a proof can read it.

use crate::constant_time::Mask;
use crate::limb_layout::{
    LIMB_BITS, LIMB_COUNT, LIMB_MASK, NUMBER_BYTES, TOP_LIMB, TOP_LIMB_BITS, TOP_LIMB_MASK,
    bytes_from_limbs, limbs_from_bytes, low_word, wide_product,
};

/// Bytes of an element of the field.
pub const FIELD_BYTES: usize = NUMBER_BYTES;

/// The bounds of a tight element.
const TIGHT_LIMB_BOUND: u64 = 1 << 59;
const TIGHT_TOP_LIMB_BOUND: u64 = 1 << 58;

/// The limbs of 4p, added before a subtraction so that no limb goes below zero: `2^60 - 4`, and
/// `2^59 - 4` for the top one, are above the bounds of a tight element.
const FOUR_P_LIMB: u64 = 4 * LIMB_MASK;
const FOUR_P_TOP_LIMB: u64 = 4 * TOP_LIMB_MASK;

/// The square root is a power of `2^519 = (p + 1) / 4`, since p = 3 modulo 4.
const SQUARE_ROOT_SQUARINGS: u32 = 519;

/// p is one byte `0x01` followed by 65 bytes `0xff`.
const PRIME_FIRST_BYTE: u8 = 0x01;
const PRIME_OTHER_BYTE: u8 = 0xff;

/// An element of the field.
#[derive(Clone, Copy)]
pub struct FieldElement {
    limbs: [u64; LIMB_COUNT],
}

impl FieldElement {
    /// 0.
    pub const ZERO: Self = Self {
        limbs: [0; LIMB_COUNT],
    };
    /// 1.
    pub const ONE: Self = Self::from_small(1);

    /// The element of a small number.
    #[allow(
        clippy::cast_lossless,
        reason = "u64::from is not callable in a const fn"
    )]
    #[must_use]
    pub const fn from_small(value: u32) -> Self {
        let mut limbs = [0; LIMB_COUNT];
        limbs[0] = value as u64;
        Self { limbs }
    }

    /// A constant of the crate, from bytes known to be below p.
    pub(crate) const fn from_trusted_bytes(bytes: &[u8]) -> Self {
        Self {
            limbs: limbs_from_bytes(bytes),
        }
    }

    /// Limbs that are already tight, or nothing: for the tests that reach the bounds.
    #[must_use]
    pub fn from_tight_limbs(limbs: [u64; LIMB_COUNT]) -> Option<Self> {
        let mut is_tight = limbs[TOP_LIMB] < TIGHT_TOP_LIMB_BOUND;
        let mut i = 0;
        while i < TOP_LIMB {
            is_tight = is_tight && limbs[i] < TIGHT_LIMB_BOUND;
            i += 1;
        }
        if is_tight { Some(Self { limbs }) } else { None }
    }

    /// The limbs as they are, the lowest first.
    #[must_use]
    pub fn limbs(&self) -> [u64; LIMB_COUNT] {
        self.limbs
    }

    /// The tight element of nine sums below `2^63`. Each limb keeps its low 58 bits (57 for the top
    /// one) and takes what the limb below had too much, less than `2^5`; what the top one had too
    /// much, less than `2^6`, goes to limb 0, since `2^521 = 1`. No carry waits for another.
    #[inline]
    fn from_sums(sums: &[u64; LIMB_COUNT]) -> Self {
        let mut limbs = [0; LIMB_COUNT];
        limbs[0] = (sums[0] & LIMB_MASK) + (sums[TOP_LIMB] >> TOP_LIMB_BITS);
        let mut i = 1;
        while i < TOP_LIMB {
            limbs[i] = (sums[i] & LIMB_MASK) + (sums[i - 1] >> LIMB_BITS);
            i += 1;
        }
        limbs[TOP_LIMB] = (sums[TOP_LIMB] & TOP_LIMB_MASK) + (sums[TOP_LIMB - 1] >> LIMB_BITS);
        Self { limbs }
    }

    /// `self + other`. Two tight limbs sum below `2^60`.
    #[inline]
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let mut sums = [0; LIMB_COUNT];
        let mut i = 0;
        while i < LIMB_COUNT {
            sums[i] = self.limbs[i] + other.limbs[i];
            i += 1;
        }
        Self::from_sums(&sums)
    }

    /// `self - other`, as `self + 4p - other`: no limb goes below zero, and none reaches `2^61`.
    #[inline]
    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        let mut sums = [0; LIMB_COUNT];
        let mut i = 0;
        while i < TOP_LIMB {
            sums[i] = self.limbs[i] + FOUR_P_LIMB - other.limbs[i];
            i += 1;
        }
        sums[TOP_LIMB] = self.limbs[TOP_LIMB] + FOUR_P_TOP_LIMB - other.limbs[TOP_LIMB];
        Self::from_sums(&sums)
    }

    /// `-self`.
    #[inline]
    #[must_use]
    pub fn negate(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// `2 self`.
    #[inline]
    #[must_use]
    pub fn double(&self) -> Self {
        self.add(self)
    }

    /// `factor * self`, for a public factor of at most 16: a limb below `2^59` stays below `2^63`.
    #[inline]
    #[must_use]
    pub fn mul_small(&self, factor: u64) -> Self {
        let mut sums = [0; LIMB_COUNT];
        let mut i = 0;
        while i < LIMB_COUNT {
            sums[i] = self.limbs[i] * factor;
            i += 1;
        }
        Self::from_sums(&sums)
    }

    /// The limb of the carry, which leaves it: its low 58 bits, once the column has been added. The carry
    /// keeps what is above.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "inlined, the carry stays in registers from one column to the next"
    )]
    fn take_limb(carry: &mut u128) -> u64 {
        let limb = low_word(*carry) & LIMB_MASK;
        *carry >>= LIMB_BITS;
        limb
    }

    /// The end of a carry, once the last column has been added: limb 8 keeps 57 bits, and what is above,
    /// less than `2^67`, goes back to limbs 0 and 1, since `2^521 = 1`. Limb 1 ends below `2^58 + 2^10`.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "inlined, the end of the carry of a product"
    )]
    fn finish_carry(mut limbs: [u64; LIMB_COUNT], carry: u128) -> Self {
        limbs[TOP_LIMB] = low_word(carry) & TOP_LIMB_MASK;
        let wrapped = (carry >> TOP_LIMB_BITS) + u128::from(limbs[0]);
        limbs[0] = low_word(wrapped) & LIMB_MASK;
        limbs[1] += low_word(wrapped >> LIMB_BITS);
        Self { limbs }
    }

    /// `self * other`. Column k takes the products of limbs i and j with `i + j = k`, and those with
    /// `i + j = k + 9` twice, from a doubled copy of the right operand. Written line by line, 81 products;
    /// each column goes into the carry as soon as it is summed, and every limb stays in a variable of its
    /// own. A limb is below `2^59` and a doubled one below `2^60`, so a column of nine products is below
    /// `2^123`, and the carry below `2^66`.
    #[cfg_attr(target_arch = "aarch64", inline(always))]
    #[cfg_attr(not(target_arch = "aarch64"), inline)]
    #[allow(
        clippy::inline_always,
        reason = "the 31 registers of 64-bit ARM hold a product and the formula around it"
    )]
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "81 products in a straight line, on purpose"
    )]
    pub fn mul(&self, other: &Self) -> Self {
        let left_0 = self.limbs[0];
        let left_1 = self.limbs[1];
        let left_2 = self.limbs[2];
        let left_3 = self.limbs[3];
        let left_4 = self.limbs[4];
        let left_5 = self.limbs[5];
        let left_6 = self.limbs[6];
        let left_7 = self.limbs[7];
        let left_8 = self.limbs[8];
        let right_0 = other.limbs[0];
        let right_1 = other.limbs[1];
        let right_2 = other.limbs[2];
        let right_3 = other.limbs[3];
        let right_4 = other.limbs[4];
        let right_5 = other.limbs[5];
        let right_6 = other.limbs[6];
        let right_7 = other.limbs[7];
        let right_8 = other.limbs[8];
        let twice_right_1 = right_1 << 1;
        let twice_right_2 = right_2 << 1;
        let twice_right_3 = right_3 << 1;
        let twice_right_4 = right_4 << 1;
        let twice_right_5 = right_5 << 1;
        let twice_right_6 = right_6 << 1;
        let twice_right_7 = right_7 << 1;
        let twice_right_8 = right_8 << 1;
        let mut carry = 0;
        carry += wide_product(left_0, right_0)
            + wide_product(left_1, twice_right_8)
            + wide_product(left_2, twice_right_7)
            + wide_product(left_3, twice_right_6)
            + wide_product(left_4, twice_right_5)
            + wide_product(left_5, twice_right_4)
            + wide_product(left_6, twice_right_3)
            + wide_product(left_7, twice_right_2)
            + wide_product(left_8, twice_right_1);
        let result_0 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_1)
            + wide_product(left_1, right_0)
            + wide_product(left_2, twice_right_8)
            + wide_product(left_3, twice_right_7)
            + wide_product(left_4, twice_right_6)
            + wide_product(left_5, twice_right_5)
            + wide_product(left_6, twice_right_4)
            + wide_product(left_7, twice_right_3)
            + wide_product(left_8, twice_right_2);
        let result_1 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_2)
            + wide_product(left_1, right_1)
            + wide_product(left_2, right_0)
            + wide_product(left_3, twice_right_8)
            + wide_product(left_4, twice_right_7)
            + wide_product(left_5, twice_right_6)
            + wide_product(left_6, twice_right_5)
            + wide_product(left_7, twice_right_4)
            + wide_product(left_8, twice_right_3);
        let result_2 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_3)
            + wide_product(left_1, right_2)
            + wide_product(left_2, right_1)
            + wide_product(left_3, right_0)
            + wide_product(left_4, twice_right_8)
            + wide_product(left_5, twice_right_7)
            + wide_product(left_6, twice_right_6)
            + wide_product(left_7, twice_right_5)
            + wide_product(left_8, twice_right_4);
        let result_3 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_4)
            + wide_product(left_1, right_3)
            + wide_product(left_2, right_2)
            + wide_product(left_3, right_1)
            + wide_product(left_4, right_0)
            + wide_product(left_5, twice_right_8)
            + wide_product(left_6, twice_right_7)
            + wide_product(left_7, twice_right_6)
            + wide_product(left_8, twice_right_5);
        let result_4 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_5)
            + wide_product(left_1, right_4)
            + wide_product(left_2, right_3)
            + wide_product(left_3, right_2)
            + wide_product(left_4, right_1)
            + wide_product(left_5, right_0)
            + wide_product(left_6, twice_right_8)
            + wide_product(left_7, twice_right_7)
            + wide_product(left_8, twice_right_6);
        let result_5 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_6)
            + wide_product(left_1, right_5)
            + wide_product(left_2, right_4)
            + wide_product(left_3, right_3)
            + wide_product(left_4, right_2)
            + wide_product(left_5, right_1)
            + wide_product(left_6, right_0)
            + wide_product(left_7, twice_right_8)
            + wide_product(left_8, twice_right_7);
        let result_6 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_7)
            + wide_product(left_1, right_6)
            + wide_product(left_2, right_5)
            + wide_product(left_3, right_4)
            + wide_product(left_4, right_3)
            + wide_product(left_5, right_2)
            + wide_product(left_6, right_1)
            + wide_product(left_7, right_0)
            + wide_product(left_8, twice_right_8);
        let result_7 = Self::take_limb(&mut carry);
        carry += wide_product(left_0, right_8)
            + wide_product(left_1, right_7)
            + wide_product(left_2, right_6)
            + wide_product(left_3, right_5)
            + wide_product(left_4, right_4)
            + wide_product(left_5, right_3)
            + wide_product(left_6, right_2)
            + wide_product(left_7, right_1)
            + wide_product(left_8, right_0);
        let limbs = [
            result_0, result_1, result_2, result_3, result_4, result_5, result_6, result_7, 0,
        ];
        Self::finish_carry(limbs, carry)
    }

    /// `self^2`. A product of two different limbs comes twice, so it is taken once with a doubled limb, and
    /// a folded one twice more: `4 a_i a_j`, from a limb as it is and one multiplied by four. 45 products;
    /// a column holds at most four products below `2^120` and one below `2^119`: it is below `2^123`.
    ///
    /// Always inlined, for the runs of squarings: called, each result goes through memory before the next one.
    #[inline(always)]
    #[allow(
        clippy::inline_always,
        reason = "a run of squarings keeps its limbs in registers"
    )]
    #[allow(
        clippy::too_many_lines,
        reason = "45 products in a straight line, on purpose"
    )]
    fn square_inlined(&self) -> Self {
        let limb_0 = self.limbs[0];
        let limb_1 = self.limbs[1];
        let limb_2 = self.limbs[2];
        let limb_3 = self.limbs[3];
        let limb_4 = self.limbs[4];
        let limb_5 = self.limbs[5];
        let limb_6 = self.limbs[6];
        let limb_7 = self.limbs[7];
        let limb_8 = self.limbs[8];
        let twice_0 = self.limbs[0] << 1;
        let twice_1 = self.limbs[1] << 1;
        let twice_2 = self.limbs[2] << 1;
        let twice_3 = self.limbs[3] << 1;
        let twice_5 = self.limbs[5] << 1;
        let twice_6 = self.limbs[6] << 1;
        let twice_7 = self.limbs[7] << 1;
        let twice_8 = self.limbs[8] << 1;
        let four_times_1 = self.limbs[1] << 2;
        let four_times_2 = self.limbs[2] << 2;
        let four_times_3 = self.limbs[3] << 2;
        let four_times_4 = self.limbs[4] << 2;
        let four_times_5 = self.limbs[5] << 2;
        let four_times_6 = self.limbs[6] << 2;
        let four_times_7 = self.limbs[7] << 2;
        let mut carry = 0;
        carry += wide_product(limb_0, limb_0)
            + wide_product(four_times_1, limb_8)
            + wide_product(four_times_2, limb_7)
            + wide_product(four_times_3, limb_6)
            + wide_product(four_times_4, limb_5);
        let result_0 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_1)
            + wide_product(four_times_2, limb_8)
            + wide_product(four_times_3, limb_7)
            + wide_product(four_times_4, limb_6)
            + wide_product(twice_5, limb_5);
        let result_1 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_2)
            + wide_product(limb_1, limb_1)
            + wide_product(four_times_3, limb_8)
            + wide_product(four_times_4, limb_7)
            + wide_product(four_times_5, limb_6);
        let result_2 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_3)
            + wide_product(twice_1, limb_2)
            + wide_product(four_times_4, limb_8)
            + wide_product(four_times_5, limb_7)
            + wide_product(twice_6, limb_6);
        let result_3 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_4)
            + wide_product(twice_1, limb_3)
            + wide_product(limb_2, limb_2)
            + wide_product(four_times_5, limb_8)
            + wide_product(four_times_6, limb_7);
        let result_4 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_5)
            + wide_product(twice_1, limb_4)
            + wide_product(twice_2, limb_3)
            + wide_product(four_times_6, limb_8)
            + wide_product(twice_7, limb_7);
        let result_5 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_6)
            + wide_product(twice_1, limb_5)
            + wide_product(twice_2, limb_4)
            + wide_product(limb_3, limb_3)
            + wide_product(four_times_7, limb_8);
        let result_6 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_7)
            + wide_product(twice_1, limb_6)
            + wide_product(twice_2, limb_5)
            + wide_product(twice_3, limb_4)
            + wide_product(twice_8, limb_8);
        let result_7 = Self::take_limb(&mut carry);
        carry += wide_product(twice_0, limb_8)
            + wide_product(twice_1, limb_7)
            + wide_product(twice_2, limb_6)
            + wide_product(twice_3, limb_5)
            + wide_product(limb_4, limb_4);
        let limbs = [
            result_0, result_1, result_2, result_3, result_4, result_5, result_6, result_7, 0,
        ];
        Self::finish_carry(limbs, carry)
    }

    /// `self^2`.
    ///
    /// Inlined in the formulas of the points on 64-bit ARM only: on x86-64, it would take the registers of the
    /// products beside it.
    #[cfg_attr(target_arch = "aarch64", inline(always))]
    #[cfg_attr(not(target_arch = "aarch64"), inline(never))]
    #[allow(
        clippy::inline_always,
        reason = "the 31 registers of 64-bit ARM hold a product and the formula around it"
    )]
    #[must_use]
    pub fn square(&self) -> Self {
        self.square_inlined()
    }

    /// `self^(2^count)`: `count` squarings in a row.
    #[must_use]
    pub fn square_repeatedly(&self, count: u32) -> Self {
        let mut running = *self;
        let mut i = 0;
        while i < count {
            running = running.square_inlined();
            i += 1;
        }
        running
    }

    /// The inverse of a nonzero element, `self^(p - 2)` by Fermat's little theorem; zero gives zero.
    /// p - 2 is 519 ones, a zero and a one in binary. The run of ones grows by doubling, 4, 8, up to
    /// 512, then 7 more: 524 squarings and 13 products, the same for every element.
    #[must_use]
    pub fn invert(&self) -> Self {
        let two_ones = self.square().mul(self);
        let three_ones = two_ones.square().mul(self);
        let four_ones = two_ones.square_repeatedly(2).mul(&two_ones);
        let seven_ones = four_ones.square_repeatedly(3).mul(&three_ones);
        let mut long_run = four_ones;
        let mut length = 4;
        while length < 512 {
            long_run = long_run.square_repeatedly(length).mul(&long_run);
            length *= 2;
        }
        let all_ones = long_run.square_repeatedly(7).mul(&seven_ones);
        all_ones.square_repeatedly(2).mul(self)
    }

    /// The limbs of the value below p: each below `2^58`, the top one below `2^57`. The first carry
    /// leaves at most 2 too much on limb 0; the second can bring back only one unit, onto a limb 0
    /// that is then below 3.
    fn canonical_limbs(&self) -> [u64; LIMB_COUNT] {
        let carried_once = ripple_carry(&self.limbs);
        let carried_twice = ripple_carry(&carried_once);
        turn_prime_into_zero(&carried_twice)
    }

    /// The only encoding of an element: 66 big-endian bytes, below p.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FIELD_BYTES] {
        bytes_from_limbs(&self.canonical_limbs())
    }

    /// Whether the element is zero. Reveals the answer.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        let canonical = self.canonical_limbs();
        let mut any_bit = 0;
        let mut i = 0;
        while i < LIMB_COUNT {
            any_bit |= canonical[i];
            i += 1;
        }
        Mask::if_zero(any_bit).is_yes()
    }

    /// Whether the value below p is odd. Reveals the answer.
    #[must_use]
    pub fn is_odd(&self) -> bool {
        self.canonical_limbs()[0] & 1 == 1
    }

    /// Whether two elements are equal modulo p. Reveals the answer.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        self.sub(other).is_zero()
    }

    /// `if_yes` or `if_no`, without a branch.
    #[must_use]
    pub fn select(mask: Mask, if_yes: &Self, if_no: &Self) -> Self {
        Self {
            limbs: mask.select_words(&if_yes.limbs, &if_no.limbs),
        }
    }

    /// `-self` when the mask is yes, `self` otherwise, without a branch.
    #[must_use]
    pub fn negate_if(&self, mask: Mask) -> Self {
        Self::select(mask, &self.negate(), self)
    }

    /// A square root of a public element, or nothing. The candidate is squared back to find out. The
    /// other root is its opposite.
    #[must_use]
    pub fn sqrt(&self) -> Option<Self> {
        let candidate = self.square_repeatedly(SQUARE_ROOT_SQUARINGS);
        if candidate.square().equals(self) {
            Some(candidate)
        } else {
            None
        }
    }

    /// Reads 66 public bytes, or nothing when they are p or more: a number is never reduced, so that
    /// an element has one encoding.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; FIELD_BYTES]) -> Option<Self> {
        if is_below_prime(bytes) {
            Some(Self::from_trusted_bytes(bytes))
        } else {
            None
        }
    }
}

/// One carry from limb 0 up to the top one, whose excess goes back to limb 0.
fn ripple_carry(limbs: &[u64; LIMB_COUNT]) -> [u64; LIMB_COUNT] {
    let mut carried = [0; LIMB_COUNT];
    let mut carry = 0;
    let mut i = 0;
    while i < TOP_LIMB {
        let limb_with_carry = limbs[i] + carry;
        carried[i] = limb_with_carry & LIMB_MASK;
        carry = limb_with_carry >> LIMB_BITS;
        i += 1;
    }
    let top_with_carry = limbs[TOP_LIMB] + carry;
    carried[TOP_LIMB] = top_with_carry & TOP_LIMB_MASK;
    carried[0] += top_with_carry >> TOP_LIMB_BITS;
    carried
}

/// Turns p itself into 0, and leaves every other number below `2^521` as it is: adding 1 goes past
/// bit 520 for p only, and what is left is then 0.
fn turn_prime_into_zero(limbs: &[u64; LIMB_COUNT]) -> [u64; LIMB_COUNT] {
    let mut plus_one = [0; LIMB_COUNT];
    let mut carry = 1;
    let mut i = 0;
    while i < TOP_LIMB {
        let limb_with_carry = limbs[i] + carry;
        plus_one[i] = limb_with_carry & LIMB_MASK;
        carry = limb_with_carry >> LIMB_BITS;
        i += 1;
    }
    let top_with_carry = limbs[TOP_LIMB] + carry;
    plus_one[TOP_LIMB] = top_with_carry & TOP_LIMB_MASK;
    let is_prime = Mask::from_bit(top_with_carry >> TOP_LIMB_BITS);
    is_prime.select_words(&plus_one, limbs)
}

/// Whether 66 public bytes are a number below p.
fn is_below_prime(bytes: &[u8; FIELD_BYTES]) -> bool {
    if bytes[0] != PRIME_FIRST_BYTE {
        return bytes[0] < PRIME_FIRST_BYTE;
    }
    let mut has_smaller_byte = false;
    let mut i = 1;
    while i < FIELD_BYTES {
        has_smaller_byte = has_smaller_byte || bytes[i] != PRIME_OTHER_BYTE;
        i += 1;
    }
    has_smaller_byte
}
