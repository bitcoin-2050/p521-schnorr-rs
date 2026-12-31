// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! `k G` for a secret k, in a time that does not depend on it.
//!
//! Digits: Joye and Tunstall, "Exponent recoding and regular exponentiation algorithms" (AFRICACRYPT
//! 2009). An odd k is a sum of `d_i 16^i` where every `d_i` is odd, from -15 to 15: each step takes
//! `d_i = (k mod 32) - 16` and turns k into `(k >> 4) | 1`. No digit is ever zero, so there are always
//! 131 points to sum. An even k is replaced by `n - k`, which is odd, and the result by its opposite.
//!
//! Additions: the point of the first digit starts the sum, and the next 129 are added with the mixed
//! formula of `point.rs` (madd-2007-bl), which has no branch. It is wrong only for a point added to
//! itself, to its opposite or to infinity, and none of these can come before the last digit: after i
//! digits the sum is `S = d_0 + d_1 16 + ... + d_(i-1) 16^(i-1)`, odd and below `16^i` in absolute
//! value, and the next term is `d_i 16^i`, at least `16^i`. So `S + d_i 16^i` and `S - d_i 16^i` are
//! neither zero nor as large as `16^130 = 2^520`, which is below n: no multiple of n. The last digit can
//! meet such a case: for `k = 2^521 - n`, the sum before it is the very point it adds. It is added with
//! a formula that is right for every pair of points: Renes, Costello and Batina, "Complete addition
//! formulas for prime order elliptic curves" (EUROCRYPT 2016, IACR ePrint 2015/1060), Algorithm 5, for
//! a = -3 and a second point in affine form, where `(X : Y : Z)` stands for `(X/Z, Y/Z)`.
//!
//! Tables: each step reads the 8 points of its window and keeps one with masks, so the addresses do not
//! depend on the digit.

use crate::constant_time::Mask;
use crate::curve::CURVE_B;
use crate::divsteps::invert_secret;
use crate::field::FieldElement;
use crate::point::{AffinePoint, JacobianPoint};
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::tables::{SIGNING_ENTRIES, SIGNING_TABLE, SIGNING_WINDOW_BITS, SIGNING_WINDOW_COUNT};

/// 64-bit words for the 66 bytes of a scalar.
const RECODING_WORDS: usize = 9;
const WORD_BITS: usize = 64;
const WORD_BYTES: usize = 8;
/// The position of the highest bit of a word.
const WORD_TOP_BIT: u32 = 63;
/// The five low bits a digit comes from, and the 16 that centers it.
const DIGIT_SOURCE_MASK: u64 = (1 << (SIGNING_WINDOW_BITS + 1)) - 1;
const DIGIT_OFFSET: u64 = 1 << SIGNING_WINDOW_BITS;
/// The window of the last digit, the only one added with the complete formula.
const LAST_WINDOW: usize = SIGNING_WINDOW_COUNT - 1;

/// A point `(X : Y : Z)`.
pub(crate) struct ProjectivePoint {
    pub(crate) x_numerator: FieldElement,
    pub(crate) y_numerator: FieldElement,
    pub(crate) z_denominator: FieldElement,
}

impl ProjectivePoint {
    /// The point of the Jacobian `(X : Y : Z)`, which stands for `(X/Z^2, Y/Z^3)`: `(X Z : Y : Z^3)`.
    fn from_jacobian(point: &JacobianPoint) -> Self {
        let z_squared = point.z_denominator.square();
        Self {
            x_numerator: point.x_numerator.mul(&point.z_denominator),
            y_numerator: point.y_numerator,
            z_denominator: z_squared.mul(&point.z_denominator),
        }
    }

    /// `self + other`. The numbers are the steps of Algorithm 5.
    fn add_affine(&self, other: &AffinePoint) -> Self {
        let (other_x, other_y) = (&other.x_coordinate, &other.y_coordinate);
        let x_product = self.x_numerator.mul(other_x); // 1
        let y_product = self.y_numerator.mul(other_y); // 2
        let other_sum = other_x.add(other_y); // 3
        let own_sum = self.x_numerator.add(&self.y_numerator); // 4
        let mixed_product = other_sum // 5 to 7
            .mul(&own_sum)
            .sub(&x_product.add(&y_product));
        let y_with_z = other_y.mul(&self.z_denominator).add(&self.y_numerator); // 8, 9
        let cross_x = other_x.mul(&self.z_denominator).add(&self.x_numerator); // 10, 11
        let x_term = cross_x // 12 to 15
            .sub(&CURVE_B.mul(&self.z_denominator))
            .mul_small(3);
        let z_partial = y_product.sub(&x_term); // 16
        let x_partial = y_product.add(&x_term); // 17
        let three_z = self.z_denominator.mul_small(3); // 19, 20
        let y_term = CURVE_B // 18, 21 to 24
            .mul(&cross_x)
            .sub(&three_z)
            .sub(&x_product)
            .mul_small(3);
        let x_factor = x_product.mul_small(3).sub(&three_z); // 25 to 27
        Self {
            x_numerator: mixed_product.mul(&x_partial).sub(&y_with_z.mul(&y_term)), // 28, 32, 33
            y_numerator: x_partial.mul(&z_partial).add(&x_factor.mul(&y_term)),     // 29 to 31
            z_denominator: y_with_z.mul(&z_partial).add(&mixed_product.mul(&x_factor)), // 34 to 36
        }
    }

    /// The affine form of the sum, which is public; nothing for infinity, whose inverse of Z is zero
    /// and gives (0, 0), a point that is not on the curve. The test also catches a faulty processor. Z
    /// still says something of the nonce: it is inverted by division steps, in a time that does not
    /// depend on it (`divsteps.rs`), which takes a third of the time of the 524 squarings of Fermat.
    pub(crate) fn to_affine(&self) -> Option<AffinePoint> {
        let z_inverse = invert_secret(&self.z_denominator);
        AffinePoint::from_coordinates(
            self.x_numerator.mul(&z_inverse),
            self.y_numerator.mul(&z_inverse),
        )
    }
}

/// The bytes of a scalar as 64-bit words, the lowest first.
fn recoding_words(bytes: &[u8; SCALAR_BYTES]) -> [u64; RECODING_WORDS] {
    let mut words = [0; RECODING_WORDS];
    let mut position = 0;
    while position < SCALAR_BYTES {
        let byte = u64::from(bytes[SCALAR_BYTES - 1 - position]);
        words[position / WORD_BYTES] |= byte << (8 * (position % WORD_BYTES));
        position += 1;
    }
    words
}

/// The next digit, as a 64-bit word where a negative number wraps, and the step to the one after.
fn next_digit(remaining: &mut [u64; RECODING_WORDS]) -> u64 {
    let low_bits = remaining[0] & DIGIT_SOURCE_MASK;
    let mut i = 0;
    while i < RECODING_WORDS {
        let next_word = if i + 1 < RECODING_WORDS {
            remaining[i + 1]
        } else {
            0
        };
        remaining[i] = (remaining[i] >> SIGNING_WINDOW_BITS)
            | (next_word << (WORD_BITS - SIGNING_WINDOW_BITS));
        i += 1;
    }
    remaining[0] |= 1;
    low_bits.wrapping_sub(DIGIT_OFFSET)
}

/// The point of a digit: every point of the window is read, the one of `|digit|` is kept, and its y is
/// negated when the digit is negative.
fn select_entry(window_index: usize, digit: u64) -> AffinePoint {
    let sign_bit = digit >> WORD_TOP_BIT;
    let is_negative = Mask::from_bit(sign_bit);
    let absolute = is_negative.select(digit.wrapping_neg(), digit);
    let wanted_index = absolute.wrapping_sub(1) >> 1;
    let mut x_coordinate = FieldElement::ZERO;
    let mut y_coordinate = FieldElement::ZERO;
    let mut candidate_index = 0;
    let mut i = 0;
    while i < SIGNING_ENTRIES {
        let candidate = &SIGNING_TABLE[window_index * SIGNING_ENTRIES + i];
        let is_wanted = Mask::if_zero(candidate_index ^ wanted_index);
        x_coordinate = FieldElement::select(is_wanted, &candidate.x_coordinate, &x_coordinate);
        y_coordinate = FieldElement::select(is_wanted, &candidate.y_coordinate, &y_coordinate);
        candidate_index += 1;
        i += 1;
    }
    AffinePoint {
        x_coordinate,
        y_coordinate: y_coordinate.negate_if(is_negative),
    }
}

/// `k G`, for a secret k from 1 to n - 1. No such k gives infinity: nothing means that the processor or the memory
/// failed. Zero is for the caller to look for: it gives -G here.
#[must_use]
pub fn multiply_generator_secret(scalar: &Scalar) -> Option<AffinePoint> {
    #[cfg(test)]
    if crate::failing_machine::does_this_product_fail() {
        return None;
    }
    let is_even = scalar.odd_mask().negate();
    let odd_scalar = Scalar::select(is_even, &scalar.negate(), scalar);
    let mut remaining = recoding_words(&odd_scalar.to_bytes());
    let mut sum = select_entry(0, next_digit(&mut remaining)).to_jacobian();
    let mut window_index = 1;
    while window_index < LAST_WINDOW {
        let entry = select_entry(window_index, next_digit(&mut remaining));
        sum = sum.add_affine_unchecked(&entry);
        window_index += 1;
    }
    // The last digit is what remains, always 1. The number is below 2^521, so that after 130 windows of 4 bits only its
    // bit 520 is left, and the recoding sets it.
    let last_entry = select_entry(LAST_WINDOW, remaining[0] & DIGIT_SOURCE_MASK);
    let mut total = ProjectivePoint::from_jacobian(&sum).add_affine(&last_entry);
    total.y_numerator = total.y_numerator.negate_if(is_even);
    total.to_affine()
}
