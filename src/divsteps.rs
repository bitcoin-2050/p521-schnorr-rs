// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The inverse of a secret element by division steps, in a time that does not depend on it: Bernstein and Yang,
//! "Fast constant-time gcd computation and modular inversion" (TCHES 2019, IACR ePrint 2019/266).
//!
//! The names of the paper: f, odd at every step, is `odd`; g, which reaches zero, is `shrinking`. A step takes
//! `(delta, odd, shrinking)`. When delta is positive and `shrinking` is odd, it becomes
//! `(1 - delta, shrinking, (shrinking - odd) / 2)`; otherwise `(1 + delta, odd, (shrinking + s0 odd) / 2)`, s0 being
//! the low bit of `shrinking`. Theorem 11.2 of the paper: when `f^2 + 4 g^2 <= 5 * 2^(2d)` and `d >= 46`, g is zero
//! after `floor((49 d + 57) / 17)` steps. Here f = p and `0 <= g < p`, so d = 521 and 1505 steps are enough: 25
//! rounds of 62 make 1550.
//!
//! A round runs its 62 steps on the low words alone, and keeps the matrix T with
//! `2^62 (odd', shrinking') = T (odd, shrinking)`; then applies T to the whole numbers, and to their factors, which
//! hold `odd_factor x = odd` and `shrinking_factor x = shrinking` modulo p. At the end `odd` is 1 or -1, and the
//! inverse is `odd_factor` or its opposite. Zero gives zero, as it does by Fermat: `shrinking` is zero from the
//! start, `odd` stays p and `odd_factor` stays zero.
//!
//! The signer inverts the denominator of its nonce point, so every step runs the same instructions whatever the
//! values are: the choices are masks, and the number of rounds is fixed.

use crate::constant_time::Mask;
use crate::field::{FIELD_BYTES, FieldElement};
use crate::limb_layout::{low_byte, low_word};

/// Steps of a round: the matrix of 62 steps has entries of at most `2^62`, which fit in 64 signed bits.
const ROUND_STEPS: u32 = 62;
/// Rounds: 25 * 62 = 1550 steps, at least the 1505 of the bound for d = 521.
const ROUNDS: u32 = 25;
/// The steps of an inversion, which a test compares with the bound of the theorem.
pub const SECRET_INVERSION_STEPS: u32 = ROUNDS * ROUND_STEPS;
/// Limbs of a signed number: nine of 62 bits make 558, room for 521 bits, their sign, and what a sum adds.
const SIGNED_LIMBS: usize = 9;
const SIGNED_TOP_LIMB: usize = SIGNED_LIMBS - 1;
const SIGNED_LIMB_BITS: u32 = 62;
const SIGNED_LIMB_MASK: u64 = (1 << SIGNED_LIMB_BITS) - 1;
const WORD_TOP_BIT: u32 = 63;
const BITS_PER_BYTE: usize = 8;
/// p = 2^521 - 1: eight limbs of 62 ones, then 521 - 8 * 62 = 25 ones.
const PRIME_TOP_BITS: u32 = 25;
const PRIME: SignedNumber = SignedNumber {
    limbs: [
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        SIGNED_LIMB_MASK.cast_signed(),
        (1 << PRIME_TOP_BITS) - 1,
    ],
};

/// A number of limbs of 62 bits, the lowest first: the low ones from 0 to `2^62 - 1`, the top one signed.
#[derive(Clone, Copy)]
struct SignedNumber {
    limbs: [i64; SIGNED_LIMBS],
}

/// The matrix of a round: `2^62 odd' = odd_from_odd odd + odd_from_shrinking shrinking`, and the same for
/// `shrinking'`.
struct Transition {
    odd_from_odd: i64,
    odd_from_shrinking: i64,
    shrinking_from_odd: i64,
    shrinking_from_shrinking: i64,
}

/// The low 62 bits of a sum, as a limb.
fn low_limb(sum: i128) -> i64 {
    (low_word(sum.cast_unsigned()) & SIGNED_LIMB_MASK).cast_signed()
}

/// A sum known to fit in 64 signed bits, as a top limb.
fn top_limb(sum: i128) -> i64 {
    low_word(sum.cast_unsigned()).cast_signed()
}

/// What the steps of a round carry from one to the next: delta, the low words, and the matrix so far.
struct StepState {
    delta: u64,
    odd: u64,
    shrinking: u64,
    odd_from_odd: u64,
    odd_from_shrinking: u64,
    shrinking_from_odd: u64,
    shrinking_from_shrinking: u64,
}

impl StepState {
    /// One step on the low words. After i steps, the low `64 - i` bits of both are right, and a step reads bit 0
    /// only. The words wrap: they hold signed numbers modulo `2^64`.
    ///
    /// Both masks hide their bit from the optimiser, as every [`Mask`] does: when it saw that they take two values,
    /// it put a jump here on x86-64, and the time told the element.
    fn step(&mut self) {
        let is_odd = Mask::from_bit(self.shrinking & 1);
        let is_delta_positive = Mask::from_bit(self.delta.wrapping_neg() >> WORD_TOP_BIT);
        let swaps = is_odd.and(is_delta_positive);
        let odd = swaps.select(self.shrinking, self.odd);
        let shrinking = swaps.select(self.odd.wrapping_neg(), self.shrinking);
        let odd_from_odd = swaps.select(self.shrinking_from_odd, self.odd_from_odd);
        let odd_from_shrinking =
            swaps.select(self.shrinking_from_shrinking, self.odd_from_shrinking);
        let shrinking_from_odd =
            swaps.select(self.odd_from_odd.wrapping_neg(), self.shrinking_from_odd);
        let shrinking_from_shrinking = swaps.select(
            self.odd_from_shrinking.wrapping_neg(),
            self.shrinking_from_shrinking,
        );
        self.delta = swaps
            .select(self.delta.wrapping_neg(), self.delta)
            .wrapping_add(1);
        self.odd = odd;
        self.shrinking = shrinking.wrapping_add(is_odd.select(odd, 0)) >> 1;
        self.odd_from_odd = odd_from_odd << 1;
        self.odd_from_shrinking = odd_from_shrinking << 1;
        self.shrinking_from_odd = shrinking_from_odd.wrapping_add(is_odd.select(odd_from_odd, 0));
        self.shrinking_from_shrinking =
            shrinking_from_shrinking.wrapping_add(is_odd.select(odd_from_shrinking, 0));
    }
}

/// The 62 steps of a round on the low words; returns delta after them, and the matrix.
fn run_round(delta: i64, odd_low: i64, shrinking_low: i64) -> (i64, Transition) {
    let mut state = StepState {
        delta: delta.cast_unsigned(),
        odd: odd_low.cast_unsigned(),
        shrinking: shrinking_low.cast_unsigned(),
        odd_from_odd: 1,
        odd_from_shrinking: 0,
        shrinking_from_odd: 0,
        shrinking_from_shrinking: 1,
    };
    let mut step = 0;
    while step < ROUND_STEPS {
        state.step();
        step += 1;
    }
    let matrix = Transition {
        odd_from_odd: state.odd_from_odd.cast_signed(),
        odd_from_shrinking: state.odd_from_shrinking.cast_signed(),
        shrinking_from_odd: state.shrinking_from_odd.cast_signed(),
        shrinking_from_shrinking: state.shrinking_from_shrinking.cast_signed(),
    };
    (state.delta.cast_signed(), matrix)
}

/// `(first, second) = T (first, second) / 2^62`, exactly: the matrix makes the low 62 bits of both sums zero. A
/// product of a limb and an entry is below `2^124`, and two of them with the carry stay below `2^126`.
fn apply_to_pair(first: &mut SignedNumber, second: &mut SignedNumber, matrix: &Transition) {
    let mut first_sum = 0_i128;
    let mut second_sum = 0_i128;
    let mut i = 0;
    while i < SIGNED_LIMBS {
        let (first_limb, second_limb) = (i128::from(first.limbs[i]), i128::from(second.limbs[i]));
        first_sum += i128::from(matrix.odd_from_odd) * first_limb
            + i128::from(matrix.odd_from_shrinking) * second_limb;
        second_sum += i128::from(matrix.shrinking_from_odd) * first_limb
            + i128::from(matrix.shrinking_from_shrinking) * second_limb;
        if i > 0 {
            first.limbs[i - 1] = low_limb(first_sum);
            second.limbs[i - 1] = low_limb(second_sum);
        }
        first_sum >>= SIGNED_LIMB_BITS;
        second_sum >>= SIGNED_LIMB_BITS;
        i += 1;
    }
    first.limbs[SIGNED_TOP_LIMB] = top_limb(first_sum);
    second.limbs[SIGNED_TOP_LIMB] = top_limb(second_sum);
}

impl SignedNumber {
    const ZERO: Self = Self {
        limbs: [0; SIGNED_LIMBS],
    };

    /// "Yes" when the number is below zero.
    fn negative_mask(&self) -> Mask {
        Mask::from_bit(self.limbs[SIGNED_TOP_LIMB].cast_unsigned() >> WORD_TOP_BIT)
    }

    /// `self + sign p` when the mask is yes, `self` otherwise, sign being 1 or -1; the low limbs are
    /// brought back to 62 bits.
    fn add_prime_if(&mut self, mask: Mask, sign: i64) {
        let mut carry = 0_i64;
        let mut i = 0;
        while i < SIGNED_LIMBS {
            let masked_prime = mask.select(PRIME.limbs[i].cast_unsigned(), 0).cast_signed();
            let limb = self.limbs[i] + sign * masked_prime + carry;
            if i < SIGNED_TOP_LIMB {
                self.limbs[i] = (limb.cast_unsigned() & SIGNED_LIMB_MASK).cast_signed();
                carry = limb >> SIGNED_LIMB_BITS;
            } else {
                self.limbs[i] = limb;
            }
            i += 1;
        }
    }

    /// From `(-p, 2p)` to `[0, p)`.
    fn bring_below_prime(&mut self) {
        self.add_prime_if(self.negative_mask(), 1);
        let mut less = *self;
        less.add_prime_if(Mask::from_bit(1), -1);
        *self = Self::select(less.negative_mask(), self, &less);
    }

    /// `p - self`, for self from 0 to p - 1.
    fn opposite_modulo_prime(&self) -> Self {
        let mut opposite = Self::ZERO;
        let mut i = 0;
        while i < SIGNED_LIMBS {
            opposite.limbs[i] = -self.limbs[i];
            i += 1;
        }
        opposite.add_prime_if(Mask::from_bit(1), 1);
        opposite
    }

    /// `if_yes` or `if_no`, limb by limb, without a branch.
    fn select(mask: Mask, if_yes: &Self, if_no: &Self) -> Self {
        let mut selected = Self::ZERO;
        let mut i = 0;
        while i < SIGNED_LIMBS {
            let chosen = mask.select(
                if_yes.limbs[i].cast_unsigned(),
                if_no.limbs[i].cast_unsigned(),
            );
            selected.limbs[i] = chosen.cast_signed();
            i += 1;
        }
        selected
    }

    /// The number of 66 big-endian bytes.
    fn from_bytes(bytes: &[u8; FIELD_BYTES]) -> Self {
        let mut number = Self::ZERO;
        let mut position = 0;
        while position < FIELD_BYTES {
            let byte = u64::from(bytes[FIELD_BYTES - 1 - position]);
            let bit_position = BITS_PER_BYTE * position;
            let limb_index = bit_position / SIGNED_LIMB_BITS as usize;
            let offset_bits = bit_position % SIGNED_LIMB_BITS as usize;
            number.limbs[limb_index] |= ((byte << offset_bits) & SIGNED_LIMB_MASK).cast_signed();
            let spans_next_limb = offset_bits + BITS_PER_BYTE > SIGNED_LIMB_BITS as usize;
            if spans_next_limb && limb_index < SIGNED_TOP_LIMB {
                number.limbs[limb_index + 1] |=
                    (byte >> (SIGNED_LIMB_BITS as usize - offset_bits)).cast_signed();
            }
            position += 1;
        }
        number
    }

    /// The 66 big-endian bytes of a number from 0 to p - 1.
    fn to_bytes(self) -> [u8; FIELD_BYTES] {
        let mut bytes = [0; FIELD_BYTES];
        let mut position = 0;
        while position < FIELD_BYTES {
            let bit_position = BITS_PER_BYTE * position;
            let limb_index = bit_position / SIGNED_LIMB_BITS as usize;
            let offset_bits = bit_position % SIGNED_LIMB_BITS as usize;
            let mut byte_bits = self.limbs[limb_index].cast_unsigned() >> offset_bits;
            let spans_next_limb = offset_bits + BITS_PER_BYTE > SIGNED_LIMB_BITS as usize;
            if spans_next_limb && limb_index < SIGNED_TOP_LIMB {
                byte_bits |= self.limbs[limb_index + 1].cast_unsigned()
                    << (SIGNED_LIMB_BITS as usize - offset_bits);
            }
            bytes[FIELD_BYTES - 1 - position] = low_byte(byte_bits);
            position += 1;
        }
        bytes
    }
}

/// The multiple of p that makes the low 62 bits of `first_weight first + second_weight second + multiple p` zero:
/// since `p = -1` modulo `2^62`, it is the low 62 bits of the sum without it.
fn multiple_of_prime(
    first_weight: i64,
    first_low: u64,
    second_weight: i64,
    second_low: u64,
) -> u64 {
    let first_product = first_weight.cast_unsigned().wrapping_mul(first_low);
    let second_product = second_weight.cast_unsigned().wrapping_mul(second_low);
    first_product.wrapping_add(second_product) & SIGNED_LIMB_MASK
}

/// `(odd_factor, shrinking_factor) = T (odd_factor, shrinking_factor) / 2^62` modulo p, for factors from 0 to
/// p - 1: the multiple of p that `multiple_of_prime` gives is added to each sum, which divides it exactly. A sum
/// of three products below `2^124` stays below `2^126`. The results lie in `(-p, 2p)`, and are brought back below p.
fn apply_modulo_prime(
    odd_factor: &mut SignedNumber,
    shrinking_factor: &mut SignedNumber,
    matrix: &Transition,
) {
    let odd_low = odd_factor.limbs[0].cast_unsigned();
    let shrinking_low = shrinking_factor.limbs[0].cast_unsigned();
    let odd_multiple = multiple_of_prime(
        matrix.odd_from_odd,
        odd_low,
        matrix.odd_from_shrinking,
        shrinking_low,
    );
    let shrinking_multiple = multiple_of_prime(
        matrix.shrinking_from_odd,
        odd_low,
        matrix.shrinking_from_shrinking,
        shrinking_low,
    );
    let mut odd_sum = 0_i128;
    let mut shrinking_sum = 0_i128;
    let mut i = 0;
    while i < SIGNED_LIMBS {
        let odd_limb = i128::from(odd_factor.limbs[i]);
        let shrinking_limb = i128::from(shrinking_factor.limbs[i]);
        let prime_limb = i128::from(PRIME.limbs[i]);
        odd_sum += i128::from(matrix.odd_from_odd) * odd_limb
            + i128::from(matrix.odd_from_shrinking) * shrinking_limb
            + i128::from(odd_multiple) * prime_limb;
        shrinking_sum += i128::from(matrix.shrinking_from_odd) * odd_limb
            + i128::from(matrix.shrinking_from_shrinking) * shrinking_limb
            + i128::from(shrinking_multiple) * prime_limb;
        if i > 0 {
            odd_factor.limbs[i - 1] = low_limb(odd_sum);
            shrinking_factor.limbs[i - 1] = low_limb(shrinking_sum);
        }
        odd_sum >>= SIGNED_LIMB_BITS;
        shrinking_sum >>= SIGNED_LIMB_BITS;
        i += 1;
    }
    odd_factor.limbs[SIGNED_TOP_LIMB] = top_limb(odd_sum);
    shrinking_factor.limbs[SIGNED_TOP_LIMB] = top_limb(shrinking_sum);
    odd_factor.bring_below_prime();
    shrinking_factor.bring_below_prime();
}

/// The factor of `odd`, or its opposite when `odd` is -1, without a branch.
fn signed_by(odd_factor: &SignedNumber, odd: &SignedNumber) -> SignedNumber {
    SignedNumber::select(
        odd.negative_mask(),
        &odd_factor.opposite_modulo_prime(),
        odd_factor,
    )
}

/// The inverse of a nonzero element; zero gives zero. The same instructions for every element.
#[must_use]
pub fn invert_secret(element: &FieldElement) -> FieldElement {
    let mut odd = PRIME;
    let mut shrinking = SignedNumber::from_bytes(&element.to_bytes());
    let mut odd_factor = SignedNumber::ZERO;
    let mut shrinking_factor = SignedNumber::ZERO;
    shrinking_factor.limbs[0] = 1;
    let mut delta = 1;
    let mut round = 0;
    while round < ROUNDS {
        let (next_delta, matrix) = run_round(delta, odd.limbs[0], shrinking.limbs[0]);
        delta = next_delta;
        apply_to_pair(&mut odd, &mut shrinking, &matrix);
        apply_modulo_prime(&mut odd_factor, &mut shrinking_factor, &matrix);
        round += 1;
    }
    // `odd` is 1 or -1 now, or p for zero, whose factor is zero.
    let inverse = signed_by(&odd_factor, &odd);
    FieldElement::from_trusted_bytes(&inverse.to_bytes())
}
