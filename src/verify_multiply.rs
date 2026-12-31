// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The multiplication of verification: `s G - e P`, for public values only.
//!
//! Strauss's method (Hankerson, Menezes and Vanstone, Guide to Elliptic Curve Cryptography, 2004,
//! Algorithm 3.48, with the digits of `wnaf.rs`): one run of doublings for all the scalars, and at each
//! place the additions their digits ask for. The challenge e has 256 bits, so 256 doublings are enough:
//! s is cut into chunks that each have a table (`tables.rs`).
//!
//! The additions are the unchecked ones of `point.rs`. A result with Z = 0 means either infinity or an
//! addition they cannot do: it is computed again with the checked ones, so the answer is always exact.

use crate::point::{AffinePoint, JacobianPoint};
use crate::tables::{
    CHUNK_BITS, CHUNK_COUNT, FULL_CHUNK_ENTRIES, FULL_CHUNK_WINDOW, TOP_CHUNK_WINDOW,
    VERIFICATION_TABLE,
};
use crate::wnaf::PublicNumber;

const CHUNK_WORDS: usize = CHUNK_BITS / 64;
/// The window of the digits of e, and the `2^(5 - 2)` odd multiples of P.
pub(crate) const POINT_WINDOW: usize = 5;
pub(crate) const POINT_TABLE_ENTRIES: usize = 1 << (POINT_WINDOW - 2);
/// Digits of a scalar of 256 bits: one more than its bits.
const DIGITS_PER_SCALAR: usize = 257;

/// What an addition does with the cases its formula leaves out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdditionMode {
    /// The fast formulas: such a case leaves Z = 0.
    Unchecked,
    /// Every case is right.
    Checked,
}

/// A sum in progress. Its first term is stored rather than added, so that the unchecked formulas
/// never see infinity.
#[derive(Clone, Copy)]
pub(crate) struct RunningSum {
    point: JacobianPoint,
    is_started: bool,
}

impl RunningSum {
    pub(crate) const EMPTY: Self = Self {
        point: JacobianPoint::INFINITY,
        is_started: false,
    };

    pub(crate) fn is_started(&self) -> bool {
        self.is_started
    }

    /// The sum: infinity when nothing was added.
    pub(crate) fn point(&self) -> JacobianPoint {
        self.point
    }

    pub(crate) fn double(&mut self) {
        if self.is_started {
            self.point = self.point.double();
        }
    }

    pub(crate) fn add(&mut self, term: &JacobianPoint, mode: AdditionMode) {
        self.point = if !self.is_started {
            *term
        } else if mode == AdditionMode::Checked {
            self.point.add_checked(term)
        } else {
            self.point.add_unchecked(term)
        };
        self.is_started = true;
    }

    pub(crate) fn add_affine(&mut self, term: &AffinePoint, mode: AdditionMode) {
        self.point = if !self.is_started {
            term.to_jacobian()
        } else if mode == AdditionMode::Checked {
            self.point.add_checked(&term.to_jacobian())
        } else {
            self.point.add_affine_unchecked(term)
        };
        self.is_started = true;
    }

    /// The addition a digit asks for, from the odd multiples of its point.
    pub(crate) fn add_multiple(
        &mut self,
        table: &[JacobianPoint; POINT_TABLE_ENTRIES],
        digit: i16,
        mode: AdditionMode,
    ) {
        if digit == 0 {
            return;
        }
        let entry = &table[odd_multiple_index(digit)];
        if digit > 0 {
            self.add(entry, mode);
        } else {
            self.add(&entry.negate(), mode);
        }
    }
}

/// The digits of the scalars and the multiples of -P.
struct MultiplicationPlan {
    point_table: [JacobianPoint; POINT_TABLE_ENTRIES],
    point_digits: [i16; DIGITS_PER_SCALAR],
    chunk_digits: [[i16; DIGITS_PER_SCALAR]; CHUNK_COUNT],
    digit_count: usize,
}

impl MultiplicationPlan {
    fn new(
        generator_scalar: &PublicNumber,
        point_scalar: &PublicNumber,
        multiplied_point: &AffinePoint,
    ) -> Self {
        let (point_digits, mut digit_count) = point_scalar.wnaf_digits(POINT_WINDOW);
        let mut chunk_digits = [[0; DIGITS_PER_SCALAR]; CHUNK_COUNT];
        let mut chunk_index = 0;
        while chunk_index < CHUNK_COUNT {
            let is_top_chunk = chunk_index + 1 == CHUNK_COUNT;
            let window = if is_top_chunk {
                TOP_CHUNK_WINDOW
            } else {
                FULL_CHUNK_WINDOW
            };
            let chunk = generator_scalar.slice(chunk_index * CHUNK_WORDS, CHUNK_WORDS);
            let (digits, chunk_digit_count) = chunk.wnaf_digits(window);
            chunk_digits[chunk_index] = digits;
            if chunk_digit_count > digit_count {
                digit_count = chunk_digit_count;
            }
            chunk_index += 1;
        }
        Self {
            point_table: odd_multiples(&multiplied_point.negate()),
            point_digits,
            chunk_digits,
            digit_count,
        }
    }

    /// The addition a chunk of s asks for at one place.
    fn add_chunk_term(
        &self,
        sum: &mut RunningSum,
        chunk_index: usize,
        position: usize,
        mode: AdditionMode,
    ) {
        let digit = self.chunk_digits[chunk_index][position];
        if digit == 0 {
            return;
        }
        let table_start = chunk_index * FULL_CHUNK_ENTRIES;
        let entry = &VERIFICATION_TABLE[table_start + odd_multiple_index(digit)];
        if digit > 0 {
            sum.add_affine(entry, mode);
        } else {
            sum.add_affine(&entry.negate(), mode);
        }
    }

    /// The run of doublings, from the highest digit down.
    fn run(&self, mode: AdditionMode) -> JacobianPoint {
        let mut sum = RunningSum::EMPTY;
        let mut position = self.digit_count;
        while position > 0 {
            position -= 1;
            sum.double();
            sum.add_multiple(&self.point_table, self.point_digits[position], mode);
            let mut chunk_index = 0;
            while chunk_index < CHUNK_COUNT {
                self.add_chunk_term(&mut sum, chunk_index, position, mode);
                chunk_index += 1;
            }
        }
        sum.point()
    }
}

/// The place of the multiple `|digit|` in a table of odd multiples.
fn odd_multiple_index(digit: i16) -> usize {
    usize::from(digit.unsigned_abs()) / 2
}

/// P, 3P, 5P, ..., 15P. The additions of 2P cannot meet a case they leave out: that would need a small
/// multiple of P to be infinity, and the order of P is n.
pub(crate) fn odd_multiples(
    multiplied_point: &AffinePoint,
) -> [JacobianPoint; POINT_TABLE_ENTRIES] {
    let first = multiplied_point.to_jacobian();
    let twice = first.double();
    let mut table = [first; POINT_TABLE_ENTRIES];
    let mut i = 1;
    while i < POINT_TABLE_ENTRIES {
        table[i] = table[i - 1].add_unchecked(&twice);
        i += 1;
    }
    table
}

/// `s G - e P`, for s below `2^521` and e below `2^256`.
#[must_use]
pub fn generator_minus_point(
    generator_scalar: &PublicNumber,
    point_scalar: &PublicNumber,
    multiplied_point: &AffinePoint,
) -> JacobianPoint {
    let plan = MultiplicationPlan::new(generator_scalar, point_scalar, multiplied_point);
    let result = plan.run(AdditionMode::Unchecked);
    if result.is_infinity() {
        plan.run(AdditionMode::Checked)
    } else {
        result
    }
}
