// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Choosing between two values without a branch, for the code that handles secrets.
//!
//! A [`Mask`] is a 64-bit word: all ones for "yes", all zeroes for "no". Selecting with it is an AND
//! and two XORs on every word, whatever the secret is. It is built by arithmetic, never by a
//! comparison, and hidden from the optimiser, which could otherwise see that it takes only two
//! values and put a branch back.

use core::hint::black_box;

/// "Yes" or "no", without a branch.
#[derive(Clone, Copy)]
pub struct Mask(u64);

/// The position of the highest bit of a word.
const WORD_TOP_BIT: u32 = 63;

impl Mask {
    /// The mask of a bit that is 0 or 1.
    #[must_use]
    pub fn from_bit(bit: u64) -> Self {
        Self(black_box(bit).wrapping_neg())
    }

    /// "Yes" when `value` is zero: the top bit of `value | -value` is set exactly when it is not.
    #[must_use]
    pub fn if_zero(value: u64) -> Self {
        let is_nonzero = (value | value.wrapping_neg()) >> WORD_TOP_BIT;
        Self::from_bit(is_nonzero ^ 1)
    }

    /// The opposite answer.
    #[must_use]
    pub fn negate(self) -> Self {
        Self(!self.0)
    }

    /// "Yes" when both are.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Reveals the answer: only for public values, or for the outcome of a secret computation that
    /// the caller is meant to know.
    #[must_use]
    pub fn is_yes(self) -> bool {
        self.0 != 0
    }

    /// `if_yes` or `if_no`.
    #[must_use]
    pub fn select(self, if_yes: u64, if_no: u64) -> u64 {
        if_no ^ (self.0 & (if_yes ^ if_no))
    }

    /// The same choice on every word of two arrays.
    #[must_use]
    pub fn select_words<const COUNT: usize>(
        self,
        if_yes: &[u64; COUNT],
        if_no: &[u64; COUNT],
    ) -> [u64; COUNT] {
        let mut selected = [0; COUNT];
        let mut i = 0;
        while i < COUNT {
            selected[i] = self.select(if_yes[i], if_no[i]);
            i += 1;
        }
        selected
    }
}
