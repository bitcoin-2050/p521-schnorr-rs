// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Public numbers as bits, and their signed digits ("width-w non-adjacent form").
//!
//! Source: Hankerson, Menezes and Vanstone, Guide to Elliptic Curve Cryptography (Springer, 2004),
//! Algorithm 3.35. A digit is zero, or odd and below `2^(w-1)` in absolute value, and w digits in a row
//! hold at most one that is not zero. The algorithm walks the bits with a carry: what is left at place
//! `bit` is `(number >> bit) + carry`.
//!
//! The time of these functions depends on the number: public values only.

/// 64-bit words for the 528 bits of 66 bytes.
const WORD_COUNT: usize = 9;
const WORD_BITS: usize = 64;
const WORD_BYTES: usize = 8;

/// The windows that digits of 16 bits allow.
pub const SMALLEST_WINDOW: usize = 2;
/// The largest one.
pub const LARGEST_WINDOW: usize = 15;

/// A public number, the lowest word first.
#[derive(Clone, Copy)]
pub struct PublicNumber {
    words: [u64; WORD_COUNT],
}

impl PublicNumber {
    /// 0.
    pub const ZERO: Self = Self {
        words: [0; WORD_COUNT],
    };

    /// Reads a big-endian number of at most 72 bytes; what is above is dropped.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut words = [0; WORD_COUNT];
        let mut position = 0;
        while position < bytes.len() && position < WORD_COUNT * WORD_BYTES {
            let byte = u64::from(bytes[bytes.len() - 1 - position]);
            words[position / WORD_BYTES] |= byte << (8 * (position % WORD_BYTES));
            position += 1;
        }
        Self { words }
    }

    /// The word at a place, zero past the end.
    fn word(&self, word_index: usize) -> u64 {
        if word_index < WORD_COUNT {
            self.words[word_index]
        } else {
            0
        }
    }

    /// `count` bits, 1 to 16, from bit `start` up; the bits past the end are zero.
    #[allow(clippy::cast_possible_truncation, reason = "at most 16 bits are kept")]
    pub(crate) fn bits(&self, start: usize, count: usize) -> i32 {
        let word_index = start / WORD_BITS;
        let shift_bits = start % WORD_BITS;
        let mut bits = self.word(word_index) >> shift_bits;
        if shift_bits != 0 {
            bits |= self.word(word_index + 1) << (WORD_BITS - shift_bits);
        }
        (bits & ((1 << count) - 1)) as i32
    }

    /// The part of the number made of `word_count` words from `first_word` up.
    pub(crate) fn slice(&self, first_word: usize, word_count: usize) -> Self {
        let mut words = [0; WORD_COUNT];
        let mut i = 0;
        while i < word_count {
            words[i] = self.word(first_word + i);
            i += 1;
        }
        Self { words }
    }

    /// The digits of a number below `2^(COUNT - 1)`, the lowest first, and the place after the highest
    /// one that is not zero.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a digit is below 2^14 in absolute value"
    )]
    #[must_use]
    pub fn wnaf_digits<const COUNT: usize>(&self, window: usize) -> ([i16; COUNT], usize) {
        let mut digits = [0; COUNT];
        let half_range = 1 << (window - 1);
        let full_range = 1 << window;
        let mut carry = 0;
        let mut digit_count = 0;
        let mut bit = 0;
        while bit < COUNT {
            if self.bits(bit, 1) == carry {
                bit += 1;
            } else {
                let mut digit = self.bits(bit, window) + carry;
                carry = 0;
                if digit >= half_range {
                    digit -= full_range;
                    carry = 1;
                }
                digits[bit] = digit as i16;
                digit_count = bit + 1;
                bit += window;
            }
        }
        (digits, digit_count)
    }
}
