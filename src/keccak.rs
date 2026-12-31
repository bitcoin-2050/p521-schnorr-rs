// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! SHAKE256, from NIST FIPS 202 (August 2015): section 3 (Keccak-f[1600] and its five steps),
//! section 4 (the sponge), section 6.2 (SHAKE256) and appendix B.2 (the padding in bytes).
//!
//! The state is 25 lanes of 64 bits, lane `(x, y)` at place `x + 5y`, each lane read little-endian.
//! The permutation is the same sequence of operations for every state. A test compares its outputs with those of
//! a slower form, written with loops, whose tables are computed by the algorithms of FIPS 202.

use crate::limb_layout::low_byte;

/// The bytes absorbed or given between two permutations: `(1600 - 2 * 256) / 8`.
pub const SHAKE256_RATE_BYTES: usize = 136;

const LANE_COUNT: usize = 25;
/// The lanes form a square of 5 by 5.
const SIDE: usize = 5;
/// `12 + 2 log2(64)` (FIPS 202, section 3.4).
const ROUND_COUNT: usize = 24;
const LANE_BYTES: usize = 8;
/// The suffix 1111 of SHAKE and the first 1 of the padding.
const PADDING_FIRST_BYTE: u8 = 0x1f;
/// The last 1 of the padding, in the last byte of the block.
const PADDING_LAST_BYTE: u8 = 0x80;

/// The round constants of the step iota (FIPS 202, Algorithm 6).
const ROUND_CONSTANTS: [u64; ROUND_COUNT] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The rotation of each lane in the step rho (FIPS 202, Algorithm 2).
const RHO_OFFSETS: [u32; LANE_COUNT] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

type State = [u64; LANE_COUNT];

/// A state made lane by lane: each one is what a function gives for its place, which it takes as its last argument.
///
/// The 25 places are written out rather than counted by a loop: the compiler works out every index, and keeps most
/// lanes in the registers of the processor.
macro_rules! state_of_lanes {
    ($lane_at:ident($($argument:expr),*)) => {
        [
            $lane_at($($argument,)* 0),
            $lane_at($($argument,)* 1),
            $lane_at($($argument,)* 2),
            $lane_at($($argument,)* 3),
            $lane_at($($argument,)* 4),
            $lane_at($($argument,)* 5),
            $lane_at($($argument,)* 6),
            $lane_at($($argument,)* 7),
            $lane_at($($argument,)* 8),
            $lane_at($($argument,)* 9),
            $lane_at($($argument,)* 10),
            $lane_at($($argument,)* 11),
            $lane_at($($argument,)* 12),
            $lane_at($($argument,)* 13),
            $lane_at($($argument,)* 14),
            $lane_at($($argument,)* 15),
            $lane_at($($argument,)* 16),
            $lane_at($($argument,)* 17),
            $lane_at($($argument,)* 18),
            $lane_at($($argument,)* 19),
            $lane_at($($argument,)* 20),
            $lane_at($($argument,)* 21),
            $lane_at($($argument,)* 22),
            $lane_at($($argument,)* 23),
            $lane_at($($argument,)* 24),
        ]
    };
}

/// The parity of a column: `C[x]` of Algorithm 1.
fn column_parity(state: &State, column: usize) -> u64 {
    state[column]
        ^ state[column + SIDE]
        ^ state[column + 2 * SIDE]
        ^ state[column + 3 * SIDE]
        ^ state[column + 4 * SIDE]
}

/// What theta adds to each lane of a column, from the parities of the two columns beside it: `D[x]` of Algorithm 1.
fn column_correction(parities: &[u64; SIDE], column: usize) -> u64 {
    let left = parities[(column + SIDE - 1) % SIDE];
    let right = parities[(column + 1) % SIDE];
    left ^ right.rotate_left(1)
}

/// The lane of a place, with what theta adds to its column.
fn corrected_lane(state: &State, corrections: &[u64; SIDE], place: usize) -> u64 {
    state[place] ^ corrections[place % SIDE]
}

/// Theta: each lane takes the parities of the two columns beside its own (FIPS 202, Algorithm 1).
fn theta(state: &State) -> State {
    let parities = [
        column_parity(state, 0),
        column_parity(state, 1),
        column_parity(state, 2),
        column_parity(state, 3),
        column_parity(state, 4),
    ];
    let corrections = [
        column_correction(&parities, 0),
        column_correction(&parities, 1),
        column_correction(&parities, 2),
        column_correction(&parities, 3),
        column_correction(&parities, 4),
    ];
    state_of_lanes!(corrected_lane(state, &corrections))
}

/// The lane that lands at place `(x, y)`: the one of place `(x + 3y, x)`, rotated by its offset.
fn moved_lane(state: &State, place: usize) -> u64 {
    let column = place % SIDE;
    let row = place / SIDE;
    let source = (column + 3 * row) % SIDE + SIDE * column;
    state[source].rotate_left(RHO_OFFSETS[source])
}

/// Rho and pi: each lane is rotated, then moved (FIPS 202, Algorithms 2 and 3).
fn rho_and_pi(state: &State) -> State {
    state_of_lanes!(moved_lane(state))
}

/// The lane of a place mixed with the next two of its row; the first lane also takes the constant of the round.
fn mixed_lane(moved: &State, round_constant: u64, place: usize) -> u64 {
    let column = place % SIDE;
    let row_start = place - column;
    let next = moved[row_start + (column + 1) % SIDE];
    let after_next = moved[row_start + (column + 2) % SIDE];
    let mixed = moved[place] ^ (!next & after_next);
    if place == 0 {
        mixed ^ round_constant
    } else {
        mixed
    }
}

/// Chi and iota: each lane is mixed with the next two of its row, then the first one takes the constant of the round
/// (FIPS 202, Algorithms 4 and 6). In one pass: compilers make faster code of it than of two.
fn chi_and_iota(moved: &State, round_constant: u64) -> State {
    state_of_lanes!(mixed_lane(moved, round_constant))
}

/// Keccak-f[1600]: 24 rounds of the five steps (FIPS 202, Algorithm 7).
fn permute(state: &mut State) {
    let mut round = 0;
    while round < ROUND_COUNT {
        let moved = rho_and_pi(&theta(state));
        *state = chi_and_iota(&moved, ROUND_CONSTANTS[round]);
        round += 1;
    }
}

/// The lane that eight bytes hold, the first one weighing the least.
fn lane_of_bytes(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// SHAKE256: absorb any number of byte strings, then squeeze once.
pub struct Shake256 {
    state: State,
    /// The bytes absorbed into the current block.
    block_position: usize,
}

impl Shake256 {
    /// A sponge that has absorbed nothing.
    #[allow(
        clippy::new_without_default,
        reason = "a hash starts in one place, by its name"
    )]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: [0; LANE_COUNT],
            block_position: 0,
        }
    }

    /// Absorbs bytes after those already absorbed: eight at once where a whole lane begins, one by one elsewhere.
    pub fn absorb(&mut self, bytes: &[u8]) {
        let mut absorbed = 0;
        while absorbed < bytes.len() {
            let position_in_lane = self.block_position % LANE_BYTES;
            if position_in_lane == 0 && bytes.len() - absorbed >= LANE_BYTES {
                let lane = lane_of_bytes(&bytes[absorbed..absorbed + LANE_BYTES]);
                self.absorb_lane(lane);
                absorbed += LANE_BYTES;
            } else {
                self.absorb_byte(bytes[absorbed]);
                absorbed += 1;
            }
        }
    }

    /// Absorbs the eight bytes of a lane, at a position where a lane begins.
    fn absorb_lane(&mut self, lane: u64) {
        self.state[self.block_position / LANE_BYTES] ^= lane;
        self.advance(LANE_BYTES);
    }

    /// Absorbs one byte, at any position.
    fn absorb_byte(&mut self, byte: u8) {
        self.xor_byte(self.block_position, byte);
        self.advance(1);
    }

    /// Counts bytes that the state has just taken, and permutes it when they end the block.
    fn advance(&mut self, byte_count: usize) {
        self.block_position += byte_count;
        if self.block_position == SHAKE256_RATE_BYTES {
            permute(&mut self.state);
            self.block_position = 0;
        }
    }

    /// Pads the message and fills `output`. The sponge is spent.
    pub fn squeeze(mut self, output: &mut [u8]) {
        self.xor_byte(self.block_position, PADDING_FIRST_BYTE);
        self.xor_byte(SHAKE256_RATE_BYTES - 1, PADDING_LAST_BYTE);
        permute(&mut self.state);
        let mut position = 0;
        let mut i = 0;
        while i < output.len() {
            if position == SHAKE256_RATE_BYTES {
                permute(&mut self.state);
                position = 0;
            }
            output[i] =
                low_byte(self.state[position / LANE_BYTES] >> (8 * (position % LANE_BYTES)));
            position += 1;
            i += 1;
        }
    }

    /// XORs a byte into the state.
    fn xor_byte(&mut self, position: usize, byte: u8) {
        self.state[position / LANE_BYTES] ^= u64::from(byte) << (8 * (position % LANE_BYTES));
    }
}
