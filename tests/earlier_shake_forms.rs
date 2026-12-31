// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! SHAKE256, written lane by lane for speed, against the form it had: loops, and one byte absorbed at a time. The
//! tables of this earlier form are computed here by Algorithms 2, 5 and 6 of FIPS 202, not copied.

#![allow(
    clippy::unwrap_used,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{SHAKE256_RATE_BYTES, Shake256};
use common::{SeededGenerator, hex_from_bytes};

const LANE_COUNT: usize = 25;
const SIDE: usize = 5;
const ROUND_COUNT: usize = 24;
const LANE_BYTES: usize = 8;
/// The bytes asked of every hash: more than one block, so that the permutation between two blocks counts too.
const OUTPUT_BYTES: usize = SHAKE256_RATE_BYTES + 9;
/// The longest message whose every length is tried: three blocks and one lane.
const LONGEST_MESSAGE: usize = 3 * SHAKE256_RATE_BYTES + LANE_BYTES;

type State = [u64; LANE_COUNT];

/// The offsets of rho: Algorithm 2 goes from lane `(1, 0)` to the 24 others.
fn computed_offsets() -> [u32; LANE_COUNT] {
    let mut offsets = [0; LANE_COUNT];
    let (mut column, mut row) = (1, 0);
    for step in 0..24 {
        offsets[column + SIDE * row] = (step + 1) * (step + 2) / 2 % 64;
        (column, row) = (row, (2 * column + 3 * row) % SIDE);
    }
    offsets
}

/// The constants of iota: Algorithm 5 gives one bit at a time from a register of eight bits, and Algorithm 6 puts seven
/// of them in each constant.
fn computed_constants() -> [u64; ROUND_COUNT] {
    let mut constants = [0; ROUND_COUNT];
    let mut register = 1_u32;
    for constant in &mut constants {
        for exponent in 0..7 {
            *constant |= u64::from(register & 1) << ((1 << exponent) - 1);
            register <<= 1;
            if register > 0xff {
                register ^= 0x171;
            }
        }
    }
    constants
}

fn earlier_theta(state: &State) -> State {
    let mut column_parities = [0; SIDE];
    for (place, lane) in state.iter().enumerate() {
        column_parities[place % SIDE] ^= lane;
    }
    core::array::from_fn(|place| {
        let left = column_parities[(place + SIDE - 1) % SIDE];
        let right = column_parities[(place + 1) % SIDE];
        state[place] ^ left ^ right.rotate_left(1)
    })
}

fn earlier_rho_and_pi(state: &State, offsets: &[u32; LANE_COUNT]) -> State {
    let mut moved = [0; LANE_COUNT];
    for (place, lane) in state.iter().enumerate() {
        let (column, row) = (place % SIDE, place / SIDE);
        let destination = row + SIDE * ((2 * column + 3 * row) % SIDE);
        moved[destination] = lane.rotate_left(offsets[place]);
    }
    moved
}

fn earlier_chi(moved: &State) -> State {
    core::array::from_fn(|place| {
        let row_start = place - place % SIDE;
        let next = moved[row_start + (place + 1) % SIDE];
        let after_next = moved[row_start + (place + 2) % SIDE];
        moved[place] ^ (!next & after_next)
    })
}

fn earlier_permute(state: &mut State) {
    let offsets = computed_offsets();
    for constant in computed_constants() {
        *state = earlier_chi(&earlier_rho_and_pi(&earlier_theta(state), &offsets));
        state[0] ^= constant;
    }
}

fn xor_byte(state: &mut State, position: usize, byte: u8) {
    state[position / LANE_BYTES] ^= u64::from(byte) << (8 * (position % LANE_BYTES));
}

/// SHAKE256 of one message, byte after byte.
fn earlier_shake256(message: &[u8]) -> [u8; OUTPUT_BYTES] {
    let mut state = [0; LANE_COUNT];
    let mut block_position = 0;
    for byte in message {
        xor_byte(&mut state, block_position, *byte);
        block_position += 1;
        if block_position == SHAKE256_RATE_BYTES {
            earlier_permute(&mut state);
            block_position = 0;
        }
    }
    xor_byte(&mut state, block_position, 0x1f);
    xor_byte(&mut state, SHAKE256_RATE_BYTES - 1, 0x80);
    core::array::from_fn(|place| {
        let position = place % SHAKE256_RATE_BYTES;
        if position == 0 {
            earlier_permute(&mut state);
        }
        state[position / LANE_BYTES].to_le_bytes()[position % LANE_BYTES]
    })
}

/// SHAKE256 of the pieces of a message, absorbed one after the other.
fn shake256_of_pieces<'pieces>(
    pieces: impl IntoIterator<Item = &'pieces [u8]>,
) -> [u8; OUTPUT_BYTES] {
    let mut sponge = Shake256::new();
    for piece in pieces {
        sponge.absorb(piece);
    }
    let mut output = [0; OUTPUT_BYTES];
    sponge.squeeze(&mut output);
    output
}

fn drawn_message(generator: &mut SeededGenerator, length: usize) -> Vec<u8> {
    let mut message = vec![0; length];
    generator.fill(&mut message);
    message
}

#[test]
fn passing_every_length_over_three_blocks_gives_the_earlier_output() {
    let mut generator = SeededGenerator::new(0x2720);
    for length in 0..=LONGEST_MESSAGE {
        let message = drawn_message(&mut generator, length);
        assert_eq!(
            shake256_of_pieces([message.as_slice()]),
            earlier_shake256(&message),
            "{length} bytes"
        );
    }
}

#[test]
fn inverse_a_message_cut_anywhere_gives_the_earlier_output_of_the_whole() {
    let mut generator = SeededGenerator::new(0x2721);
    for draw in 0..2_000 {
        // Short pieces leave the block inside a lane, long ones cross one or two blocks.
        let longest_piece = [3, 20, 300][draw % 3];
        let message = drawn_message(&mut generator, LONGEST_MESSAGE);
        let mut pieces = Vec::new();
        let mut rest = message.as_slice();
        while !rest.is_empty() {
            let drawn = usize::try_from(generator.next_word() % (longest_piece + 1)).unwrap();
            let (piece, after) = rest.split_at(drawn.min(rest.len()));
            pieces.push(piece);
            rest = after;
        }
        let lengths: Vec<usize> = pieces.iter().map(|piece| piece.len()).collect();
        assert_eq!(
            shake256_of_pieces(pieces),
            earlier_shake256(&message),
            "pieces of {lengths:?} bytes"
        );
    }
}

#[test]
fn neutral_an_empty_piece_changes_nothing_at_any_position() {
    let mut generator = SeededGenerator::new(0x2722);
    let message = drawn_message(&mut generator, 2 * SHAKE256_RATE_BYTES);
    let expected = earlier_shake256(&message);
    for cut in 0..=message.len() {
        let (before, after) = message.split_at(cut);
        assert_eq!(
            shake256_of_pieces([before, &[], after]),
            expected,
            "cut at {cut}"
        );
    }
}

/// Eight bytes go into the state at once: each one must keep its own place there, and each of its bits.
#[test]
fn breaking_one_bit_changed_at_any_place_changes_the_output_as_it_did() {
    let mut generator = SeededGenerator::new(0x2723);
    let message = drawn_message(&mut generator, SHAKE256_RATE_BYTES + 2 * LANE_BYTES);
    let original = shake256_of_pieces([message.as_slice()]);
    for place in 0..message.len() {
        for bit in 0..8 {
            let mut changed = message.clone();
            changed[place] ^= 1 << bit;
            let output = shake256_of_pieces([changed.as_slice()]);
            assert_ne!(output, original, "byte {place}, bit {bit}");
            assert_eq!(
                output,
                earlier_shake256(&changed),
                "byte {place}, bit {bit}"
            );
        }
    }
}

/// The expected value comes from the `hashlib` of Python:
///
/// ```python
/// message = bytes((31 * i + 7) % 256 for i in range(416))
/// outputs = b"".join(shake_256(message[:length]).digest(64) for length in range(417))
/// shake_256(outputs).hexdigest(32)
/// ```
#[test]
fn derived_the_outputs_of_every_length_hash_to_the_value_python_gives() {
    let message: Vec<u8> = (0..LONGEST_MESSAGE)
        .map(|place| u8::try_from((31 * place + 7) % 256).unwrap())
        .collect();
    let mut outputs = Shake256::new();
    for length in 0..=LONGEST_MESSAGE {
        outputs.absorb(&shake256_of_pieces([&message[..length]])[..64]);
    }
    let mut hash = [0; 32];
    outputs.squeeze(&mut hash);
    assert_eq!(
        hex_from_bytes(&hash),
        "da6aff52561bb815b120252929e4080703981eafcba74e90a0546e28a32b0b00"
    );
}
