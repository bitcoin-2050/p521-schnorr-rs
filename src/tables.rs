// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The precomputed multiples of G.
//!
//! Verification: the response s, of 521 bits, is cut into chunks of 256, 256 and 9 bits, and the table
//! of each chunk holds the odd multiples `(2i + 1) B` of its base: G, `2^256 G` and `2^512 G`.
//! Signing: for each window i of 4 bits, the odd multiples `j 16^i G`, j = 1, 3, ..., 15.
//!
//! The files hold each point as x then y, in 66 bytes each. They are read when the crate is compiled.
//! `examples/generate_tables.rs` writes them with the arithmetic of the crate, and a test compares.

use crate::field::{FIELD_BYTES, FieldElement};
use crate::point::AffinePoint;

/// The chunks of s.
pub const CHUNK_COUNT: usize = 3;
/// Bits of a chunk.
pub const CHUNK_BITS: usize = 256;
/// The window of the digits of a chunk; its table has `2^(window - 2)` points. The width 10 was the
/// best measured for its size.
pub(crate) const FULL_CHUNK_WINDOW: usize = 10;
pub(crate) const TOP_CHUNK_WINDOW: usize = 5;
/// Points of the tables of the two full chunks.
pub const FULL_CHUNK_ENTRIES: usize = 1 << (FULL_CHUNK_WINDOW - 2);
/// Points of the table of the last chunk.
pub const TOP_CHUNK_ENTRIES: usize = 1 << (TOP_CHUNK_WINDOW - 2);

/// Bits of a window of the signer.
pub const SIGNING_WINDOW_BITS: usize = 4;
/// The windows of the signer: 130 of 4 bits, then a last digit.
pub const SIGNING_WINDOW_COUNT: usize = 131;
/// Points of a window.
pub const SIGNING_ENTRIES: usize = 1 << (SIGNING_WINDOW_BITS - 1);

const STORED_POINT_BYTES: usize = 2 * FIELD_BYTES;
const VERIFICATION_POINTS: usize = 2 * FULL_CHUNK_ENTRIES + TOP_CHUNK_ENTRIES;
const SIGNING_POINTS: usize = SIGNING_WINDOW_COUNT * SIGNING_ENTRIES;

static VERIFICATION_FILE: &[u8; VERIFICATION_POINTS * STORED_POINT_BYTES] =
    include_bytes!("../tables/verification_generator_tables.bin");
static SIGNING_FILE: &[u8; SIGNING_POINTS * STORED_POINT_BYTES] =
    include_bytes!("../tables/signing_generator_table.bin");

/// The odd multiples of G, `2^256 G` and `2^512 G`, one table after the other.
pub(crate) static VERIFICATION_TABLE: [AffinePoint; VERIFICATION_POINTS] =
    read_points(VERIFICATION_FILE);
/// The points of every window of the signer, one window after the other.
pub(crate) static SIGNING_TABLE: [AffinePoint; SIGNING_POINTS] = read_points(SIGNING_FILE);

/// Reads the points of a file, at compile time.
const fn read_points<const COUNT: usize>(file: &[u8]) -> [AffinePoint; COUNT] {
    assert!(file.len() == COUNT * STORED_POINT_BYTES);
    let mut points = [AffinePoint::GENERATOR; COUNT];
    let mut remaining = file;
    let mut i = 0;
    while i < COUNT {
        let (x_bytes, after_x) = remaining.split_at(FIELD_BYTES);
        let (y_bytes, after_y) = after_x.split_at(FIELD_BYTES);
        points[i] = AffinePoint {
            x_coordinate: FieldElement::from_trusted_bytes(x_bytes),
            y_coordinate: FieldElement::from_trusted_bytes(y_bytes),
        };
        remaining = after_y;
        i += 1;
    }
    points
}
