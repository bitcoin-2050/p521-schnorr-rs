// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The two table files of the crate, computed with its own arithmetic: each point as x then y, 66 bytes
//! each.

use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, CHUNK_BITS, CHUNK_COUNT, FULL_CHUNK_ENTRIES, JacobianPoint, SIGNING_ENTRIES,
    SIGNING_WINDOW_BITS, SIGNING_WINDOW_COUNT, TOP_CHUNK_ENTRIES,
};

/// The odd multiples of G, `2^256 G` and `2^512 G`.
pub(crate) fn verification_tables() -> Vec<u8> {
    let mut file = Vec::new();
    let mut base = AffinePoint::GENERATOR.to_jacobian();
    for chunk_index in 0..CHUNK_COUNT {
        let is_top_chunk = chunk_index + 1 == CHUNK_COUNT;
        let entry_count = if is_top_chunk {
            TOP_CHUNK_ENTRIES
        } else {
            FULL_CHUNK_ENTRIES
        };
        push_odd_multiples(&mut file, &base, entry_count);
        base = double_repeatedly(base, CHUNK_BITS);
    }
    file
}

/// For each window i, the odd multiples of `16^i G`.
pub(crate) fn signing_table() -> Vec<u8> {
    let mut file = Vec::new();
    let mut base = AffinePoint::GENERATOR.to_jacobian();
    for _ in 0..SIGNING_WINDOW_COUNT {
        push_odd_multiples(&mut file, &base, SIGNING_ENTRIES);
        base = double_repeatedly(base, SIGNING_WINDOW_BITS);
    }
    file
}

/// P, 3P, 5P and so on. None is infinity: the order of the curve is a large prime.
fn push_odd_multiples(file: &mut Vec<u8>, base: &JacobianPoint, entry_count: usize) {
    let twice = base.double();
    let mut multiple = *base;
    for _ in 0..entry_count {
        if let Some(point) = multiple.to_affine() {
            file.extend_from_slice(&point.x_coordinate().to_bytes());
            file.extend_from_slice(&point.y_coordinate().to_bytes());
        }
        multiple = multiple.add_checked(&twice);
    }
}

fn double_repeatedly(mut point: JacobianPoint, count: usize) -> JacobianPoint {
    for _ in 0..count {
        point = point.double();
    }
    point
}
