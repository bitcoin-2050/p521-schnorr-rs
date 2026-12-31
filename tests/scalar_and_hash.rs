// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Scalars modulo n and SHAKE256, checked against OpenSSL.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    SCALAR_BYTES, Scalar, Shake256, hash_fields, scalar_from_draw,
};
use common::{OpensslCurve, OpensslField, SeededGenerator, hex_from_bytes};
use openssl::bn::BigNum;
use openssl::hash::{MessageDigest, hash_xof};

/// Draws per differential test of the scalar operations.
const SCALAR_DRAWS: usize = 100_000;

/// The order n, big-endian (SEC 2 v2.0, section 2.6.1).
const ORDER_HEX: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// 2^521 - 1 - n: what is left of the largest draw.
const LARGEST_DRAW_REST_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000005ae79787c40d069948033feb708f65a2fc44a36477663b851449048e16ec79bf6";

/// A uniformly drawn scalar below n, as bytes.
fn scalar_bytes(generator: &mut SeededGenerator) -> [u8; SCALAR_BYTES] {
    loop {
        let mut bytes = [0; SCALAR_BYTES];
        generator.fill(&mut bytes);
        bytes[0] &= 1;
        if Scalar::from_bytes(&bytes).is_some() {
            return bytes;
        }
    }
}

fn order_bytes() -> [u8; SCALAR_BYTES] {
    common::array_from_hex(ORDER_HEX)
}

fn reference_bytes(number: &BigNum) -> [u8; SCALAR_BYTES] {
    OpensslField::bytes(number)
}

#[test]
fn passing_scalar_product_sum_and_negation_match_openssl() {
    let mut generator = SeededGenerator::new(0x2711);
    let mut curve = OpensslCurve::new();
    for _ in 0..SCALAR_DRAWS {
        let left = scalar_bytes(&mut generator);
        let right = scalar_bytes(&mut generator);
        let ours_left = Scalar::from_bytes(&left).unwrap();
        let ours_right = Scalar::from_bytes(&right).unwrap();
        let left_number = BigNum::from_slice(&left).unwrap();
        let right_number = BigNum::from_slice(&right).unwrap();
        let mut product = BigNum::new().unwrap();
        product
            .mod_mul(
                &left_number,
                &right_number,
                &curve.order,
                &mut curve.context,
            )
            .unwrap();
        let mut sum = BigNum::new().unwrap();
        sum.mod_add(
            &left_number,
            &right_number,
            &curve.order,
            &mut curve.context,
        )
        .unwrap();
        let mut negation = BigNum::new().unwrap();
        negation
            .mod_sub(&curve.order, &left_number, &curve.order, &mut curve.context)
            .unwrap();
        assert_eq!(
            ours_left.mul(&ours_right).to_bytes(),
            reference_bytes(&product)
        );
        assert_eq!(ours_left.add(&ours_right).to_bytes(), reference_bytes(&sum));
        assert_eq!(ours_left.negate().to_bytes(), reference_bytes(&negation));
    }
}

#[test]
fn passing_reduction_of_hash_outputs_matches_openssl() {
    let mut generator = SeededGenerator::new(0x2712);
    let mut curve = OpensslCurve::new();
    let mut inputs: Vec<Vec<u8>> = vec![vec![0xff; 66], vec![0; 66], order_bytes().to_vec()];
    for _ in 0..SCALAR_DRAWS {
        let mut wide = vec![0; 66];
        generator.fill(&mut wide);
        inputs.push(wide);
    }
    for length in [1_usize, 32, 64, 98, 130] {
        let mut wide = vec![0xff; length];
        generator.fill(&mut wide[1..]);
        inputs.push(wide);
    }
    for input in inputs {
        let ours = Scalar::from_bytes_reduced(&input).to_bytes();
        let theirs = reference_bytes(&curve.reduce(&input));
        assert_eq!(ours, theirs, "{}", hex_from_bytes(&input));
    }
}

/// The low 521 bits of a draw are read as a number, and n is taken away once if it fits.
#[test]
fn passing_a_draw_keeps_its_low_521_bits() {
    let mut largest_draw = [0xff; SCALAR_BYTES];
    let largest_rest = scalar_from_draw(&mut largest_draw).to_bytes();
    assert_eq!(hex_from_bytes(&largest_rest), LARGEST_DRAW_REST_HEX);
    // n itself gives zero, with any bits above.
    let mut order_draw = order_bytes();
    order_draw[0] |= 0xfe;
    assert_eq!(
        scalar_from_draw(&mut order_draw).to_bytes(),
        [0; SCALAR_BYTES]
    );
}

#[test]
fn neutral_the_seven_high_bits_of_a_draw_change_nothing() {
    let mut generator = SeededGenerator::new(0x2712);
    for round in 0..10_000 {
        let mut draw = [0; SCALAR_BYTES];
        generator.fill(&mut draw);
        let mut other_draw = draw;
        other_draw[0] ^= 2 << (round % 7);
        assert_eq!(
            scalar_from_draw(&mut draw).to_bytes(),
            scalar_from_draw(&mut other_draw).to_bytes()
        );
    }
}

#[test]
fn passing_shake256_matches_openssl_for_every_length_over_three_blocks() {
    let mut generator = SeededGenerator::new(0x2713);
    for input_length in 0..=420 {
        let mut input = vec![0; input_length];
        generator.fill(&mut input);
        for output_length in [0_usize, 1, 32, 66, 135, 136, 137, 300] {
            let mut theirs = vec![0; output_length];
            hash_xof(MessageDigest::shake_256(), &input, &mut theirs).unwrap();
            let mut sponge = Shake256::new();
            sponge.absorb(&input);
            let mut ours = vec![0; output_length];
            sponge.squeeze(&mut ours);
            assert_eq!(ours, theirs, "input {input_length}, output {output_length}");
        }
    }
}

/// Checks one line of `hashes.txt`, whose output has `LENGTH` bytes.
fn check_hash_vector<const LENGTH: usize>(line: &str) {
    let fields: Vec<&str> = line.split(' ').collect();
    let bytes = |field: &str| match field {
        "-" => Vec::new(),
        hex => common::bytes_from_hex(hex),
    };
    let output: [u8; LENGTH] = hash_fields(
        fields[0].as_bytes(),
        &[&bytes(fields[2]), &bytes(fields[3])],
    );
    assert_eq!(output.to_vec(), bytes(fields[1]), "{LENGTH} bytes");
}

/// The hashes made by the reference written in Python (`tests/data/README.md`).
#[test]
fn passing_hashes_frame_their_fields_like_the_python_reference() {
    let lines: Vec<&str> = include_str!("data/hashes.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 9);
    check_hash_vector::<32>(lines[0]);
    check_hash_vector::<33>(lines[1]);
    check_hash_vector::<97>(lines[2]);
    check_hash_vector::<98>(lines[3]);
    check_hash_vector::<99>(lines[4]);
    check_hash_vector::<167>(lines[5]);
    check_hash_vector::<168>(lines[6]);
    check_hash_vector::<169>(lines[7]);
    check_hash_vector::<432>(lines[8]);
}

#[test]
fn breaking_scalars_at_or_above_the_order_are_refused() {
    let order = order_bytes();
    let mut order_plus_one = order;
    order_plus_one[SCALAR_BYTES - 1] += 1;
    let mut two_to_the_521 = [0; SCALAR_BYTES];
    two_to_the_521[0] = 2;
    let all_ones = [0xff; SCALAR_BYTES];
    let mut top_bits_only = [0; SCALAR_BYTES];
    top_bits_only[0] = 0x80;
    for refused in [
        order,
        order_plus_one,
        two_to_the_521,
        all_ones,
        top_bits_only,
    ] {
        assert_eq!(
            Scalar::from_bytes(&refused).map(|scalar| scalar.to_bytes()),
            None,
            "{}",
            hex_from_bytes(&refused)
        );
    }
    let mut order_minus_one = order;
    order_minus_one[SCALAR_BYTES - 1] -= 1;
    assert!(Scalar::from_bytes(&order_minus_one).is_some());
}

#[test]
fn neutral_zero_and_one_leave_scalars_unchanged() {
    let mut generator = SeededGenerator::new(0x2714);
    for _ in 0..1_000 {
        let bytes = scalar_bytes(&mut generator);
        let scalar = Scalar::from_bytes(&bytes).unwrap();
        assert_eq!(scalar.add(&Scalar::ZERO).to_bytes(), bytes);
        assert_eq!(scalar.mul(&Scalar::ONE).to_bytes(), bytes);
        assert!(Scalar::ZERO.negate().is_zero());
    }
}

#[test]
fn neutral_absorbing_in_pieces_equals_absorbing_at_once() {
    let mut generator = SeededGenerator::new(0x2715);
    let mut input = vec![0; 500];
    generator.fill(&mut input);
    let mut whole = Shake256::new();
    whole.absorb(&input);
    let mut whole_output = [0; 100];
    whole.squeeze(&mut whole_output);
    for split in [0, 1, 135, 136, 137, 271, 272, 499, 500] {
        let mut pieces = Shake256::new();
        pieces.absorb(&input[..split]);
        pieces.absorb(&[]);
        pieces.absorb(&input[split..]);
        let mut pieces_output = [0; 100];
        pieces.squeeze(&mut pieces_output);
        assert_eq!(pieces_output, whole_output, "split at {split}");
    }
}

#[test]
fn inverse_negation_cancels_and_bytes_round_trip() {
    let mut generator = SeededGenerator::new(0x2716);
    for _ in 0..10_000 {
        let bytes = scalar_bytes(&mut generator);
        let scalar = Scalar::from_bytes(&bytes).unwrap();
        assert_eq!(scalar.to_bytes(), bytes);
        assert!(scalar.add(&scalar.negate()).is_zero());
        assert_eq!(scalar.negate().negate().to_bytes(), bytes);
    }
}

#[test]
fn derived_the_order_matches_sec2_and_openssl() {
    let curve = OpensslCurve::new();
    assert_eq!(reference_bytes(&curve.order), order_bytes());
    // n - 1 is the largest scalar, and adding one wraps to zero.
    let mut order_minus_one = order_bytes();
    order_minus_one[SCALAR_BYTES - 1] -= 1;
    let largest = Scalar::from_bytes(&order_minus_one).unwrap();
    assert!(largest.add(&Scalar::ONE).is_zero());
    // The reduction of n itself is zero, and of n + 1 is one.
    assert!(Scalar::from_bytes_reduced(&order_bytes()).is_zero());
    let mut order_plus_one = order_bytes();
    order_plus_one[SCALAR_BYTES - 1] += 1;
    assert_eq!(
        Scalar::from_bytes_reduced(&order_plus_one).to_bytes(),
        Scalar::ONE.to_bytes()
    );
}
