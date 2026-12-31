// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The group law and the verification multiplication, checked against OpenSSL
//!.

#![allow(
    clippy::unwrap_used,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, FieldElement, JacobianPoint, PublicNumber, SCALAR_BYTES, Scalar, decode_point,
    encode_point, generator_minus_point, multiply_generator_secret,
};
use common::{OpensslCurve, SeededGenerator};
use openssl::bn::BigNum;
use openssl::ec::EcPointRef;

/// Draws per differential test of the group operations.
const GROUP_DRAWS: usize = 10_000;

/// Our affine point for an OpenSSL point.
fn our_point(curve: &mut OpensslCurve, point: &EcPointRef) -> AffinePoint {
    let (x_bytes, y_bytes) = curve.coordinates(point);
    AffinePoint::from_coordinates(
        FieldElement::from_bytes(&x_bytes).unwrap(),
        FieldElement::from_bytes(&y_bytes).unwrap(),
    )
    .unwrap()
}

/// The affine coordinates of a Jacobian point, as bytes.
fn coordinates_of(point: &JacobianPoint) -> ([u8; 66], [u8; 66]) {
    let affine = point.to_affine().unwrap();
    (
        affine.x_coordinate().to_bytes(),
        affine.y_coordinate().to_bytes(),
    )
}

/// A random scalar below n and its OpenSSL twin.
fn random_scalar(generator: &mut SeededGenerator, curve: &mut OpensslCurve) -> BigNum {
    let mut bytes = [0; SCALAR_BYTES];
    generator.fill(&mut bytes);
    curve.reduce(&bytes)
}

/// The bits of an OpenSSL number, for our multiplication.
fn bits_of(number: &BigNum) -> PublicNumber {
    PublicNumber::from_bytes(&number.to_vec())
}

#[test]
fn passing_doubling_and_both_additions_match_openssl() {
    let mut generator = SeededGenerator::new(0x2721);
    let mut curve = OpensslCurve::new();
    for _ in 0..GROUP_DRAWS {
        let first_scalar = random_scalar(&mut generator, &mut curve);
        let second_scalar = random_scalar(&mut generator, &mut curve);
        let first = curve.multiply_generator(&first_scalar);
        let second = curve.multiply_generator(&second_scalar);
        let sum = curve.add(&first, &second);
        let doubled = curve.add(&first, &first);
        let ours_first = our_point(&mut curve, &first);
        let ours_second = our_point(&mut curve, &second);
        // A Z other than 1 on both sides: double each point first, then halve nothing:
        // compare 2A + 2B with OpenSSL's 2(A + B).
        let first_jacobian = ours_first.to_jacobian().double();
        let second_jacobian = ours_second.to_jacobian().double();
        let twice_sum = curve.add(&sum, &sum);
        let expected_twice_sum = curve.coordinates(&twice_sum);
        assert_eq!(
            coordinates_of(&first_jacobian.add_unchecked(&second_jacobian)),
            expected_twice_sum
        );
        let mixed = ours_first
            .to_jacobian()
            .double()
            .add_affine_unchecked(&ours_second);
        let expected_mixed = curve.add(&doubled, &second);
        assert_eq!(coordinates_of(&mixed), curve.coordinates(&expected_mixed));
        assert_eq!(
            coordinates_of(&ours_first.to_jacobian().double()),
            curve.coordinates(&doubled)
        );
    }
}

#[test]
fn passing_generator_minus_point_matches_openssl() {
    let mut generator = SeededGenerator::new(0x2722);
    let mut curve = OpensslCurve::new();
    for _ in 0..GROUP_DRAWS {
        let response = random_scalar(&mut generator, &mut curve);
        let mut challenge_bytes = [0_u8; 32];
        generator.fill(&mut challenge_bytes);
        let challenge = BigNum::from_slice(&challenge_bytes).unwrap();
        let key_scalar = random_scalar(&mut generator, &mut curve);
        let key = curve.multiply_generator(&key_scalar);
        let mut negated_challenge = BigNum::new().unwrap();
        negated_challenge
            .mod_sub(&curve.order, &challenge, &curve.order, &mut curve.context)
            .unwrap();
        let expected = curve.combine(&response, &key, &negated_challenge);
        let ours_key = our_point(&mut curve, &key);
        let ours = generator_minus_point(
            &bits_of(&response),
            &PublicNumber::from_bytes(&challenge_bytes),
            &ours_key,
        );
        assert_eq!(coordinates_of(&ours), curve.coordinates(&expected));
    }
}

#[test]
fn passing_decoding_recovers_openssl_points_of_both_parities() {
    let mut generator = SeededGenerator::new(0x2723);
    let mut curve = OpensslCurve::new();
    let mut parities_seen = [false, false];
    for _ in 0..2_000 {
        let scalar = random_scalar(&mut generator, &mut curve);
        let point = curve.multiply_generator(&scalar);
        let packed = curve.packed(&point);
        let decoded = decode_point(&packed).unwrap();
        let (x_bytes, y_bytes) = curve.coordinates(&point);
        assert_eq!(decoded.x_coordinate().to_bytes(), x_bytes);
        assert_eq!(decoded.y_coordinate().to_bytes(), y_bytes);
        parities_seen[usize::from(y_bytes[65] & 1)] = true;
    }
    assert_eq!(parities_seen, [true, true]);
}

#[test]
fn breaking_the_fast_additions_mark_their_exceptional_cases_with_infinity() {
    let point = AffinePoint::GENERATOR;
    let jacobian = point.to_jacobian().double();
    // 2G + 2G and 2G + (-2G) by the fast formula: Z collapses to 0.
    assert!(jacobian.add_unchecked(&jacobian).is_infinity());
    assert!(jacobian.add_unchecked(&jacobian.negate()).is_infinity());
    let affine_twice = jacobian.to_affine().unwrap();
    assert!(jacobian.add_affine_unchecked(&affine_twice).is_infinity());
    assert!(
        jacobian
            .add_affine_unchecked(&affine_twice.negate())
            .is_infinity()
    );
}

/// A point and its opposite share x, and infinity is no point: none of them is taken for another. A batch of signatures is
/// good when two points are equal.
#[test]
fn breaking_points_that_only_look_alike_are_not_equal() {
    let affine = AffinePoint::GENERATOR;
    assert!(affine.equals(&affine));
    assert!(!affine.equals(&affine.negate()));

    let point = affine.to_jacobian().double();
    // The same point, with another Z.
    assert!(point.equals(&point.to_affine().unwrap().to_jacobian()));
    assert!(!point.equals(&point.negate()));
    assert!(!point.equals(&affine.to_jacobian()));
    let infinity = JacobianPoint::INFINITY;
    assert!(!point.equals(&infinity) && !infinity.equals(&point));
    assert!(!infinity.equals(&infinity));
}

#[test]
fn breaking_points_off_the_curve_are_refused() {
    let off_curve = AffinePoint::from_coordinates(FieldElement::ONE, FieldElement::ONE);
    assert!(off_curve.is_none());
    let mut x_not_on_curve = FieldElement::ZERO;
    let mut found = false;
    for candidate in 1..100 {
        x_not_on_curve = FieldElement::from_small(candidate);
        if AffinePoint::from_x_and_parity(&x_not_on_curve, false).is_none() {
            found = true;
            break;
        }
    }
    assert!(found);
    assert!(AffinePoint::from_x_and_parity(&x_not_on_curve, true).is_none());
}

#[test]
fn neutral_infinity_is_the_neutral_element_of_the_checked_addition() {
    let point = AffinePoint::GENERATOR.to_jacobian().double();
    let infinity = JacobianPoint::INFINITY;
    assert_eq!(
        coordinates_of(&point.add_checked(&infinity)),
        coordinates_of(&point)
    );
    assert_eq!(
        coordinates_of(&infinity.add_checked(&point)),
        coordinates_of(&point)
    );
    assert!(infinity.add_checked(&infinity).is_infinity());
    assert!(infinity.double().is_infinity());
}

/// A public number has room for 72 bytes: of a longer one, the first bytes are left out.
#[test]
fn neutral_the_bytes_above_the_room_of_a_number_are_left_out() {
    let long: Vec<u8> = (1..=80).collect();
    let digits_of = |bytes: &[u8]| PublicNumber::from_bytes(bytes).wnaf_digits::<577>(5);
    let (digits, digit_count) = digits_of(&long);
    assert_eq!((digits, digit_count), digits_of(&long[8..]));
    assert!(
        digit_count > 8 * 71,
        "the first byte kept counts: {digit_count}"
    );
}

#[test]
fn neutral_a_zero_challenge_leaves_only_the_generator_multiple() {
    let mut generator = SeededGenerator::new(0x2724);
    let mut curve = OpensslCurve::new();
    for _ in 0..200 {
        let response = random_scalar(&mut generator, &mut curve);
        let key = curve.multiply_generator(&response);
        let any_key = our_point(&mut curve, &key);
        let ours = generator_minus_point(
            &bits_of(&response),
            &PublicNumber::from_bytes(&[0; 32]),
            &any_key,
        );
        let expected = curve.multiply_generator(&response);
        assert_eq!(coordinates_of(&ours), curve.coordinates(&expected));
    }
}

#[test]
fn inverse_checked_addition_handles_doubling_and_cancellation() {
    let point = AffinePoint::GENERATOR.to_jacobian().double();
    let doubled_by_addition = point.add_checked(&point);
    assert_eq!(
        coordinates_of(&doubled_by_addition),
        coordinates_of(&point.double())
    );
    assert!(point.add_checked(&point.negate()).is_infinity());
    let affine = point.to_affine().unwrap();
    assert!(affine.negate().negate().equals(&affine));
    assert!(
        point
            .add_checked(&affine.negate().to_jacobian())
            .is_infinity()
    );
}

#[test]
fn derived_degenerate_inputs_fall_back_to_the_checked_path_and_stay_exact() {
    // P = G with s = e: every digit of e*P meets the same digit of s*G, so the fast path
    // cancels or doubles; the result must still be exact.
    let mut generator = SeededGenerator::new(0x2725);
    let mut curve = OpensslCurve::new();
    for (point_sign, case_count) in [(1_i8, 100), (-1_i8, 100)] {
        for _ in 0..case_count {
            let mut challenge_bytes = [0_u8; 32];
            generator.fill(&mut challenge_bytes);
            let challenge = BigNum::from_slice(&challenge_bytes).unwrap();
            let base = if point_sign > 0 {
                AffinePoint::GENERATOR
            } else {
                AffinePoint::GENERATOR.negate()
            };
            let ours = generator_minus_point(
                &PublicNumber::from_bytes(&challenge_bytes),
                &PublicNumber::from_bytes(&challenge_bytes),
                &base,
            );
            if point_sign > 0 {
                assert!(ours.is_infinity(), "s*G - s*G is infinity");
            } else {
                let mut twice = BigNum::new().unwrap();
                twice.checked_add(&challenge, &challenge).unwrap();
                let expected = curve.multiply_generator(&twice);
                assert_eq!(coordinates_of(&ours), curve.coordinates(&expected));
            }
        }
    }
}

/// `multiply_generator_secret` is for 1 to n - 1. For zero it does not answer "nothing": it gives -G, so that every
/// caller must look for zero before.
#[test]
fn derived_the_multiple_of_zero_is_the_opposite_of_the_generator() {
    let product = multiply_generator_secret(&Scalar::ZERO).unwrap();
    assert!(product.equals(&AffinePoint::GENERATOR.negate()));
}

#[test]
fn derived_encoding_a_decoded_point_returns_the_same_bytes() {
    let mut generator = SeededGenerator::new(0x2726);
    let mut curve = OpensslCurve::new();
    for _ in 0..1_000 {
        let scalar = random_scalar(&mut generator, &mut curve);
        let point = curve.multiply_generator(&scalar);
        let packed = curve.packed(&point);
        assert_eq!(encode_point(&decode_point(&packed).unwrap()), packed);
    }
}
