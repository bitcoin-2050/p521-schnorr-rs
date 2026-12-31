// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The field modulo p = 2^521 - 1, checked against OpenSSL's big numbers.

#![allow(
    clippy::unwrap_used,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    FIELD_BYTES, FieldElement, LIMB_COUNT, SECRET_INVERSION_STEPS, invert_secret,
};
use common::{OpensslField, SeededGenerator, array_from_hex, bytes_from_hex, hex_from_bytes};

/// Draws per differential test.
const DIFFERENTIAL_DRAWS: usize = 100_000;

/// p - 1, 2^520, 2^521 - 2 and the small values, where carries and reductions turn.
fn edge_values() -> Vec<[u8; FIELD_BYTES]> {
    let mut values = Vec::new();
    for small in [0_u32, 1, 2, 3] {
        values.push(FieldElement::from_small(small).to_bytes());
    }
    let mut prime_minus_one = array_from_hex::<FIELD_BYTES>(common::FIELD_PRIME_HEX);
    prime_minus_one[FIELD_BYTES - 1] = 0xfe;
    values.push(prime_minus_one);
    let mut prime_minus_two = prime_minus_one;
    prime_minus_two[FIELD_BYTES - 1] = 0xfd;
    values.push(prime_minus_two);
    let mut two_to_the_520 = [0; FIELD_BYTES];
    two_to_the_520[0] = 1;
    values.push(two_to_the_520);
    let mut two_to_the_464 = [0; FIELD_BYTES];
    two_to_the_464[FIELD_BYTES - 59] = 1;
    values.push(two_to_the_464);
    values
}

/// Elements whose limbs sit at the edge of the tight invariant: the largest limbs any
/// operation may receive.
fn extreme_tight_elements() -> Vec<FieldElement> {
    let lower_maximum = (1_u64 << 59) - 1;
    let top_maximum = (1_u64 << 58) - 1;
    let mut all_maximal = [lower_maximum; LIMB_COUNT];
    all_maximal[LIMB_COUNT - 1] = top_maximum;
    let mut alternating = [0; LIMB_COUNT];
    for (index, limb) in alternating.iter_mut().enumerate() {
        *limb = if index % 2 == 0 { lower_maximum } else { 0 };
    }
    alternating[LIMB_COUNT - 1] = top_maximum;
    let mut only_top = [0; LIMB_COUNT];
    only_top[LIMB_COUNT - 1] = top_maximum;
    [all_maximal, alternating, only_top]
        .into_iter()
        .map(|limbs| FieldElement::from_tight_limbs(limbs).unwrap())
        .collect()
}

fn element(bytes: &[u8; FIELD_BYTES]) -> FieldElement {
    FieldElement::from_bytes(bytes).unwrap()
}

#[test]
fn passing_product_matches_openssl_on_random_and_edge_elements() {
    let mut generator = SeededGenerator::new(0x2701);
    let mut reference = OpensslField::new();
    let mut operands: Vec<([u8; FIELD_BYTES], [u8; FIELD_BYTES])> = Vec::new();
    for left in edge_values() {
        for right in edge_values() {
            operands.push((left, right));
        }
    }
    for _ in 0..DIFFERENTIAL_DRAWS {
        operands.push((generator.field_bytes(), generator.field_bytes()));
    }
    for (left, right) in operands {
        let ours = element(&left).mul(&element(&right)).to_bytes();
        assert_eq!(
            ours,
            reference.mul(&left, &right),
            "{}",
            hex_from_bytes(&left)
        );
    }
}

#[test]
fn passing_square_matches_openssl_on_random_and_edge_elements() {
    let mut generator = SeededGenerator::new(0x2702);
    let mut reference = OpensslField::new();
    let mut values = edge_values();
    for _ in 0..DIFFERENTIAL_DRAWS {
        values.push(generator.field_bytes());
    }
    for value in values {
        let ours = element(&value).square().to_bytes();
        assert_eq!(
            ours,
            reference.mul(&value, &value),
            "{}",
            hex_from_bytes(&value)
        );
    }
}

#[test]
fn passing_sum_difference_and_negation_match_openssl() {
    let mut generator = SeededGenerator::new(0x2703);
    let mut reference = OpensslField::new();
    let zero = [0; FIELD_BYTES];
    for _ in 0..DIFFERENTIAL_DRAWS {
        let left = generator.field_bytes();
        let right = generator.field_bytes();
        let left_element = element(&left);
        let right_element = element(&right);
        assert_eq!(
            left_element.add(&right_element).to_bytes(),
            reference.add(&left, &right)
        );
        assert_eq!(
            left_element.sub(&right_element).to_bytes(),
            reference.sub(&left, &right)
        );
        assert_eq!(
            left_element.negate().to_bytes(),
            reference.sub(&zero, &left)
        );
    }
}

#[test]
fn passing_inverse_matches_openssl() {
    let mut generator = SeededGenerator::new(0x2704);
    let mut reference = OpensslField::new();
    let mut values: Vec<[u8; FIELD_BYTES]> = edge_values()
        .into_iter()
        .filter(|value| !element(value).is_zero())
        .collect();
    for _ in 0..DIFFERENTIAL_DRAWS {
        values.push(generator.field_bytes());
    }
    for value in values {
        let ours = element(&value).invert().to_bytes();
        assert_eq!(ours, reference.invert(&value), "{}", hex_from_bytes(&value));
    }
}

/// Draws for the inversion of the signer, which OpenSSL checks.
const SECRET_INVERSION_DRAWS: usize = 10_000;

#[test]
fn passing_the_inversion_of_the_signer_matches_openssl() {
    let mut generator = SeededGenerator::new(0x2790);
    let mut reference = OpensslField::new();
    let mut values: Vec<[u8; FIELD_BYTES]> = edge_values()
        .into_iter()
        .filter(|value| !element(value).is_zero())
        .collect();
    for _ in 0..SECRET_INVERSION_DRAWS {
        values.push(generator.field_bytes());
    }
    for value in values {
        let ours = invert_secret(&element(&value)).to_bytes();
        assert_eq!(ours, reference.invert(&value), "{}", hex_from_bytes(&value));
    }
}

#[test]
fn breaking_zero_has_no_inverse_and_the_inversion_of_the_signer_gives_zero() {
    assert!(invert_secret(&FieldElement::ZERO).is_zero());
    let prime_in_tight_limbs = FieldElement::ZERO
        .add(&FieldElement::ONE.negate())
        .add(&FieldElement::ONE);
    assert!(invert_secret(&prime_in_tight_limbs).is_zero());
}

#[test]
fn neutral_the_inversion_of_the_signer_reads_the_value_and_not_the_limbs() {
    for limbs_at_the_edge in extreme_tight_elements() {
        let canonical = element(&limbs_at_the_edge.to_bytes());
        assert_eq!(
            invert_secret(&limbs_at_the_edge).to_bytes(),
            invert_secret(&canonical).to_bytes()
        );
        assert!(invert_secret(&limbs_at_the_edge).equals(&limbs_at_the_edge.invert()));
    }
}

#[test]
fn inverse_inverting_twice_by_the_signer_gives_the_element_back() {
    let mut generator = SeededGenerator::new(0x2791);
    for _ in 0..1_000 {
        let value = element(&generator.field_bytes());
        assert!(invert_secret(&invert_secret(&value)).equals(&value));
    }
}

/// The powers of two, 2^520 the last, and p - 2^k: their divisions steps run long, and every one must still end
/// within the 25 rounds of the bound.
#[test]
fn derived_an_element_times_the_inverse_of_the_signer_is_one() {
    let mut power_of_two = FieldElement::ONE;
    for _ in 0..521 {
        assert!(
            invert_secret(&power_of_two)
                .mul(&power_of_two)
                .equals(&FieldElement::ONE)
        );
        let opposite = power_of_two.negate();
        assert!(
            invert_secret(&opposite)
                .mul(&opposite)
                .equals(&FieldElement::ONE)
        );
        power_of_two = power_of_two.double();
    }
}

/// Bernstein and Yang, Theorem 11.2: for `d >= 46`, g is zero after `floor((49 d + 57) / 17)` division steps,
/// d = 521 here. The elements of the other tests end long before: only the bound shows that every one does.
#[test]
fn derived_the_inversion_of_the_signer_takes_the_steps_that_the_bound_asks() {
    const FIELD_BITS: u32 = 521;
    let steps_of_the_bound = (49 * FIELD_BITS + 57) / 17;
    assert_eq!(steps_of_the_bound, 1505);
    assert!(SECRET_INVERSION_STEPS >= steps_of_the_bound);
}

#[test]
fn passing_square_root_matches_openssl_up_to_sign() {
    let mut generator = SeededGenerator::new(0x2705);
    let mut reference = OpensslField::new();
    let mut checked_squares = 0;
    for _ in 0..DIFFERENTIAL_DRAWS {
        let value = generator.field_bytes();
        let ours = element(&value).sqrt();
        let theirs = reference.sqrt(&value);
        let (Some(our_root), Some(their_root)) = (ours, theirs) else {
            assert_eq!(
                ours.is_some(),
                theirs.is_some(),
                "{}",
                hex_from_bytes(&value)
            );
            continue;
        };
        let their_element = element(&their_root);
        assert!(our_root.equals(&their_element) || our_root.equals(&their_element.negate()));
        checked_squares += 1;
    }
    // About half of all elements are squares.
    assert!(checked_squares > DIFFERENTIAL_DRAWS / 3);
}

#[test]
fn breaking_encodings_at_or_above_the_prime_are_refused() {
    let prime = array_from_hex::<FIELD_BYTES>(common::FIELD_PRIME_HEX);
    let mut prime_plus_one = [0; FIELD_BYTES];
    prime_plus_one[0] = 2;
    let all_ones = [u8::MAX; FIELD_BYTES];
    let mut top_bit_above_520 = [0; FIELD_BYTES];
    top_bit_above_520[0] = 0x80;
    for refused in [prime, prime_plus_one, all_ones, top_bit_above_520] {
        assert_eq!(
            FieldElement::from_bytes(&refused).map(|value| value.to_bytes()),
            None,
            "{}",
            hex_from_bytes(&refused)
        );
    }
}

#[test]
fn breaking_non_squares_have_no_root() {
    // -1 is not a square modulo a prime p = 3 (mod 4).
    let minus_one = FieldElement::ONE.negate();
    assert_eq!(minus_one.sqrt().map(|root| root.to_bytes()), None);
    let three = FieldElement::from_small(3);
    let mut reference = OpensslField::new();
    let three_is_square = reference.sqrt(&three.to_bytes()).is_some();
    assert_eq!(three.sqrt().is_some(), three_is_square);
}

#[test]
fn breaking_limbs_beyond_the_tight_bound_are_refused() {
    let mut too_large_lower = [0; LIMB_COUNT];
    too_large_lower[3] = 1 << 59;
    let mut too_large_top = [0; LIMB_COUNT];
    too_large_top[LIMB_COUNT - 1] = 1 << 58;
    for limbs in [too_large_lower, too_large_top] {
        assert_eq!(
            FieldElement::from_tight_limbs(limbs).map(|value| value.limbs()),
            None
        );
    }
}

#[test]
fn neutral_zero_and_one_leave_elements_unchanged() {
    let mut generator = SeededGenerator::new(0x2706);
    for _ in 0..1_000 {
        let value = generator.field_bytes();
        let value_element = element(&value);
        assert_eq!(value_element.add(&FieldElement::ZERO).to_bytes(), value);
        assert_eq!(value_element.sub(&FieldElement::ZERO).to_bytes(), value);
        assert_eq!(value_element.mul(&FieldElement::ONE).to_bytes(), value);
    }
}

/// The bytes of p with any one of them lower: a number below p.
#[test]
fn neutral_a_number_written_as_p_but_for_one_byte_is_below_p() {
    for position in 0..FIELD_BYTES {
        let mut bytes = [0xff; FIELD_BYTES];
        bytes[0] = 0x01;
        bytes[position] -= 1;
        assert_eq!(element(&bytes).to_bytes(), bytes, "byte {position}");
    }
}

#[test]
fn neutral_the_representation_of_an_element_does_not_change_its_value() {
    // p + 1 and p + 5 written in limbs are the values 1 and 5.
    let mut prime_limbs = [(1_u64 << 58) - 1; LIMB_COUNT];
    prime_limbs[LIMB_COUNT - 1] = (1 << 57) - 1;
    let prime_as_limbs = FieldElement::from_tight_limbs(prime_limbs).unwrap();
    assert!(prime_as_limbs.is_zero());
    let one_more = prime_as_limbs.add(&FieldElement::ONE);
    assert_eq!(one_more.to_bytes(), FieldElement::ONE.to_bytes());
    assert!(one_more.equals(&FieldElement::ONE));
    assert!(!prime_as_limbs.is_odd());
    let five_more = prime_as_limbs.add(&FieldElement::from_small(5));
    assert!(five_more.is_odd());
}

#[test]
fn inverse_decoding_then_encoding_returns_the_same_bytes() {
    let mut generator = SeededGenerator::new(0x2707);
    let mut values = edge_values();
    for _ in 0..10_000 {
        values.push(generator.field_bytes());
    }
    for value in values {
        assert_eq!(element(&value).to_bytes(), value);
    }
}

#[test]
fn inverse_operations_undo_each_other() {
    let mut generator = SeededGenerator::new(0x2708);
    for _ in 0..2_000 {
        let left = element(&generator.field_bytes());
        let right = element(&generator.field_bytes());
        assert!(left.add(&right).sub(&right).equals(&left));
        assert!(left.negate().negate().equals(&left));
        assert!(left.invert().invert().equals(&left));
        if !left.is_zero() {
            assert!(left.mul(&left.invert()).equals(&FieldElement::ONE));
        }
        let square = left.square();
        let root = square.sqrt().unwrap();
        assert!(root.equals(&left) || root.equals(&left.negate()));
    }
}

#[test]
fn derived_extreme_limbs_give_exact_results_and_tight_outputs() {
    let mut reference = OpensslField::new();
    let extremes = extreme_tight_elements();
    for left in &extremes {
        let left_bytes = reference.value_of_limbs(&left.limbs());
        assert_eq!(left.to_bytes(), left_bytes);
        for right in &extremes {
            let right_bytes = reference.value_of_limbs(&right.limbs());
            let results = [
                (left.mul(right), reference.mul(&left_bytes, &right_bytes)),
                (left.add(right), reference.add(&left_bytes, &right_bytes)),
                (left.sub(right), reference.sub(&left_bytes, &right_bytes)),
                (left.square(), reference.mul(&left_bytes, &left_bytes)),
                (left.mul_small(16), reference.mul(&left_bytes, &[16])),
            ];
            for (ours, theirs) in results {
                assert!(
                    FieldElement::from_tight_limbs(ours.limbs()).is_some(),
                    "{:?}",
                    ours.limbs()
                );
                assert_eq!(ours.to_bytes(), theirs);
            }
        }
    }
}

#[test]
fn derived_square_equals_self_product_and_parity_follows_the_canonical_value() {
    let mut generator = SeededGenerator::new(0x2709);
    for _ in 0..10_000 {
        let value = generator.field_bytes();
        let value_element = element(&value);
        assert_eq!(
            value_element.square().to_bytes(),
            value_element.mul(&value_element).to_bytes()
        );
        assert_eq!(value_element.is_odd(), value[FIELD_BYTES - 1] & 1 == 1);
    }
}

#[test]
fn derived_the_prime_is_three_modulo_four_and_matches_sec2() {
    // The square root as 519 squarings relies on p = 3 (mod 4), with (p + 1) / 4 = 2^519.
    let prime = bytes_from_hex(common::FIELD_PRIME_HEX);
    assert_eq!(prime[FIELD_BYTES - 1] & 3, 3);
    assert_eq!(prime[0], 1);
    assert!(prime[1..].iter().all(|byte| *byte == u8::MAX));
}
