// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The reading of a point, written again so that the tools of the proofs can read it, against the form it had:
//! the same points and the same refusals.

#![allow(
    clippy::expect_used,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

use bitcoin2050_p521_schnorr::hazmat::{AffinePoint, FIELD_BYTES, FieldElement};

/// Drawn x coordinates for each comparison: about half of them have a point.
const DRAWS: usize = 200;

/// A small generator of bytes, so that the draws are the same on every run.
struct Draws(u64);

impl Draws {
    fn next_byte(&mut self) -> u8 {
        // The constants of Knuth's MMIX generator.
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0.to_be_bytes()[0]
    }

    /// A number below 2^520, so below p.
    fn coordinate(&mut self) -> FieldElement {
        let mut bytes: [u8; FIELD_BYTES] = core::array::from_fn(|_| self.next_byte());
        bytes[0] = 0;
        FieldElement::from_bytes(&bytes).expect("a number below p")
    }
}

/// `x^3 - 3x`.
fn cubic_part(x_coordinate: &FieldElement) -> FieldElement {
    let x_cubed = x_coordinate.square().mul(x_coordinate);
    x_cubed.sub(&x_coordinate.mul_small(3))
}

/// `x^3 - 3x + b`, where b is what the base point says it is.
fn right_side(x_coordinate: &FieldElement) -> FieldElement {
    let generator = AffinePoint::GENERATOR;
    let curve_b = generator
        .y_coordinate()
        .square()
        .sub(&cubic_part(generator.x_coordinate()));
    cubic_part(x_coordinate).add(&curve_b)
}

/// The reading as it was written: the root leaves the function by a question mark.
fn earlier_from_x_and_parity(x_coordinate: &FieldElement, y_is_odd: bool) -> Option<AffinePoint> {
    let root = right_side(x_coordinate).sqrt()?;
    let y_coordinate = if root.is_odd() == y_is_odd {
        root
    } else {
        root.negate()
    };
    if y_coordinate.is_odd() != y_is_odd {
        return None;
    }
    AffinePoint::from_coordinates(*x_coordinate, y_coordinate)
}

/// Whether both forms give the same point, or both give none.
fn agree(x_coordinate: &FieldElement, y_is_odd: bool) -> bool {
    let now = AffinePoint::from_x_and_parity(x_coordinate, y_is_odd);
    let earlier = earlier_from_x_and_parity(x_coordinate, y_is_odd);
    match (now, earlier) {
        (Some(now), Some(earlier)) => now.equals(&earlier),
        (None, None) => true,
        _ => false,
    }
}

#[test]
fn passing_a_point_is_read_as_its_earlier_form_on_drawn_coordinates() {
    let mut draws = Draws(0x5eed);
    let mut read = 0;
    for _ in 0..DRAWS {
        let x_coordinate = draws.coordinate();
        assert!(agree(&x_coordinate, false));
        assert!(agree(&x_coordinate, true));
        read += usize::from(AffinePoint::from_x_and_parity(&x_coordinate, false).is_some());
    }
    assert!(read > 0 && read < DRAWS);
}

#[test]
fn breaking_a_coordinate_without_a_point_is_refused_by_both_forms() {
    let mut draws = Draws(0xbad);
    let without_point = (0..DRAWS)
        .map(|_| draws.coordinate())
        .find(|x_coordinate| right_side(x_coordinate).sqrt().is_none())
        .expect("half of the coordinates have no point");
    for y_is_odd in [false, true] {
        assert!(AffinePoint::from_x_and_parity(&without_point, y_is_odd).is_none());
        assert!(earlier_from_x_and_parity(&without_point, y_is_odd).is_none());
    }
}

#[test]
fn neutral_the_coordinate_is_given_back_as_it_came() {
    let x_coordinate = *AffinePoint::GENERATOR.x_coordinate();
    let point = AffinePoint::from_x_and_parity(&x_coordinate, true).expect("a point");
    assert_eq!(point.x_coordinate().limbs(), x_coordinate.limbs());
}

#[test]
fn inverse_the_other_parity_gives_the_opposite_point() {
    let x_coordinate = *AffinePoint::GENERATOR.x_coordinate();
    let even = AffinePoint::from_x_and_parity(&x_coordinate, false).expect("a point");
    let odd = AffinePoint::from_x_and_parity(&x_coordinate, true).expect("a point");
    assert!(even.negate().equals(&odd));
    assert!(even.equals(&AffinePoint::GENERATOR) || odd.equals(&AffinePoint::GENERATOR));
}

#[test]
fn derived_a_point_that_is_read_is_on_the_curve_with_the_parity_asked() {
    let mut draws = Draws(0xde71);
    for _ in 0..DRAWS {
        let x_coordinate = draws.coordinate();
        for y_is_odd in [false, true] {
            if let Some(point) = AffinePoint::from_x_and_parity(&x_coordinate, y_is_odd) {
                assert!(point.is_on_curve());
                assert_eq!(point.y_coordinate().is_odd(), y_is_odd);
            }
        }
    }
}
