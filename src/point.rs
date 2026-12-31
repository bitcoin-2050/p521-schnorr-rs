// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Points of secp521r1 and their addition.
//!
//! Jacobian coordinates (X, Y, Z) stand for the point `(X/Z^2, Y/Z^3)`, and Z = 0 for infinity. The
//! formulas are those of the Explicit-Formulas Database (Bernstein and Lange,
//! `hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html`, for a = -3): dbl-2001-b, add-2007-bl and
//! madd-2007-bl. The names of the database are in the comments.
//!
//! The functions that compare, test for infinity or choose a formula branch on the points: they are for
//! public values only. The doubling and the additions called "unchecked" have no branch. These additions
//! are wrong for a point added to itself, to its opposite or to infinity, but in a way that shows: the
//! result has Z = 0, and everything computed from it keeps Z = 0. A caller that ends with Z = 0 starts
//! again with the checked addition. Signing adds with the mixed one where these cases cannot come
//! (`generator_multiply.rs` says why), and makes its last addition with a complete formula.

use crate::curve::{GENERATOR_X, GENERATOR_Y, curve_right_side};
use crate::field::FieldElement;

/// A point of the curve other than infinity.
#[derive(Clone, Copy)]
pub struct AffinePoint {
    pub(crate) x_coordinate: FieldElement,
    pub(crate) y_coordinate: FieldElement,
}

/// A point, possibly infinity.
#[derive(Clone, Copy)]
pub struct JacobianPoint {
    pub(crate) x_numerator: FieldElement,
    pub(crate) y_numerator: FieldElement,
    pub(crate) z_denominator: FieldElement,
}

/// The coordinates of two points brought to the same denominator, and their z powers.
struct CommonDenominator {
    first_z_squared: FieldElement,  // Z1Z1
    second_z_squared: FieldElement, // Z2Z2
    first_x: FieldElement,          // U1
    second_x: FieldElement,         // U2
    first_y: FieldElement,          // S1
    second_y: FieldElement,         // S2
}

/// What the two unchecked additions have computed when their last steps begin.
struct AdditionTerms {
    first_x: FieldElement,          // U1, or X1
    first_y: FieldElement,          // S1, or Y1
    x_gap: FieldElement,            // H
    twice_y_gap: FieldElement,      // r
    four_gap_squared: FieldElement, // I
    sum_z: FieldElement,            // Z3
}

impl AffinePoint {
    /// The base point G.
    pub const GENERATOR: Self = Self {
        x_coordinate: GENERATOR_X,
        y_coordinate: GENERATOR_Y,
    };

    /// The point with these coordinates, or nothing when they are not on the curve.
    #[must_use]
    pub fn from_coordinates(
        x_coordinate: FieldElement,
        y_coordinate: FieldElement,
    ) -> Option<Self> {
        let point = Self {
            x_coordinate,
            y_coordinate,
        };
        if point.is_on_curve() {
            Some(point)
        } else {
            None
        }
    }

    /// x.
    #[must_use]
    pub fn x_coordinate(&self) -> &FieldElement {
        &self.x_coordinate
    }

    /// y.
    #[must_use]
    pub fn y_coordinate(&self) -> &FieldElement {
        &self.y_coordinate
    }

    /// Whether two points are equal.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        self.x_coordinate.equals(&other.x_coordinate)
            && self.y_coordinate.equals(&other.y_coordinate)
    }

    /// Whether `y^2 = x^3 - 3x + b`.
    #[must_use]
    pub fn is_on_curve(&self) -> bool {
        let right_side = curve_right_side(&self.x_coordinate);
        self.y_coordinate.square().equals(&right_side)
    }

    /// The point with this x and a y of this parity, or nothing when no point has this x. No point
    /// has y = 0, whose order would be 2 when the order of the curve is an odd prime: both parities
    /// always exist. The last test holds for every point, and costs nothing beside the root.
    #[allow(
        clippy::question_mark,
        reason = "the translation that the proofs speak of does not read this operator on an Option"
    )]
    #[must_use]
    pub fn from_x_and_parity(x_coordinate: &FieldElement, y_is_odd: bool) -> Option<Self> {
        let Some(root) = curve_right_side(x_coordinate).sqrt() else {
            return None;
        };
        let y_coordinate = if root.is_odd() == y_is_odd {
            root
        } else {
            root.negate()
        };
        if y_coordinate.is_odd() != y_is_odd {
            return None;
        }
        Some(Self {
            x_coordinate: *x_coordinate,
            y_coordinate,
        })
    }

    /// The opposite point.
    #[must_use]
    pub fn negate(&self) -> Self {
        Self {
            x_coordinate: self.x_coordinate,
            y_coordinate: self.y_coordinate.negate(),
        }
    }

    /// The same point with Z = 1.
    #[must_use]
    pub fn to_jacobian(&self) -> JacobianPoint {
        JacobianPoint {
            x_numerator: self.x_coordinate,
            y_numerator: self.y_coordinate,
            z_denominator: FieldElement::ONE,
        }
    }
}

impl CommonDenominator {
    fn from_points(first: &JacobianPoint, second: &JacobianPoint) -> Self {
        let first_z_squared = first.z_denominator.square();
        let second_z_squared = second.z_denominator.square();
        let first_z_cubed = first.z_denominator.mul(&first_z_squared);
        let second_z_cubed = second.z_denominator.mul(&second_z_squared);
        Self {
            first_x: first.x_numerator.mul(&second_z_squared),
            second_x: second.x_numerator.mul(&first_z_squared),
            first_y: first.y_numerator.mul(&second_z_cubed),
            second_y: second.y_numerator.mul(&first_z_cubed),
            first_z_squared,
            second_z_squared,
        }
    }
}

impl AdditionTerms {
    /// `X3 = r^2 - J - 2V` and `Y3 = r (V - X3) - 2 S1 J`, with `J = H I` and `V = U1 I`.
    #[inline]
    fn finish(&self) -> JacobianPoint {
        let gap_cubed = self.x_gap.mul(&self.four_gap_squared); // J
        let scaled_x = self.first_x.mul(&self.four_gap_squared); // V
        let sum_x = self
            .twice_y_gap
            .square()
            .sub(&gap_cubed)
            .sub(&scaled_x.double());
        let twice_y_cube = self.first_y.mul(&gap_cubed).double();
        let sum_y = self
            .twice_y_gap
            .mul(&scaled_x.sub(&sum_x))
            .sub(&twice_y_cube);
        JacobianPoint {
            x_numerator: sum_x,
            y_numerator: sum_y,
            z_denominator: self.sum_z,
        }
    }
}

impl JacobianPoint {
    /// Infinity, the neutral element.
    pub const INFINITY: Self = Self {
        x_numerator: FieldElement::ONE,
        y_numerator: FieldElement::ONE,
        z_denominator: FieldElement::ZERO,
    };

    /// Whether the point is infinity.
    #[must_use]
    pub fn is_infinity(&self) -> bool {
        self.z_denominator.is_zero()
    }

    /// The affine coordinates, by one inversion, or nothing for infinity.
    #[must_use]
    pub fn to_affine(&self) -> Option<AffinePoint> {
        if self.is_infinity() {
            return None;
        }
        let z_inverse = self.z_denominator.invert();
        let z_inverse_squared = z_inverse.square();
        let z_inverse_cubed = z_inverse_squared.mul(&z_inverse);
        Some(AffinePoint {
            x_coordinate: self.x_numerator.mul(&z_inverse_squared),
            y_coordinate: self.y_numerator.mul(&z_inverse_cubed),
        })
    }

    /// Whether the point is this affine point, without an inversion: `X = x Z^2` and `Y = y Z^3`.
    #[must_use]
    pub fn equals_affine(&self, affine: &AffinePoint) -> bool {
        if self.is_infinity() {
            return false;
        }
        let z_squared = self.z_denominator.square();
        let z_cubed = z_squared.mul(&self.z_denominator);
        self.x_numerator
            .equals(&affine.x_coordinate.mul(&z_squared))
            && self.y_numerator.equals(&affine.y_coordinate.mul(&z_cubed))
    }

    /// Whether two points are equal and not infinity.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        if self.is_infinity() || other.is_infinity() {
            return false;
        }
        let common = CommonDenominator::from_points(self, other);
        common.first_x.equals(&common.second_x) && common.first_y.equals(&common.second_y)
    }

    /// The opposite point.
    #[must_use]
    pub fn negate(&self) -> Self {
        Self {
            x_numerator: self.x_numerator,
            y_numerator: self.y_numerator.negate(),
            z_denominator: self.z_denominator,
        }
    }

    /// 2P, formula dbl-2001-b. Right for every point, infinity included: `Z3 = 2 Y Z = 0`.
    #[must_use]
    pub fn double(&self) -> Self {
        let z_squared = self.z_denominator.square(); // delta
        let y_squared = self.y_numerator.square(); // gamma
        let x_y_squared = self.x_numerator.mul(&y_squared); // beta
        let x_minus_z_squared = self.x_numerator.sub(&z_squared);
        let x_plus_z_squared = self.x_numerator.add(&z_squared);
        let slope = x_minus_z_squared.mul(&x_plus_z_squared).mul_small(3); // alpha
        let doubled_x = slope.square().sub(&x_y_squared.mul_small(8));
        let doubled_z = self
            .y_numerator
            .add(&self.z_denominator)
            .square()
            .sub(&y_squared)
            .sub(&z_squared);
        let four_beta_minus_x = x_y_squared.mul_small(4).sub(&doubled_x);
        let doubled_y = slope
            .mul(&four_beta_minus_x)
            .sub(&y_squared.square().mul_small(8));
        Self {
            x_numerator: doubled_x,
            y_numerator: doubled_y,
            z_denominator: doubled_z,
        }
    }

    /// P + Q for an affine Q, formula madd-2007-bl, unchecked.
    #[must_use]
    pub fn add_affine_unchecked(&self, other: &AffinePoint) -> Self {
        let z_squared = self.z_denominator.square(); // Z1Z1
        let z_cubed = self.z_denominator.mul(&z_squared);
        let x_gap = other.x_coordinate.mul(&z_squared).sub(&self.x_numerator);
        let y_gap = other.y_coordinate.mul(&z_cubed).sub(&self.y_numerator);
        let gap_squared = x_gap.square(); // HH
        // (Z1 + H)^2 - Z1Z1 - HH
        let sum_z = self
            .z_denominator
            .add(&x_gap)
            .square()
            .sub(&z_squared)
            .sub(&gap_squared);
        let terms = AdditionTerms {
            first_x: self.x_numerator,
            first_y: self.y_numerator,
            x_gap,
            twice_y_gap: y_gap.double(),
            four_gap_squared: gap_squared.mul_small(4),
            sum_z,
        };
        terms.finish()
    }

    /// P + Q, formula add-2007-bl, unchecked.
    #[must_use]
    pub fn add_unchecked(&self, other: &Self) -> Self {
        let common = CommonDenominator::from_points(self, other);
        let x_gap = common.second_x.sub(&common.first_x);
        // ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) H
        let sum_z = self
            .z_denominator
            .add(&other.z_denominator)
            .square()
            .sub(&common.first_z_squared)
            .sub(&common.second_z_squared)
            .mul(&x_gap);
        let terms = AdditionTerms {
            first_x: common.first_x,
            first_y: common.first_y,
            x_gap,
            twice_y_gap: common.second_y.sub(&common.first_y).double(),
            four_gap_squared: x_gap.double().square(),
            sum_z,
        };
        terms.finish()
    }

    /// P + Q for any two points.
    #[must_use]
    pub fn add_checked(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let common = CommonDenominator::from_points(self, other);
        if !common.first_x.equals(&common.second_x) {
            return self.add_unchecked(other);
        }
        if common.first_y.equals(&common.second_y) {
            return self.double();
        }
        Self::INFINITY
    }
}
