// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A key and a number, added: what the tweaks, the derivation and the joint keys all do. The number may be a secret; the
//! points are public.

use crate::generator_multiply::multiply_generator_secret;
use crate::no_key::NoKey;
use crate::point::AffinePoint;
use crate::scalar::Scalar;

/// `P + t G`.
pub(crate) fn point_plus_multiple(
    point: &AffinePoint,
    scalar: &Scalar,
) -> Result<AffinePoint, NoKey> {
    if scalar.is_zero() {
        return Ok(*point);
    }
    let multiple = multiply_generator_secret(scalar).ok_or(NoKey::ComputationFault)?;
    point
        .to_jacobian()
        .add_checked(&multiple.to_jacobian())
        .to_affine()
        .ok_or(NoKey::NothingLeft)
}
