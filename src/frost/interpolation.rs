// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The arithmetic of a shared key: identifiers as numbers, and the factor that turns the share of each
//! signer into a part of the key (Shamir, 1979; RFC 9591, section 4.2). Everything here is public: the time
//! depends on the values.

use core::num::NonZeroU16;

use crate::curve::ORDER_BYTES;
use crate::scalar::{SCALAR_BYTES, Scalar};

/// The number of an identifier.
pub(super) fn scalar_of(identifier: NonZeroU16) -> Scalar {
    Scalar::from_bytes_reduced(&identifier.get().to_be_bytes())
}

/// `1 / scalar` modulo n, as `scalar^(n - 2)`, from the highest bit of the exponent down.
fn invert(scalar: &Scalar) -> Scalar {
    let mut exponent = ORDER_BYTES;
    // The last byte of n is 9.
    exponent[SCALAR_BYTES - 1] -= 2;
    let mut power = Scalar::ONE;
    for byte in exponent {
        for bit in (0..u8::BITS).rev() {
            power = power.mul(&power);
            if (byte >> bit) & 1 == 1 {
                power = power.mul(scalar);
            }
        }
    }
    power
}

/// The product of `x_j / (x_j - x_i)` over the other signers: what the share of the signer `own` is
/// multiplied by. The identifiers are all different.
pub(super) fn interpolation_factor(
    identifiers: impl Iterator<Item = NonZeroU16>,
    own: NonZeroU16,
) -> Scalar {
    let minus_own = scalar_of(own).negate();
    let mut numerator = Scalar::ONE;
    let mut denominator = Scalar::ONE;
    for identifier in identifiers {
        if identifier != own {
            let other = scalar_of(identifier);
            numerator = numerator.mul(&other);
            denominator = denominator.mul(&other.add(&minus_own));
        }
    }
    numerator.mul(&invert(&denominator))
}
