// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The bytes of a point and of a signature. Source: libp521, `docs/wiki/specs/packed.md`, "Point
//! encoding" and "Final signature encoding".
//!
//! ```text
//! point:      C(P) = 66 bytes of x + 2^527 (y mod 2)         first byte [y000000x]
//! signature:  [y00000sx] || 65 bytes of x || 65 bytes of s   131 bytes
//! ```
//!
//! In a first byte, y is the parity of y, x the bit 520 of x and s the bit 520 of s.

use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::field::{FIELD_BYTES, FieldElement};
use crate::point::AffinePoint;
use crate::scalar::SCALAR_BYTES;

/// Bytes of a public key.
pub const PUBLIC_KEY_BYTES: usize = FIELD_BYTES;
/// Bytes of a signature.
pub const SIGNATURE_BYTES: usize = 131;

/// The bits of the first byte of a point.
const POINT_PARITY_BIT: u8 = 0x80;
pub(crate) const POINT_RESERVED_BITS: u8 = 0x7e;
/// The bits of the first byte of a signature: those of its point, the high bit of s, the others.
const SIGNATURE_POINT_BITS: u8 = 0x81;
const SIGNATURE_RESPONSE_HIGH_BIT: u8 = 0x02;
pub(crate) const SIGNATURE_RESERVED_BITS: u8 = 0x7c;

/// Why the bytes of a point are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointError {
    /// A bit that must be zero is set in the first byte.
    ReservedBitsSet,
    /// The x coordinate is p or more.
    CoordinateNotBelowPrime,
    /// No point of the curve has this x coordinate.
    NotOnCurve,
}

impl Display for PointError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ReservedBitsSet => "a reserved bit is set in the first byte of the point",
            Self::CoordinateNotBelowPrime => "the point is not below the prime of the field",
            Self::NotOnCurve => "no point of the curve has this x coordinate",
        })
    }
}

impl Error for PointError {}

/// The two halves of a signature, as they are hashed and verified.
pub struct SignatureParts {
    /// C(R), the point of the nonce.
    pub nonce_point: [u8; PUBLIC_KEY_BYTES],
    /// S(s), the response.
    pub response: [u8; SCALAR_BYTES],
}

/// C(P). The parity is public, as the point is; it is written without a branch all the same, so that the
/// time of signing, which encodes R, does not depend on it and a measurement of that time shows secrets alone.
#[must_use]
pub fn encode_point(point: &AffinePoint) -> [u8; PUBLIC_KEY_BYTES] {
    let mut point_bytes = point.x_coordinate.to_bytes();
    point_bytes[0] |= u8::from(point.y_coordinate.is_odd()) * POINT_PARITY_BIT;
    point_bytes
}

/// Reads x and whether y is odd, with the checks that need no square root.
///
/// # Errors
///
/// The reserved bits, then the size of x.
pub fn decode_coordinate(
    point_bytes: &[u8; PUBLIC_KEY_BYTES],
) -> Result<(FieldElement, bool), PointError> {
    if point_bytes[0] & POINT_RESERVED_BITS != 0 {
        return Err(PointError::ReservedBitsSet);
    }
    let mut x_bytes = *point_bytes;
    x_bytes[0] &= !POINT_PARITY_BIT;
    let y_is_odd = point_bytes[0] & POINT_PARITY_BIT != 0;
    match FieldElement::from_bytes(&x_bytes) {
        Some(x_coordinate) => Ok((x_coordinate, y_is_odd)),
        None => Err(PointError::CoordinateNotBelowPrime),
    }
}

/// Reads a point.
///
/// # Errors
///
/// Those of [`decode_coordinate`], then an x that no point has.
pub fn decode_point(point_bytes: &[u8; PUBLIC_KEY_BYTES]) -> Result<AffinePoint, PointError> {
    let (x_coordinate, y_is_odd) = decode_coordinate(point_bytes)?;
    match AffinePoint::from_x_and_parity(&x_coordinate, y_is_odd) {
        Some(point) => Ok(point),
        None => Err(PointError::NotOnCurve),
    }
}

impl SignatureParts {
    /// Splits the 131 bytes of a signature whose reserved bits are zero.
    #[must_use]
    pub fn split(wire: &[u8; SIGNATURE_BYTES]) -> Self {
        let mut nonce_point = [0; PUBLIC_KEY_BYTES];
        let mut response = [0; SCALAR_BYTES];
        nonce_point[0] = wire[0] & SIGNATURE_POINT_BITS;
        response[0] = (wire[0] & SIGNATURE_RESPONSE_HIGH_BIT) >> 1;
        let mut i = 1;
        while i < PUBLIC_KEY_BYTES {
            nonce_point[i] = wire[i];
            response[i] = wire[PUBLIC_KEY_BYTES - 1 + i];
            i += 1;
        }
        Self {
            nonce_point,
            response,
        }
    }

    /// Joins the two halves into 131 bytes. The first byte of S(s) is 0 or 1.
    #[must_use]
    pub fn join(&self) -> [u8; SIGNATURE_BYTES] {
        let mut wire = [0; SIGNATURE_BYTES];
        wire[0] = self.nonce_point[0] | (self.response[0] << 1);
        let mut i = 1;
        while i < PUBLIC_KEY_BYTES {
            wire[i] = self.nonce_point[i];
            wire[PUBLIC_KEY_BYTES - 1 + i] = self.response[i];
            i += 1;
        }
        wire
    }
}
