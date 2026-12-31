// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the signatures made by several people share: a public nonce of two points, and the share of a
//! signer.

use core::error::Error;
use core::fmt::{self, Debug, Display, Formatter};

use crate::encoding::{PUBLIC_KEY_BYTES, PointError, decode_point, encode_point};
use crate::point::AffinePoint;
use crate::scalar::SCALAR_BYTES;

/// Bytes of the public part of a nonce: two points.
pub const PUBLIC_NONCE_BYTES: usize = 2 * PUBLIC_KEY_BYTES;
/// Bytes of the share of a signer.
pub const SHARE_BYTES: usize = SCALAR_BYTES;

/// Why the bytes of a public nonce are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicNonceError {
    /// A bit that must be zero is set in the first byte of one of its two points.
    ReservedBitsSet {
        /// The byte received.
        first_byte: u8,
    },
    /// A coordinate is not below the prime of the field.
    CoordinateNotBelowPrime,
    /// No point of the curve has one of the coordinates.
    NotOnCurve,
}

impl Display for PublicNonceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedBitsSet { first_byte } => write!(
                formatter,
                "a reserved bit is set in the first byte of a point, {first_byte:#04x}"
            ),
            Self::CoordinateNotBelowPrime => {
                formatter.write_str("a point is not below the prime of the field")
            }
            Self::NotOnCurve => formatter.write_str("a point is not on the curve"),
        }
    }
}

impl Error for PublicNonceError {}

/// The public part of a nonce, to send to the other signers. The bytes that come from them are read when the
/// session starts, which names the one whose nonce is bad.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicNonce {
    bytes: [u8; PUBLIC_NONCE_BYTES],
}

/// The two points of a public nonce.
pub(crate) struct NoncePoints {
    pub(crate) first: AffinePoint,
    pub(crate) second: AffinePoint,
}

impl PublicNonce {
    /// A public nonce as it was received.
    #[must_use]
    pub fn from_bytes(bytes: [u8; PUBLIC_NONCE_BYTES]) -> Self {
        Self { bytes }
    }

    /// Its 132 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_NONCE_BYTES] {
        self.bytes
    }

    pub(crate) fn from_points(first: &AffinePoint, second: &AffinePoint) -> Self {
        let mut bytes = [0; PUBLIC_NONCE_BYTES];
        bytes[..PUBLIC_KEY_BYTES].copy_from_slice(&encode_point(first));
        bytes[PUBLIC_KEY_BYTES..].copy_from_slice(&encode_point(second));
        Self { bytes }
    }

    pub(crate) fn decode(&self) -> Result<NoncePoints, PublicNonceError> {
        Ok(NoncePoints {
            first: decode_half(&self.bytes, 0)?,
            second: decode_half(&self.bytes, PUBLIC_KEY_BYTES)?,
        })
    }
}

/// The point that starts at a place of a public nonce.
fn decode_half(
    bytes: &[u8; PUBLIC_NONCE_BYTES],
    start: usize,
) -> Result<AffinePoint, PublicNonceError> {
    let mut encoding = [0; PUBLIC_KEY_BYTES];
    encoding.copy_from_slice(&bytes[start..start + PUBLIC_KEY_BYTES]);
    decode_point(&encoding).map_err(|error| match error {
        PointError::ReservedBitsSet => PublicNonceError::ReservedBitsSet {
            first_byte: encoding[0],
        },
        PointError::CoordinateNotBelowPrime => PublicNonceError::CoordinateNotBelowPrime,
        PointError::NotOnCurve => PublicNonceError::NotOnCurve,
    })
}

impl Debug for PublicNonce {
    /// The 132 bytes in hexadecimal.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicNonce(")?;
        for byte in self.bytes {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// What one of the signers adds to a signature. It is not a signature, and proves nothing to someone outside
/// the session, which reads and checks the bytes that come from the others.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureShare {
    bytes: [u8; SHARE_BYTES],
}

impl SignatureShare {
    /// A share as it was received.
    #[must_use]
    pub fn from_bytes(bytes: [u8; SHARE_BYTES]) -> Self {
        Self { bytes }
    }

    /// Its 66 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SHARE_BYTES] {
        self.bytes
    }
}

impl Debug for SignatureShare {
    /// The 66 bytes in hexadecimal.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignatureShare(")?;
        for byte in self.bytes {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// Whether secret bytes are all zero: a buffer nobody filled, or one that made a nonce already. Reveals the
/// answer only.
pub(crate) fn are_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0, |bits, byte| bits | byte) == 0
}
