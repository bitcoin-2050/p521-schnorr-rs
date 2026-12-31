// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Verification: `s G = R + e P`, with `e = D(32, "schnorr/challenge", C(R), C(P), message)`. Source:
//! libp521, `docs/wiki/specs/packed.md`, "Schnorr and batch verification".
//!
//! The checks that cost little come first, so that a malformed signature costs no square root.

use core::fmt;

use crate::draft::{CHALLENGE_BYTES, CHALLENGE_TAG};
use crate::encoding::{
    PUBLIC_KEY_BYTES, PointError, SIGNATURE_BYTES, SIGNATURE_RESERVED_BITS, SignatureParts,
    decode_coordinate, decode_point, encode_point,
};
use crate::error::{PublicKeyError, VerificationError};
use crate::point::AffinePoint;
use crate::scalar::Scalar;
use crate::transcript::hash_three_fields;
use crate::verify_multiply::generator_minus_point;
use crate::wnaf::PublicNumber;

/// A public key: a point of the curve, and its 66 bytes.
#[derive(Clone, Copy)]
pub struct PublicKey {
    pub(crate) point: AffinePoint,
    pub(crate) encoding: [u8; PUBLIC_KEY_BYTES],
}

/// A signature split and read.
pub(crate) struct DecodedSignature {
    pub(crate) nonce_point: AffinePoint,
    pub(crate) response: Scalar,
}

impl PublicKey {
    /// Reads the 66 bytes of a public key.
    ///
    /// # Errors
    ///
    /// In this order: the length, the reserved bits, the size of the coordinate, then the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PublicKeyError> {
        let Ok(point_bytes) = <&[u8; PUBLIC_KEY_BYTES]>::try_from(bytes) else {
            return Err(PublicKeyError::WrongLength {
                length: bytes.len(),
            });
        };
        match decode_point(point_bytes) {
            Ok(point) => Ok(Self {
                point,
                encoding: *point_bytes,
            }),
            Err(PointError::ReservedBitsSet) => Err(PublicKeyError::ReservedBitsSet {
                first_byte: point_bytes[0],
            }),
            Err(PointError::CoordinateNotBelowPrime) => {
                Err(PublicKeyError::CoordinateNotBelowPrime)
            }
            Err(PointError::NotOnCurve) => Err(PublicKeyError::NotOnCurve),
        }
    }

    /// The key of a point.
    pub(crate) fn from_point(point: &AffinePoint) -> Self {
        Self {
            point: *point,
            encoding: encode_point(point),
        }
    }

    /// The 66 bytes of the key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.encoding
    }

    /// Checks a signature of `message`.
    ///
    /// # Errors
    ///
    /// In this order: the length, the reserved bits, the two numbers, the point, then the equation.
    ///
    /// ```
    /// use bitcoin2050_p521_schnorr::{SecretKey, VerificationError};
    ///
    /// fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     // A key that anyone can guess: only for an example.
    ///     let mut secret = [0; 66];
    ///     secret[65] = 7;
    ///     let secret_key = SecretKey::from_bytes(&secret)?;
    ///     let signature = secret_key.sign(b"message", &[0; 32])?;
    ///
    ///     let public_key = secret_key.public_key();
    ///     assert_eq!(public_key.verify(b"message", &signature), Ok(()));
    ///     assert_eq!(
    ///         public_key.verify(b"another", &signature),
    ///         Err(VerificationError::EquationFails)
    ///     );
    ///     Ok(())
    /// }
    /// ```
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerificationError> {
        let parts = read_wire(signature)?;
        verify_parts(self, message, &parts)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.encoding == other.encoding
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    /// The 66 bytes in hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicKey(")?;
        for byte in self.encoding {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// The bytes of e.
#[must_use]
pub fn challenge(
    nonce_point: &[u8; PUBLIC_KEY_BYTES],
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8],
) -> [u8; CHALLENGE_BYTES] {
    hash_three_fields(CHALLENGE_TAG, nonce_point, public_key, message)
}

/// Checks the length and the reserved bits of a signature, and splits it.
pub(crate) fn read_wire(signature: &[u8]) -> Result<SignatureParts, VerificationError> {
    let Ok(wire) = <&[u8; SIGNATURE_BYTES]>::try_from(signature) else {
        return Err(VerificationError::WrongSignatureLength {
            length: signature.len(),
        });
    };
    if wire[0] & SIGNATURE_RESERVED_BITS != 0 {
        return Err(VerificationError::SignatureReservedBitsSet {
            first_byte: wire[0],
        });
    }
    Ok(SignatureParts::split(wire))
}

/// Reads R and s from their parts: both numbers first, then the square root of R. The split leaves no
/// reserved bit, so what is refused in the coordinate is its size.
pub(crate) fn decode_parts(parts: &SignatureParts) -> Result<DecodedSignature, VerificationError> {
    let Ok((x_coordinate, y_is_odd)) = decode_coordinate(&parts.nonce_point) else {
        return Err(VerificationError::NonceCoordinateNotBelowPrime);
    };
    let Some(response) = Scalar::from_bytes(&parts.response) else {
        return Err(VerificationError::ResponseNotBelowOrder);
    };
    let Some(nonce_point) = AffinePoint::from_x_and_parity(&x_coordinate, y_is_odd) else {
        return Err(VerificationError::NonceNotOnCurve);
    };
    Ok(DecodedSignature {
        nonce_point,
        response,
    })
}

/// Verifies a signature already split.
pub(crate) fn verify_parts(
    public_key: &PublicKey,
    message: &[u8],
    parts: &SignatureParts,
) -> Result<(), VerificationError> {
    let decoded = decode_parts(parts)?;
    let challenge_bytes = challenge(&parts.nonce_point, &public_key.encoding, message);
    let combination = generator_minus_point(
        &PublicNumber::from_bytes(&parts.response),
        &PublicNumber::from_bytes(&challenge_bytes),
        &public_key.point,
    );
    if combination.equals_affine(&decoded.nonce_point) {
        Ok(())
    } else {
        Err(VerificationError::EquationFails)
    }
}
