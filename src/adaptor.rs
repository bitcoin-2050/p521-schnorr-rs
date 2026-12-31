// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

#![doc = include_str!("../docs/adaptor.md")]

// Source: libp521, docs/wiki/specs/packed.md, "Adaptor signatures", draft 6:
//
//   k  = the scalar of D(66, "schnorr/adaptor/nonce", w, C(P), C(T), message), w as in sign.rs
//   R  = k G + T;  e = the challenge of an ordinary signature
//   s' = k + e d;  the pre-signature is C(R) || S(s')
//   it is good when s' G - e P = R - T, and R is not T
//   s  = s' + t;   t = s - s'
//
// The secrets are d, w, k, and t as long as the signature is not public.

use core::error::Error;
use core::fmt::{self, Debug, Display, Formatter};

use crate::draft::scalar_from_draw;
use crate::encoding::{
    POINT_RESERVED_BITS, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SignatureParts, encode_point,
};
use crate::error::{SignError, VerificationError};
use crate::key_addition::point_plus_multiple;
use crate::no_key::{COMPUTATION_FAULT_TEXT, NoKey};
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::sign::{AUXILIARY_BYTES, SecretKey, make_secret_key, mask_secret};
use crate::transcript::hash_fields;
use crate::verify::{DecodedSignature, PublicKey, challenge, decode_parts, read_wire};
use crate::verify_multiply::generator_minus_point;
use crate::whole_key::verify_own_signature;
use crate::wipe::clean_stack;
use crate::wnaf::PublicNumber;

/// Bytes of a pre-signature: one more than a signature, so neither is ever read as the other.
pub const PRE_SIGNATURE_BYTES: usize = PUBLIC_KEY_BYTES + SCALAR_BYTES;

/// The nonce of a pre-signature has a tag of its own, and depends on T: a signature and a pre-signature of
/// one message, or two pre-signatures of it, never share a nonce.
const NONCE_TAG: &[u8] = b"schnorr/adaptor/nonce";

/// A signature locked to the secret t of a point T. With t it becomes an ordinary signature.
pub struct PreSignature {
    parts: SignatureParts,
    decoded: DecodedSignature,
}

/// Why a pre-signature is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreSignatureError {
    /// It is not 132 bytes long.
    WrongLength {
        /// The length received.
        length: usize,
    },
    /// A bit that must be zero is set in its first byte.
    ReservedBitsSet {
        /// The first byte received.
        first_byte: u8,
    },
    /// The x coordinate of its point is not below the prime of the field.
    CoordinateNotBelowPrime,
    /// Its number is not below the order of the curve.
    ResponseNotBelowOrder,
    /// No point of the curve has its x coordinate.
    NotOnCurve,
    /// Its point is T itself: only the holder of the key makes one, and it gives the key away.
    WithoutANonce,
    /// It is well formed, but it is not a pre-signature of this message, by this key, for this point.
    EquationFails,
}

impl Display for PreSignatureError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { length } => {
                write!(formatter, "a pre-signature has 132 bytes, not {length}")
            }
            Self::ReservedBitsSet { first_byte } => write!(
                formatter,
                "a reserved bit is set in the first byte of the pre-signature, {first_byte:#04x}"
            ),
            Self::CoordinateNotBelowPrime => formatter
                .write_str("the point of the pre-signature is not below the prime of the field"),
            Self::ResponseNotBelowOrder => formatter
                .write_str("the number of the pre-signature is not below the order of the curve"),
            Self::NotOnCurve => {
                formatter.write_str("the point of the pre-signature is not on the curve")
            }
            Self::WithoutANonce => {
                formatter.write_str("the point of the pre-signature is the adaptor point itself")
            }
            Self::EquationFails => formatter.write_str("the pre-signature does not match"),
        }
    }
}

impl Error for PreSignatureError {}

/// Why a pre-signature was not completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionError {
    /// The pre-signature is not good for this key, this message and the point of this secret.
    PreSignature(PreSignatureError),
    /// The signature just made does not verify, so it is not given out: the processor or the memory
    /// failed.
    SelfVerificationFailed,
}

impl Display for CompletionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreSignature(error) => Display::fmt(error, formatter),
            Self::SelfVerificationFailed => {
                formatter.write_str("the signature just made does not verify")
            }
        }
    }
}

impl Error for CompletionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PreSignature(error) => Some(error),
            Self::SelfVerificationFailed => None,
        }
    }
}

/// Why a signature gives no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtractionError {
    /// The signature is not well formed.
    Signature(VerificationError),
    /// The signature does not come from this pre-signature: they hold different points.
    OfAnotherSignature,
    /// What the signature adds to the pre-signature is not the secret of T.
    SecretNotFound,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for ExtractionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(error) => Display::fmt(error, formatter),
            Self::OfAnotherSignature => {
                formatter.write_str("the signature does not come from this pre-signature")
            }
            Self::SecretNotFound => {
                formatter.write_str("the signature does not hold the secret of the adaptor point")
            }
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for ExtractionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Signature(error) => Some(error),
            Self::OfAnotherSignature | Self::SecretNotFound | Self::ComputationFault => None,
        }
    }
}

impl SecretKey {
    /// Makes the pre-signature of a message for the point T. `auxiliary` is 32 fresh random bytes, as in
    /// [`SecretKey::sign`]. The pre-signature is verified before it is given out.
    ///
    /// # Errors
    ///
    /// None of them happens on a sound machine: see [`SignError`].
    pub fn presign(
        &self,
        message: &[u8],
        adaptor_point: &PublicKey,
        auxiliary: &[u8; AUXILIARY_BYTES],
    ) -> Result<PreSignature, SignError> {
        let mut place = None;
        let verdict = presign_and_verify(&mut place, self, message, adaptor_point, auxiliary);
        clean_stack();
        verdict?;
        place.ok_or(SignError::SelfVerificationFailed)
    }

    /// The two parts of a pre-signature before it is verified, for the trial of its time: the verification
    /// reads public values only.
    ///
    /// # Errors
    ///
    /// A nonce of zero, which nobody has met.
    #[cfg(feature = "hazmat")]
    pub fn presign_not_verified(
        &self,
        message: &[u8],
        adaptor_point: &PublicKey,
        auxiliary: &[u8; AUXILIARY_BYTES],
    ) -> Result<SignatureParts, SignError> {
        presign_parts(self, message, adaptor_point, auxiliary)
    }
}

impl PreSignature {
    /// Reads the 132 bytes of a pre-signature.
    ///
    /// # Errors
    ///
    /// In this order: the length, the reserved bits, the two numbers, then the point.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PreSignatureError> {
        let Ok(encoding) = <&[u8; PRE_SIGNATURE_BYTES]>::try_from(bytes) else {
            return Err(PreSignatureError::WrongLength {
                length: bytes.len(),
            });
        };
        if encoding[0] & POINT_RESERVED_BITS != 0 {
            return Err(PreSignatureError::ReservedBitsSet {
                first_byte: encoding[0],
            });
        }
        let mut parts = SignatureParts {
            nonce_point: [0; PUBLIC_KEY_BYTES],
            response: [0; SCALAR_BYTES],
        };
        parts
            .nonce_point
            .copy_from_slice(&encoding[..PUBLIC_KEY_BYTES]);
        parts
            .response
            .copy_from_slice(&encoding[PUBLIC_KEY_BYTES..]);
        Self::from_parts(parts)
    }

    /// The 132 bytes of the pre-signature.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PRE_SIGNATURE_BYTES] {
        let mut bytes = [0; PRE_SIGNATURE_BYTES];
        bytes[..PUBLIC_KEY_BYTES].copy_from_slice(&self.parts.nonce_point);
        bytes[PUBLIC_KEY_BYTES..].copy_from_slice(&self.parts.response);
        bytes
    }

    /// Checks that the secret of T will complete this pre-signature into a signature of `message` by
    /// `public_key`. Check it before you do anything in return for it.
    ///
    /// # Errors
    ///
    /// A pre-signature without a nonce, then the equation.
    pub fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        adaptor_point: &PublicKey,
    ) -> Result<(), PreSignatureError> {
        // A nonce of zero: s' = e d would give the key.
        if self.parts.nonce_point == adaptor_point.written_again().encoding {
            return Err(PreSignatureError::WithoutANonce);
        }
        // The signer checks here what it just made, of the bytes that its key keeps.
        let key_encoding = public_key.written_again().encoding;
        let challenge_bytes = challenge(&self.parts.nonce_point, &key_encoding, message);
        let combination = generator_minus_point(
            &PublicNumber::from_bytes(&self.parts.response),
            &PublicNumber::from_bytes(&challenge_bytes),
            &public_key.point,
        );
        let expected = combination.add_checked(&adaptor_point.point.to_jacobian());
        if expected.equals_affine(&self.decoded.nonce_point) {
            Ok(())
        } else {
            Err(PreSignatureError::EquationFails)
        }
    }

    /// Completes the pre-signature with t. The signature is verified before it is given out. Once it is
    /// public, t is public for whoever has the pre-signature.
    ///
    /// # Errors
    ///
    /// A pre-signature that is not good for this key, this message and the point of `adaptor_secret`.
    pub fn complete(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        adaptor_secret: &SecretKey,
    ) -> Result<[u8; SIGNATURE_BYTES], CompletionError> {
        self.verify(public_key, message, adaptor_secret.public_key())
            .map_err(CompletionError::PreSignature)?;
        let mut signature = [0; SIGNATURE_BYTES];
        let is_good = self.add_secret(&mut signature, public_key, message, adaptor_secret);
        clean_stack();
        if is_good {
            Ok(signature)
        } else {
            Err(CompletionError::SelfVerificationFailed)
        }
    }

    /// Finds t in the signature that this pre-signature became. What is found is checked against T.
    ///
    /// Without the feature `alloc`, giving the secret back copies it, and one copy stays on the stack of the
    /// caller until something is written over it. [`PreSignature::extract_into`] leaves none.
    ///
    /// # Errors
    ///
    /// A signature that is not well formed, that comes from another pre-signature, or that does not hold
    /// the secret of T.
    pub fn extract(
        &self,
        adaptor_point: &PublicKey,
        signature: &[u8],
    ) -> Result<SecretKey, ExtractionError> {
        let mut place = None;
        self.extract_into(&mut place, adaptor_point, signature)?;
        place.take().ok_or(ExtractionError::SecretNotFound)
    }

    /// Like [`PreSignature::extract`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`PreSignature::extract`].
    pub fn extract_into(
        &self,
        place: &mut Option<SecretKey>,
        adaptor_point: &PublicKey,
        signature: &[u8],
    ) -> Result<(), ExtractionError> {
        *place = None;
        let parts = read_wire(signature).map_err(ExtractionError::Signature)?;
        let completed = decode_parts(&parts).map_err(ExtractionError::Signature)?;
        if parts.nonce_point != self.parts.nonce_point {
            return Err(ExtractionError::OfAnotherSignature);
        }
        let verdict = self.subtract_response(place, &completed.response);
        clean_stack();
        verdict.map_err(|no_key| {
            no_key.named(
                ExtractionError::SecretNotFound,
                ExtractionError::ComputationFault,
            )
        })?;
        let is_the_secret = place
            .as_ref()
            .is_some_and(|secret| secret.public_key() == adaptor_point);
        if is_the_secret {
            Ok(())
        } else {
            *place = None;
            Err(ExtractionError::SecretNotFound)
        }
    }

    fn from_parts(parts: SignatureParts) -> Result<Self, PreSignatureError> {
        match decode_parts(&parts) {
            Ok(decoded) => Ok(Self { parts, decoded }),
            Err(VerificationError::NonceCoordinateNotBelowPrime) => {
                Err(PreSignatureError::CoordinateNotBelowPrime)
            }
            Err(VerificationError::ResponseNotBelowOrder) => {
                Err(PreSignatureError::ResponseNotBelowOrder)
            }
            Err(_) => Err(PreSignatureError::NotOnCurve),
        }
    }

    /// `s = s' + t`: writes the signature only if it is good.
    #[inline(never)]
    fn add_secret(
        &self,
        signature: &mut [u8; SIGNATURE_BYTES],
        public_key: &PublicKey,
        message: &[u8],
        adaptor_secret: &SecretKey,
    ) -> bool {
        let response = self.decoded.response.add(&adaptor_secret.secret);
        let parts = SignatureParts {
            nonce_point: self.parts.nonce_point,
            response: response.to_bytes(),
        };
        let is_good = verify_own_signature(public_key, message, &parts).is_ok();
        if is_good {
            *signature = parts.join();
        }
        is_good
    }

    /// `t = s - s'`, in `place`. A difference of zero is no secret.
    #[inline(never)]
    fn subtract_response(
        &self,
        place: &mut Option<SecretKey>,
        completed: &Scalar,
    ) -> Result<(), NoKey> {
        make_secret_key(place, &completed.add(&self.decoded.response.negate()))
    }
}

impl Debug for PreSignature {
    /// The 132 bytes in hexadecimal.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreSignature(")?;
        for byte in self.to_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// k.
fn derive_nonce(
    secret_key: &SecretKey,
    message: &[u8],
    adaptor_point: &PublicKey,
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Scalar {
    let mut draw = hash_fields(
        NONCE_TAG,
        &[
            &mask_secret(secret_key, auxiliary),
            &secret_key.public_key.encoding,
            &adaptor_point.encoding,
            message,
        ],
    );
    scalar_from_draw(&mut draw)
}

/// `C(R)` and `S(s')`, not verified yet. R is infinity only for whoever chose T from k, which nobody knows.
fn presign_parts(
    secret_key: &SecretKey,
    message: &[u8],
    adaptor_point: &PublicKey,
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Result<SignatureParts, SignError> {
    let nonce = derive_nonce(secret_key, message, adaptor_point, auxiliary);
    if nonce.is_zero() {
        return Err(SignError::NonceIsZero);
    }
    let nonce_point = point_plus_multiple(&adaptor_point.point, &nonce)
        .map_err(|no_key| no_key.named(SignError::NonceIsZero, SignError::ComputationFault))?;
    let nonce_encoding = encode_point(&nonce_point);
    let challenge_bytes = challenge(&nonce_encoding, &secret_key.public_key.encoding, message);
    let challenge_scalar = Scalar::from_bytes_reduced(&challenge_bytes);
    let response = nonce.add(&challenge_scalar.mul(&secret_key.secret));
    Ok(SignatureParts {
        nonce_point: nonce_encoding,
        response: response.to_bytes(),
    })
}

/// Makes a pre-signature, checks it, and writes it in `place` only if it is good.
#[inline(never)]
fn presign_and_verify(
    place: &mut Option<PreSignature>,
    secret_key: &SecretKey,
    message: &[u8],
    adaptor_point: &PublicKey,
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Result<(), SignError> {
    let parts = presign_parts(secret_key, message, adaptor_point, auxiliary)?;
    let made = PreSignature::from_parts(parts).map_err(|_| SignError::SelfVerificationFailed)?;
    made.verify(secret_key.public_key(), message, adaptor_point)
        .map_err(|_| SignError::SelfVerificationFailed)?;
    *place = Some(made);
    Ok(())
}
