// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Secret keys and signing. Source: libp521, `docs/wiki/specs/packed.md`, "Schnorr and batch
//! verification":
//!
//! ```text
//! w = S(d) xor D(66, "schnorr/aux", auxiliary)
//! k = the scalar of D(66, "schnorr/nonce", w, C(P), message),  R = k G
//! e = D(32, "schnorr/challenge", C(R), C(P), message),         s = k + e d modulo n
//! ```
//!
//! The secrets are d, w and k. Every step that touches them runs the same instructions on the same
//! memory whatever they are; the only branch is on k = 0, which is an error.
//!
//! The two functions that handle a secret do their work in a call of its own, then write over the stack
//! it used. That covers the values, the copies the compiler made of them, and a signature that failed
//! its own verification: with a good one of the same nonce, it would give the key. The call writes its
//! result in a place given to it and returns a verdict without data: returning the data would copy it,
//! and an error returned by value carries, in the bytes it does not use, what the stack held before.

use core::fmt;

use crate::draft::{AUXILIARY_TAG, NONCE_TAG, scalar_from_draw};
use crate::encoding::{SIGNATURE_BYTES, SignatureParts, encode_point};
use crate::error::{SecretKeyError, SignError, VerificationError};
use crate::generator_multiply::multiply_generator_secret;
use crate::kept::Kept;
use crate::no_key::{ComputationFault, NoKey};
use crate::point::AffinePoint;
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::transcript::hash_fields;
use crate::verify::{PublicKey, challenge};
use crate::verify_multiply::generator_minus_point;
use crate::wipe::clean_stack;
use crate::wnaf::PublicNumber;

/// Bytes of a secret key: a big-endian number from 1 to n - 1, n being the order of the curve.
pub const SECRET_KEY_BYTES: usize = SCALAR_BYTES;
/// Fresh random bytes mixed into each signature.
pub const AUXILIARY_BYTES: usize = 32;

/// A secret key, with its public key. It is wiped when it is dropped.
///
/// It cannot be cloned, compared or printed. The secret is on the heap: moving the key copies nothing of it.
/// Without the feature `alloc` there is no heap, moving the key copies its secret, and the place it leaves is
/// not wiped.
pub struct SecretKey {
    pub(crate) secret: Kept<Scalar>,
    pub(crate) public_key: PublicKey,
}

/// What came of the bytes of a secret key.
#[derive(Clone, Copy)]
pub(crate) enum KeyVerdict {
    Read,
    NotBelowOrder,
    Zero,
    ComputationFault,
}

impl KeyVerdict {
    pub(crate) fn to_result(self) -> Result<(), SecretKeyError> {
        match self {
            Self::Read => Ok(()),
            Self::NotBelowOrder => Err(SecretKeyError::NotBelowOrder),
            Self::Zero => Err(SecretKeyError::Zero),
            Self::ComputationFault => Err(SecretKeyError::ComputationFault),
        }
    }
}

/// What came of a signature.
#[derive(Clone, Copy)]
enum SigningVerdict {
    Signed,
    NonceIsZero,
    SelfVerificationFailed,
    ComputationFault,
}

impl SecretKey {
    /// Reads a secret key and computes its public key.
    ///
    /// The 66 bytes come from a cryptographic random generator, the 7 high bits of the first one
    /// cleared (`bytes[0] &= 1`); draw again if they are refused.
    ///
    /// Without the feature `alloc`, giving the key back copies it, and one copy stays on the stack of the caller
    /// until something is written over it. [`SecretKey::read_into`] leaves none.
    ///
    /// # Errors
    ///
    /// The length, a number not below the order of the curve, or zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SecretKeyError> {
        let mut place = None;
        Self::read_into(&mut place, bytes)?;
        place.take().ok_or(SecretKeyError::Zero)
    }

    /// Reads a secret key like [`SecretKey::from_bytes`], straight into `place`: nothing of it stays
    /// anywhere else. When the bytes are refused, `place` holds nothing.
    ///
    /// ```
    /// use bitcoin2050_p521_schnorr::{SecretKey, SecretKeyError};
    ///
    /// fn main() -> Result<(), SecretKeyError> {
    ///     let mut place = Box::new(None);
    ///     SecretKey::read_into(&mut place, &[1; 66])?;
    ///     assert!(place.is_some());
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Those of [`SecretKey::from_bytes`].
    pub fn read_into(place: &mut Option<Self>, bytes: &[u8]) -> Result<(), SecretKeyError> {
        *place = None;
        let Ok(encoding) = <&[u8; SECRET_KEY_BYTES]>::try_from(bytes) else {
            return Err(SecretKeyError::WrongLength {
                length: bytes.len(),
            });
        };
        let verdict = read_secret_key(place, encoding);
        clean_stack();
        verdict.to_result()
    }

    /// Writes the 66 bytes of the key, to keep it, or to use a secret that a signature revealed: [`SecretKey::from_bytes`]
    /// makes the same key of them.
    ///
    /// Whoever has these bytes signs in your place. Write them where only you read, and wipe them here with
    /// [`wipe`](crate::wipe) once it is done.
    ///
    /// The key is checked first: its public key is computed again from its secret, in the time of making a key.
    ///
    /// # Errors
    ///
    /// [`ComputationFault`] when the memory lost a bit of the key: the bytes would make another one on the day they are
    /// read. `bytes` is then zeroed.
    pub fn write_to(&self, bytes: &mut [u8; SECRET_KEY_BYTES]) -> Result<(), ComputationFault> {
        let written = write_checked_secret(bytes, self);
        clean_stack();
        written
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Signs a message. `auxiliary` is 32 fresh random bytes.
    ///
    /// The nonce comes from the secret key, the message and these bytes together, so a weak generator,
    /// or even zeroes, does not reveal the key; fresh bytes also protect against someone who can
    /// disturb or measure the processor. The signature is verified before it is given out, under the public key that is
    /// computed again from its point: a bit lost in the bytes kept beside it is seen too.
    ///
    /// # Errors
    ///
    /// None of them happens on a sound machine: see [`SignError`].
    pub fn sign(
        &self,
        message: &[u8],
        auxiliary: &[u8; AUXILIARY_BYTES],
    ) -> Result<[u8; SIGNATURE_BYTES], SignError> {
        let mut signature = [0; SIGNATURE_BYTES];
        let verdict = sign_and_verify(&mut signature, self, message, auxiliary);
        clean_stack();
        match verdict {
            SigningVerdict::Signed => Ok(signature),
            SigningVerdict::NonceIsZero => Err(SignError::NonceIsZero),
            SigningVerdict::SelfVerificationFailed => Err(SignError::SelfVerificationFailed),
            SigningVerdict::ComputationFault => Err(SignError::ComputationFault),
        }
    }

    /// Flips a bit of the secret and leaves the public key as it is, as a failing memory would: the
    /// signatures made after that must not come out.
    #[cfg(feature = "hazmat")]
    pub fn damage(&mut self) {
        *self.secret = self.secret.add(&Scalar::ONE);
    }

    /// Flips a bit of the 66 bytes that are kept beside the point of the public key, and leaves the point as it is, as a
    /// failing memory would: nothing that comes from these bytes must come out.
    #[cfg(feature = "hazmat")]
    pub fn damage_public_bytes(&mut self, bit: usize) {
        self.public_key.damage_bytes(bit);
    }
}

impl fmt::Debug for SecretKey {
    /// The public key only.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// Writes the secret of a key that is still whole, in constant time, or zeroes. The caller cleans the stack.
#[inline(never)]
pub(crate) fn write_checked_secret(
    bytes: &mut [u8; SECRET_KEY_BYTES],
    secret_key: &SecretKey,
) -> Result<(), ComputationFault> {
    bytes.fill(0);
    if !secret_key.is_whole() {
        return Err(ComputationFault);
    }
    *bytes = secret_key.secret.to_bytes();
    Ok(())
}

/// Reads 66 bytes into `place`, which stays as it is when they are refused.
#[inline(never)]
pub(crate) fn read_secret_key(
    place: &mut Option<SecretKey>,
    bytes: &[u8; SECRET_KEY_BYTES],
) -> KeyVerdict {
    let Some(secret) = Scalar::from_bytes(bytes) else {
        return KeyVerdict::NotBelowOrder;
    };
    match make_secret_key(place, &secret) {
        Ok(()) => KeyVerdict::Read,
        Err(no_key) => no_key.named(KeyVerdict::Zero, KeyVerdict::ComputationFault),
    }
}

/// Makes the key of a scalar in `place`, which stays as it is after a refusal.
pub(crate) fn make_secret_key(place: &mut Option<SecretKey>, secret: &Scalar) -> Result<(), NoKey> {
    if secret.is_zero() {
        return Err(NoKey::NothingLeft);
    }
    let point = multiply_generator_secret(secret).ok_or(NoKey::ComputationFault)?;
    *place = Some(SecretKey {
        secret: Kept::new(secret.clone()),
        public_key: PublicKey::from_point(&point),
    });
    Ok(())
}

/// Signs, verifies, and writes the signature only if it is good.
#[inline(never)]
fn sign_and_verify(
    signature: &mut [u8; SIGNATURE_BYTES],
    secret_key: &SecretKey,
    message: &[u8],
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> SigningVerdict {
    let made = match sign_with_nonce_point(secret_key, message, auxiliary) {
        Ok(made) => made,
        Err(no_key) => {
            return no_key.named(
                SigningVerdict::NonceIsZero,
                SigningVerdict::ComputationFault,
            );
        }
    };
    let verdict = check_own_signature(
        &secret_key.public_key,
        message,
        &made.parts,
        &made.nonce_point,
    );
    if verdict.is_err() {
        return SigningVerdict::SelfVerificationFailed;
    }
    *signature = made.parts.join();
    SigningVerdict::Signed
}

/// A signature just made, and the point R that its first part encodes.
struct MadeSignature {
    parts: SignatureParts,
    nonce_point: AffinePoint,
}

/// The part of signing that handles secrets: C(R) and S(s), not verified yet. It is apart so that the
/// constant-time measurement times exactly this.
///
/// # Errors
///
/// A nonce of zero, or a multiplication that failed.
pub fn sign_parts(
    secret_key: &SecretKey,
    message: &[u8],
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Result<SignatureParts, SignError> {
    match sign_with_nonce_point(secret_key, message, auxiliary) {
        Ok(made) => Ok(made.parts),
        Err(no_key) => Err(no_key.named(SignError::NonceIsZero, SignError::ComputationFault)),
    }
}

/// C(R) and S(s), and the point R itself, which the check of the signer reads rather than decoding it again.
fn sign_with_nonce_point(
    secret_key: &SecretKey,
    message: &[u8],
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Result<MadeSignature, NoKey> {
    let nonce = derive_nonce(secret_key, message, auxiliary);
    if nonce.is_zero() {
        return Err(NoKey::NothingLeft);
    }
    let nonce_point = multiply_generator_secret(&nonce).ok_or(NoKey::ComputationFault)?;
    let nonce_encoding = encode_point(&nonce_point);
    let challenge_bytes = challenge(&nonce_encoding, &secret_key.public_key.encoding, message);
    let challenge_scalar = Scalar::from_bytes_reduced(&challenge_bytes);
    let response = nonce.add(&challenge_scalar.mul(&secret_key.secret));
    Ok(MadeSignature {
        parts: SignatureParts {
            nonce_point: nonce_encoding,
            response: response.to_bytes(),
        },
        nonce_point,
    })
}

/// Verifies a signature just made, under the public key of its signer, on the point R that the signer
/// computed rather than on the one its bytes decode to: those bytes must be the encoding of that point, s
/// must be below n, and `s G - e P` must be that point. A verifier that decodes the bytes finds the same
/// point, so it accepts the signature; the square root that it takes is spared here. A fault of the
/// processor that changed R or its bytes is caught as before.
///
/// The bytes of the key are written again from its point. The signer hashed those that the key keeps: hashing them here
/// too would accept a signature that a bit lost in them made wrong.
///
/// The equation is that of `verify_parts`, which decodes R from its bytes first.
///
/// # Errors
///
/// [`VerificationError::EquationFails`] when the bytes of R are not those of the point or when the
/// equation fails, [`VerificationError::ResponseNotBelowOrder`] when s is not below n.
pub fn check_own_signature(
    public_key: &PublicKey,
    message: &[u8],
    parts: &SignatureParts,
    nonce_point: &AffinePoint,
) -> Result<(), VerificationError> {
    if encode_point(nonce_point) != parts.nonce_point {
        return Err(VerificationError::EquationFails);
    }
    if Scalar::from_bytes(&parts.response).is_none() {
        return Err(VerificationError::ResponseNotBelowOrder);
    }
    let key_encoding = encode_point(&public_key.point);
    let challenge_bytes = challenge(&parts.nonce_point, &key_encoding, message);
    let combination = generator_minus_point(
        &PublicNumber::from_bytes(&parts.response),
        &PublicNumber::from_bytes(&challenge_bytes),
        &public_key.point,
    );
    if combination.equals_affine(nonce_point) {
        Ok(())
    } else {
        Err(VerificationError::EquationFails)
    }
}

/// w.
pub(crate) fn mask_secret(
    secret_key: &SecretKey,
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> [u8; SCALAR_BYTES] {
    let mask: [u8; SCALAR_BYTES] = hash_fields(AUXILIARY_TAG, &[auxiliary]);
    let mut masked_secret = secret_key.secret.to_bytes();
    let mut i = 0;
    while i < SCALAR_BYTES {
        masked_secret[i] ^= mask[i];
        i += 1;
    }
    masked_secret
}

/// k, from the secret, the auxiliary bytes, the public key and the message.
fn derive_nonce(
    secret_key: &SecretKey,
    message: &[u8],
    auxiliary: &[u8; AUXILIARY_BYTES],
) -> Scalar {
    let masked_secret = mask_secret(secret_key, auxiliary);
    let mut draw = hash_fields(
        NONCE_TAG,
        &[&masked_secret, &secret_key.public_key.encoding, message],
    );
    scalar_from_draw(&mut draw)
}
