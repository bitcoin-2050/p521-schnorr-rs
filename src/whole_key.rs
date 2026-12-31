// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A public key keeps its point and its 66 bytes. What is given out is checked against the bytes written again from
//! the point, never against those that made it: a memory that lost a bit of them would go through that check.
//!
//! A secret key keeps its public key too. What is made of a secret, or written, has nothing to be checked against
//! afterwards: the public key is computed again from the secret before.

#[cfg(any(feature = "musig2", feature = "adaptor", feature = "frost"))]
use crate::encoding::SignatureParts;
#[cfg(any(feature = "musig2", feature = "adaptor", feature = "frost"))]
use crate::error::VerificationError;
use crate::generator_multiply::multiply_generator_secret;
use crate::sign::SecretKey;
use crate::verify::PublicKey;
#[cfg(any(feature = "musig2", feature = "adaptor", feature = "frost"))]
use crate::verify::verify_parts;

/// Verifies a signature that a module has just made or joined, from its bytes: those that join the nonces of several
/// signers hold R as bytes only. A signature made by one signer is checked on its own point (`check_own_signature`).
#[cfg(any(feature = "musig2", feature = "adaptor", feature = "frost"))]
pub(crate) fn verify_own_signature(
    public_key: &PublicKey,
    message: &[u8],
    parts: &SignatureParts,
) -> Result<(), VerificationError> {
    verify_parts(&public_key.written_again(), message, parts)
}

impl PublicKey {
    /// The same key, its bytes written again from its point.
    pub(crate) fn written_again(&self) -> Self {
        Self::from_point(&self.point)
    }

    /// Whether the key is still the one that was read: its point is on the curve, and its bytes are those of the
    /// point. What hashes the bytes of a key asks first.
    pub(crate) fn is_whole(&self) -> bool {
        self.point.is_on_curve() && self.written_again() == *self
    }

    /// Flips one of the 528 bits of the bytes, and leaves the point as it is, as a failing memory would: nothing that
    /// comes from these bytes must come out.
    #[cfg(feature = "hazmat")]
    pub fn damage_bytes(&mut self, bit: usize) {
        self.encoding[bit / 8] ^= 1 << (bit % 8);
    }
}

impl SecretKey {
    /// Whether the key is still the one that was read. Asked before its bytes are written, and before another key is
    /// made of it: with a bit lost in the secret, what comes out would be a good key, but another one, and nothing in it
    /// would say so.
    pub(crate) fn is_whole(&self) -> bool {
        self.secret.has_no_extra_bit()
            && self.public_key.is_whole()
            && multiply_generator_secret(&self.secret)
                .is_some_and(|point| PublicKey::from_point(&point) == self.public_key)
    }
}
