// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The nonces (RFC 9591, sections 4.1 and 5.1).

use core::fmt::{self, Debug, Formatter};

use crate::draft::scalar_from_draw;
use crate::encoding::PUBLIC_KEY_BYTES;
use crate::generator_multiply::multiply_generator_secret;
use crate::joint::{PublicNonce, are_zero};
use crate::kept::{Kept, Wipe};
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::transcript::hash_fields_of_profile;
use crate::wipe::{clean_stack, wipe};

use super::PROFILE_ID;
use super::error::NonceError;
use super::group::KeyShare;

/// Random bytes a nonce is drawn from: 32 for each of its two numbers.
pub const FRESH_BYTES: usize = 2 * HALF_FRESH_BYTES;
const HALF_FRESH_BYTES: usize = 32;

const NONCE_TAG: &[u8] = b"nonce";

/// A nonce, both parts, and whose it is. It signs once: it is wiped by the share it makes, and when it is
/// dropped.
///
/// Two shares made with one nonce give the share of the key away. It cannot be cloned, printed or written as
/// bytes; do not bring one back with the snapshot of a machine either. Moving it copies its secrets only
/// without the feature `alloc`, and the place it leaves is not wiped then.
pub struct SecretNonce {
    pub(super) hiding: Kept<Scalar>,
    pub(super) binding: Kept<Scalar>,
    public_nonce: PublicNonce,
    public_share: [u8; PUBLIC_KEY_BYTES],
}

impl SecretNonce {
    /// Draws a nonce. `fresh` is 64 new random bytes of your system, for this nonce only. They are wiped, and
    /// bytes that are not random are refused, a half of zeroes or two equal halves: the same bytes cannot
    /// make two nonces by mistake.
    ///
    /// Without the feature `alloc`, giving the nonce back copies it, and one copy stays on the stack of the
    /// caller until something is written over it. [`SecretNonce::generate_into`] leaves none.
    ///
    /// # Errors
    ///
    /// Bytes that cannot be random.
    pub fn generate(
        key_share: &KeyShare,
        fresh: &mut [u8; FRESH_BYTES],
    ) -> Result<Self, NonceError> {
        let mut place = None;
        Self::generate_into(&mut place, key_share, fresh)?;
        place.take().ok_or(NonceError::NonceIsZero)
    }

    /// Like [`SecretNonce::generate`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`SecretNonce::generate`].
    pub fn generate_into(
        place: &mut Option<Self>,
        key_share: &KeyShare,
        fresh: &mut [u8; FRESH_BYTES],
    ) -> Result<(), NonceError> {
        *place = None;
        let verdict = draw_nonce(place, key_share, fresh);
        clean_stack();
        wipe(fresh);
        verdict
    }

    /// The public part, for the other signers. It stays after the nonce is used.
    #[must_use]
    pub fn public_nonce(&self) -> PublicNonce {
        self.public_nonce
    }

    /// Whether the nonce signed already, or tried to.
    #[must_use]
    pub fn is_used(&self) -> bool {
        let is_used = self.hiding.is_zero();
        clean_stack();
        is_used
    }

    pub(super) fn wipe(&mut self) {
        self.hiding.wipe();
        self.binding.wipe();
    }

    pub(super) fn is_of_share(&self, key_share: &KeyShare) -> bool {
        self.public_share == key_share.secret_share.public_key.encoding
    }
}

impl Debug for SecretNonce {
    /// The public part only.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretNonce")
            .field("public_nonce", &self.public_nonce)
            .finish_non_exhaustive()
    }
}

/// Whether random bytes cannot be random: a half of zeroes, or the same half twice. Reveals the answer only.
fn are_bad(fresh: &[u8; FRESH_BYTES]) -> bool {
    let (first_half, second_half) = fresh.split_at(HALF_FRESH_BYTES);
    let mut difference = [0; HALF_FRESH_BYTES];
    for (place, (left, right)) in first_half.iter().zip(second_half).enumerate() {
        difference[place] = left ^ right;
    }
    are_zero(first_half) || are_zero(second_half) || are_zero(&difference)
}

/// H3 of 32 random bytes and of the secret share, one string as the RFC writes it.
fn draw_scalar(key_share: &KeyShare, fresh: &[u8]) -> Scalar {
    let mut hashed = [0; HALF_FRESH_BYTES + SCALAR_BYTES];
    hashed[..HALF_FRESH_BYTES].copy_from_slice(fresh);
    hashed[HALF_FRESH_BYTES..].copy_from_slice(&key_share.secret_share.secret.to_bytes());
    let mut draw = hash_fields_of_profile(PROFILE_ID, NONCE_TAG, &[&hashed]);
    scalar_from_draw(&mut draw)
}

/// Draws both numbers and writes the nonce in `place`, which stays as it is after a refusal.
#[inline(never)]
fn draw_nonce(
    place: &mut Option<SecretNonce>,
    key_share: &KeyShare,
    fresh: &[u8; FRESH_BYTES],
) -> Result<(), NonceError> {
    if are_bad(fresh) {
        return Err(NonceError::FreshBytesAreBad);
    }
    let hiding = draw_scalar(key_share, &fresh[..HALF_FRESH_BYTES]);
    let binding = draw_scalar(key_share, &fresh[HALF_FRESH_BYTES..]);
    if hiding.is_zero() || binding.is_zero() {
        return Err(NonceError::NonceIsZero);
    }
    let hiding_point = multiply_generator_secret(&hiding).ok_or(NonceError::ComputationFault)?;
    let binding_point = multiply_generator_secret(&binding).ok_or(NonceError::ComputationFault)?;
    *place = Some(SecretNonce {
        hiding: Kept::new(hiding),
        binding: Kept::new(binding),
        public_nonce: PublicNonce::from_points(&hiding_point, &binding_point),
        public_share: key_share.secret_share.public_key.encoding,
    });
    Ok(())
}
