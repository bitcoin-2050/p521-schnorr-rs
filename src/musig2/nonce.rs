// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The nonces: two secret scalars for each member and each signature.

use core::fmt::{self, Debug, Formatter};

use crate::draft::scalar_from_draw;
use crate::encoding::PUBLIC_KEY_BYTES;
use crate::generator_multiply::multiply_generator_secret;
use crate::joint::{PublicNonce, are_zero};
use crate::kept::{Kept, Wipe};
use crate::scalar::Scalar;
use crate::sign::SecretKey;
use crate::transcript::{hash_fields, hash_fields_of_profile};
use crate::wipe::{clean_stack, wipe};

use super::error::NonceError;
use super::group::{Group, LIST_HASH_BYTES};

/// Random bytes a nonce is drawn from.
pub const FRESH_BYTES: usize = 32;

/// A secret nonce keeps a hash of its message, to refuse another one. It never leaves the nonce, so the
/// profile is ours.
const MESSAGE_PROFILE_ID: &[u8] = b"bitcoin2050/p521-musig2/v1";
const MESSAGE_TAG: &[u8] = b"message";
const MESSAGE_HASH_BYTES: usize = 64;

/// What is known when a nonce is drawn. The more, the better: the nonce is then bound to it, and signs
/// nothing else.
#[derive(Clone, Copy, Debug)]
pub enum NoncePurpose<'purpose> {
    /// This message, by this group.
    Message {
        /// The group, with the numbers added to its key.
        group: &'purpose Group<'purpose>,
        /// The message.
        message: &'purpose [u8],
    },
    /// This group. Its message is not known yet.
    Group(&'purpose Group<'purpose>),
    /// Nothing but the key of the signer: a nonce reserved before the group exists.
    AnyGroup,
}

/// The tags of the two scalars.
struct NonceTags {
    first: &'static [u8],
    second: &'static [u8],
}

impl NoncePurpose<'_> {
    fn tags(&self) -> NonceTags {
        match self {
            Self::Message { .. } => NonceTags {
                first: b"musig/nonce1",
                second: b"musig/nonce2",
            },
            Self::Group(_) => NonceTags {
                first: b"musig/pre/nonce1",
                second: b"musig/pre/nonce2",
            },
            Self::AnyGroup => NonceTags {
                first: b"musig/early/nonce1",
                second: b"musig/early/nonce2",
            },
        }
    }

    fn group(&self) -> Option<&Group<'_>> {
        match self {
            Self::Message { group, .. } | Self::Group(group) => Some(group),
            Self::AnyGroup => None,
        }
    }

    fn message(&self) -> Option<&[u8]> {
        match self {
            Self::Message { message, .. } => Some(message),
            Self::Group(_) | Self::AnyGroup => None,
        }
    }
}

/// The group a nonce was made for.
struct GroupMark {
    list_hash: [u8; LIST_HASH_BYTES],
    public_key: [u8; PUBLIC_KEY_BYTES],
}

/// A nonce, both parts, and what it was made for. It signs once: it is wiped by the share it makes, and
/// when it is dropped.
///
/// Two shares made with one nonce give the secret key away. It cannot be cloned, printed or written as
/// bytes; do not bring one back with the snapshot of a machine either. Moving it copies its secrets only
/// without the feature `alloc`, and the place it leaves is not wiped then.
pub struct SecretNonce {
    pub(super) first: Kept<Scalar>,
    pub(super) second: Kept<Scalar>,
    public_nonce: PublicNonce,
    signer_key: [u8; PUBLIC_KEY_BYTES],
    group: Option<GroupMark>,
    message_hash: Option<[u8; MESSAGE_HASH_BYTES]>,
}

impl SecretNonce {
    /// Draws a nonce. `fresh` is 32 new random bytes of your system, for this nonce only. They are wiped,
    /// and 32 zero bytes are refused: the same bytes cannot make two nonces by mistake.
    ///
    /// Without the feature `alloc`, giving the nonce back copies it, and one copy stays on the stack of the
    /// caller until something is written over it. [`SecretNonce::generate_into`] leaves none.
    ///
    /// # Errors
    ///
    /// Zero bytes, or a signer who is not in the group.
    pub fn generate(
        secret_key: &SecretKey,
        purpose: NoncePurpose<'_>,
        fresh: &mut [u8; FRESH_BYTES],
    ) -> Result<Self, NonceError> {
        let mut place = None;
        Self::generate_into(&mut place, secret_key, purpose, fresh)?;
        place.take().ok_or(NonceError::NonceIsZero)
    }

    /// Like [`SecretNonce::generate`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`SecretNonce::generate`].
    pub fn generate_into(
        place: &mut Option<Self>,
        secret_key: &SecretKey,
        purpose: NoncePurpose<'_>,
        fresh: &mut [u8; FRESH_BYTES],
    ) -> Result<(), NonceError> {
        *place = None;
        let mut verdict = check_request(secret_key, &purpose, fresh);
        if verdict.is_ok() {
            verdict = draw_nonce(place, secret_key, &purpose, fresh);
            clean_stack();
        }
        wipe(fresh);
        verdict
    }

    /// The public part, for the other members. It stays after the nonce is used.
    #[must_use]
    pub fn public_nonce(&self) -> PublicNonce {
        self.public_nonce
    }

    /// Whether the nonce signed already, or tried to.
    #[must_use]
    pub fn is_used(&self) -> bool {
        let is_used = self.first.is_zero();
        clean_stack();
        is_used
    }

    pub(super) fn wipe(&mut self) {
        self.first.wipe();
        self.second.wipe();
    }

    pub(super) fn is_of_key(&self, key: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        self.signer_key == *key
    }

    /// Whether the nonce may sign for a group. One that was made for no group may.
    pub(super) fn fits_group(&self, group: &Group<'_>) -> bool {
        self.group.as_ref().is_none_or(|mark| {
            mark.list_hash == group.list_hash && mark.public_key == group.public_key().encoding
        })
    }

    /// Whether the nonce may sign a message. One that was made for no message may.
    pub(super) fn fits_message(&self, message: &[u8]) -> bool {
        self.message_hash
            .as_ref()
            .is_none_or(|hash| *hash == hash_message(message))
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

fn hash_message(message: &[u8]) -> [u8; MESSAGE_HASH_BYTES] {
    hash_fields_of_profile(MESSAGE_PROFILE_ID, MESSAGE_TAG, &[message])
}

/// Checks everything a nonce needs before a secret is touched.
fn check_request(
    secret_key: &SecretKey,
    purpose: &NoncePurpose<'_>,
    fresh: &[u8; FRESH_BYTES],
) -> Result<(), NonceError> {
    if are_zero(fresh) {
        return Err(NonceError::FreshBytesAreZero);
    }
    match purpose.group() {
        Some(group) if group.place_of(&secret_key.public_key).is_none() => {
            Err(NonceError::NotAMember)
        }
        _ => Ok(()),
    }
}

/// Draws one of the two scalars.
fn draw_scalar(
    tag: &[u8],
    secret_key: &SecretKey,
    purpose: &NoncePurpose<'_>,
    fresh: &[u8; FRESH_BYTES],
) -> Scalar {
    let secret_bytes = secret_key.secret.to_bytes();
    let signer_key = &secret_key.public_key.encoding;
    let mut draw = match purpose {
        NoncePurpose::Message { group, message } => hash_fields(
            tag,
            &[
                fresh,
                &secret_bytes,
                signer_key,
                &group.list_hash,
                &group.public_key().encoding,
                message,
            ],
        ),
        NoncePurpose::Group(group) => hash_fields(
            tag,
            &[
                fresh,
                &secret_bytes,
                signer_key,
                &group.list_hash,
                &group.public_key().encoding,
            ],
        ),
        NoncePurpose::AnyGroup => hash_fields(tag, &[fresh, &secret_bytes, signer_key]),
    };
    scalar_from_draw(&mut draw)
}

/// Draws both scalars and writes the nonce in `place`, which stays as it is for a scalar of zero.
#[inline(never)]
fn draw_nonce(
    place: &mut Option<SecretNonce>,
    secret_key: &SecretKey,
    purpose: &NoncePurpose<'_>,
    fresh: &[u8; FRESH_BYTES],
) -> Result<(), NonceError> {
    let tags = purpose.tags();
    let first = draw_scalar(tags.first, secret_key, purpose, fresh);
    let second = draw_scalar(tags.second, secret_key, purpose, fresh);
    if first.is_zero() || second.is_zero() {
        return Err(NonceError::NonceIsZero);
    }
    let first_point = multiply_generator_secret(&first).ok_or(NonceError::ComputationFault)?;
    let second_point = multiply_generator_secret(&second).ok_or(NonceError::ComputationFault)?;
    *place = Some(SecretNonce {
        first: Kept::new(first),
        second: Kept::new(second),
        public_nonce: PublicNonce::from_points(&first_point, &second_point),
        signer_key: secret_key.public_key.encoding,
        group: purpose.group().map(|group| GroupMark {
            list_hash: group.list_hash,
            public_key: group.public_key().encoding,
        }),
        message_hash: purpose.message().map(hash_message),
    });
    Ok(())
}
