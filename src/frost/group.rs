// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The shared key: its commitment and its shares.

use core::fmt::{self, Debug, Formatter};
use core::num::NonZeroU16;

use crate::encoding::PUBLIC_KEY_BYTES;
use crate::no_key::ComputationFault;
use crate::public_sum::PublicSum;
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::sign::{SecretKey, make_secret_key};
use crate::transcript::{absorb_length, start_hash};
use crate::verify::PublicKey;
use crate::wipe::clean_stack;

use super::PROFILE_ID;
use super::error::{AcceptError, DealError, ThresholdError};
use super::interpolation::scalar_of;

/// The least number of members that can be asked for a signature.
pub const SMALLEST_THRESHOLD: usize = 2;
/// The greatest one.
pub const LARGEST_THRESHOLD: usize = 65_535;
/// Bytes of the secret share of a member.
pub const SECRET_SHARE_BYTES: usize = SCALAR_BYTES;
/// Bytes of the hash of a commitment.
pub const GROUP_HASH_BYTES: usize = 64;

const COMMITMENT_TAG: &[u8] = b"commitment";

/// What everybody knows of a shared key.
#[derive(Clone, Debug)]
pub struct Group<'commitment> {
    commitment: &'commitment [PublicKey],
    hash: [u8; GROUP_HASH_BYTES],
}

pub(super) fn check_threshold(threshold: usize) -> Result<(), ThresholdError> {
    if (SMALLEST_THRESHOLD..=LARGEST_THRESHOLD).contains(&threshold) {
        Ok(())
    } else {
        Err(ThresholdError { threshold })
    }
}

impl<'commitment> Group<'commitment> {
    /// The group of a commitment: one public key for each of the secret keys of the dealer, in their order,
    /// the key of the group first. Their number is the threshold.
    ///
    /// All the members must have the same one: compare [`Group::hash`].
    ///
    /// # Errors
    ///
    /// A threshold that is not from 2 to 65535.
    pub fn from_commitment(commitment: &'commitment [PublicKey]) -> Result<Self, ThresholdError> {
        check_threshold(commitment.len())?;
        // One field, as long as all its points together. The bytes of each are written again from it: the hash is the
        // right one whatever the memory did to those that the key keeps.
        let mut sponge = start_hash(PROFILE_ID, COMMITMENT_TAG, GROUP_HASH_BYTES);
        absorb_length(&mut sponge, commitment.len() * PUBLIC_KEY_BYTES);
        for point in commitment {
            sponge.absorb(&point.written_again().encoding);
        }
        let mut hash = [0; GROUP_HASH_BYTES];
        sponge.squeeze(&mut hash);
        Ok(Self { commitment, hash })
    }

    /// The key of the group: the signatures are checked with it.
    #[must_use]
    pub fn public_key(&self) -> &'commitment PublicKey {
        &self.commitment[0]
    }

    /// How many members must sign, at least.
    #[must_use]
    pub fn threshold(&self) -> usize {
        self.commitment.len()
    }

    /// 64 bytes that stand for the whole commitment. The members must compare them before they use their
    /// shares: with different ones, a dealer who cheats gives them keys that do not belong together.
    #[must_use]
    pub fn hash(&self) -> [u8; GROUP_HASH_BYTES] {
        self.hash
    }

    /// The public key of the share of a member, computed from the commitment. Nothing for a share of zero,
    /// which only a dealer who cheats makes.
    #[must_use]
    pub fn public_share(&self, identifier: NonZeroU16) -> Option<PublicKey> {
        let mut sum = PublicSum::EMPTY;
        self.add_public_share(&mut sum, identifier, &Scalar::ONE);
        let point = sum.finish().to_affine()?;
        Some(PublicKey::from_point(&point))
    }

    /// Adds `factor Y_i` to a sum: the sum of `factor i^j C_j`.
    pub(super) fn add_public_share(
        &self,
        sum: &mut PublicSum,
        identifier: NonZeroU16,
        factor: &Scalar,
    ) {
        let member = scalar_of(identifier);
        let mut power = factor.clone();
        for point in self.commitment {
            sum.add_product(&power, &point.point);
            power = power.mul(&member);
        }
    }
}

/// For the dealer: writes the share of a member. `dealer_keys` are secret keys all drawn at random, the key of
/// the group first; their number is the threshold.
///
/// Send each share in secret, to its member only, then drop the keys: whoever has them has the key of the
/// group.
///
/// # Errors
///
/// A threshold that is not from 2 to 65535, or a share that is zero, which keys drawn at random never give.
/// [`DealError::ComputationFault`] when the memory lost a bit of a key: each one is checked first, in the time of making
/// one. The share is then written as zeroes.
pub fn deal_share(
    secret_share: &mut [u8; SECRET_SHARE_BYTES],
    dealer_keys: &[SecretKey],
    identifier: NonZeroU16,
) -> Result<(), DealError> {
    secret_share.fill(0);
    check_threshold(dealer_keys.len()).map_err(DealError::Threshold)?;
    let verdict = evaluate(secret_share, dealer_keys, identifier);
    clean_stack();
    match verdict {
        DealVerdict::Dealt => Ok(()),
        DealVerdict::ShareIsZero => Err(DealError::ShareIsZero),
        DealVerdict::ComputationFault => Err(DealError::ComputationFault),
    }
}

/// What came of a share.
#[derive(Clone, Copy)]
enum DealVerdict {
    Dealt,
    ShareIsZero,
    ComputationFault,
}

/// `f(i)`, from the highest coefficient down (Horner), in constant time. A key that changed gives none: its member would
/// refuse the share, and blame the dealer.
#[inline(never)]
fn evaluate(
    secret_share: &mut [u8; SECRET_SHARE_BYTES],
    dealer_keys: &[SecretKey],
    identifier: NonZeroU16,
) -> DealVerdict {
    let member = scalar_of(identifier);
    let mut value = Scalar::ZERO;
    for key in dealer_keys.iter().rev() {
        if !key.is_whole() {
            return DealVerdict::ComputationFault;
        }
        value = value.mul(&member).add(&key.secret);
    }
    if value.is_zero() {
        return DealVerdict::ShareIsZero;
    }
    *secret_share = value.to_bytes();
    DealVerdict::Dealt
}

/// The share of one member, ready to sign. It is wiped when it is dropped.
///
/// It cannot be cloned, compared or printed. Moving it copies its secret only without the feature `alloc`,
/// and the place it leaves is not wiped then.
pub struct KeyShare {
    pub(crate) secret_share: SecretKey,
    pub(super) group_hash: [u8; GROUP_HASH_BYTES],
    pub(super) identifier: NonZeroU16,
}

impl KeyShare {
    /// For a member: checks its share against the commitment, and keeps it ready to sign. A share that is
    /// refused must not be used.
    ///
    /// Without the feature `alloc`, giving the share back copies it, and one copy stays on the stack of the
    /// caller until something is written over it. [`KeyShare::accept_into`] leaves none.
    ///
    /// # Errors
    ///
    /// A share that is not the one the commitment gives to this member.
    pub fn accept(
        group: &Group<'_>,
        identifier: NonZeroU16,
        secret_share: &[u8; SECRET_SHARE_BYTES],
    ) -> Result<Self, AcceptError> {
        let mut place = None;
        Self::accept_into(&mut place, group, identifier, secret_share)?;
        place.take().ok_or(AcceptError::DoesNotMatch)
    }

    /// Like [`KeyShare::accept`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`KeyShare::accept`].
    pub fn accept_into(
        place: &mut Option<Self>,
        group: &Group<'_>,
        identifier: NonZeroU16,
        secret_share: &[u8; SECRET_SHARE_BYTES],
    ) -> Result<(), AcceptError> {
        *place = None;
        let expected = group
            .public_share(identifier)
            .ok_or(AcceptError::ShareIsZero)?;
        let verdict = read_share(place, group, identifier, secret_share);
        clean_stack();
        verdict?;
        let is_the_share = place
            .as_ref()
            .is_some_and(|share| *share.secret_share.public_key() == expected);
        if is_the_share {
            Ok(())
        } else {
            *place = None;
            Err(AcceptError::DoesNotMatch)
        }
    }

    /// The identifier of the member.
    #[must_use]
    pub fn identifier(&self) -> NonZeroU16 {
        self.identifier
    }

    /// Writes the 66 bytes of the share, to keep them until the next signature: with the same group and the
    /// same identifier, [`KeyShare::accept`] makes the same share of them.
    ///
    /// Whoever has these bytes signs as this member. Keep them as you keep a key, and wipe them here once they
    /// are written.
    ///
    /// # Errors
    ///
    /// [`ComputationFault`] when the memory lost a bit of the share: the group would refuse these bytes on the day they
    /// are read. `secret_share` is then zeroed.
    pub fn write_secret(
        &self,
        secret_share: &mut [u8; SECRET_SHARE_BYTES],
    ) -> Result<(), ComputationFault> {
        self.secret_share.write_to(secret_share)
    }

    /// Flips a bit of the secret and leaves its public key as it is, as a failing memory would: the shares
    /// made after that must not come out.
    #[cfg(feature = "hazmat")]
    pub fn damage(&mut self) {
        self.secret_share.damage();
    }
}

impl Debug for KeyShare {
    /// The identifier and the public key of the share only.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyShare")
            .field("identifier", &self.identifier)
            .field("public_share", self.secret_share.public_key())
            .finish_non_exhaustive()
    }
}

/// Reads a share into `place`, not compared with the commitment yet. Zero is the share of nobody.
#[inline(never)]
fn read_share(
    place: &mut Option<KeyShare>,
    group: &Group<'_>,
    identifier: NonZeroU16,
    bytes: &[u8; SECRET_SHARE_BYTES],
) -> Result<(), AcceptError> {
    let secret = Scalar::from_bytes(bytes).ok_or(AcceptError::NotBelowOrder)?;
    let mut secret_share = None;
    make_secret_key(&mut secret_share, &secret)
        .map_err(|no_key| no_key.named(AcceptError::DoesNotMatch, AcceptError::ComputationFault))?;
    *place = secret_share.map(|secret_share| KeyShare {
        secret_share,
        group_hash: group.hash,
        identifier,
    });
    Ok(())
}
