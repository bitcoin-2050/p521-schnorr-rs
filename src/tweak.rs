// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

#![doc = include_str!("../docs/tweak.md")]

use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::draft::scalar_from_draw;
use crate::key_addition::point_plus_multiple;
use crate::no_key::{COMPUTATION_FAULT_TEXT, NoKey};
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::sign::{SecretKey, make_secret_key};
use crate::transcript::hash_fields_of_profile;
use crate::verify::PublicKey;
use crate::wipe::clean_stack;

/// Bytes of a raw tweak: a big-endian number from 1 to n - 1.
pub const TWEAK_BYTES: usize = SCALAR_BYTES;

/// The name of this format, in every hash it makes. It is ours: no other text defines it.
const TWEAK_PROFILE_ID: &[u8] = b"bitcoin2050/p521-tweak/v1";
const COMMITMENT_TAG: &[u8] = b"tweak/commitment";

/// Why a key takes no tweak, or does not match a commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TweakError {
    /// The tweak is not below the order of the curve. It is never reduced.
    NotBelowOrder,
    /// The tweak is zero: the key would not change.
    Zero,
    /// The tweak cancels the key: there is no key left.
    CancelsTheKey,
    /// The key is not the one that commits to this data.
    CommitmentDoesNotMatch,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for TweakError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotBelowOrder => "the tweak is not below the order of the curve",
            Self::Zero => "the tweak is zero",
            Self::CancelsTheKey => "the tweak cancels the key",
            Self::CommitmentDoesNotMatch => "the key does not commit to this data",
            Self::ComputationFault => COMPUTATION_FAULT_TEXT,
        })
    }
}

impl Error for TweakError {}

/// What a tweak is: a number of the caller, or the hash of some data.
#[derive(Clone, Copy)]
enum TweakSource<'data> {
    Raw(&'data [u8; TWEAK_BYTES]),
    Commitment(&'data [u8]),
}

/// What came of a tweak.
#[derive(Clone, Copy)]
enum TweakVerdict {
    Done,
    Refused(TweakError),
}

impl PublicKey {
    /// The key that commits to `data` under this one: `Q = P + t G`, where t is a hash of P and of the
    /// data.
    ///
    /// # Errors
    ///
    /// None in practice: a hash that gives zero, or the opposite of the key, has a probability of about
    /// `2^-521`.
    pub fn commit(&self, data: &[u8]) -> Result<Self, TweakError> {
        self.add_tweak(TweakSource::Commitment(data))
    }

    /// Checks that this key commits to `data` under `internal_key`.
    ///
    /// # Errors
    ///
    /// [`TweakError::CommitmentDoesNotMatch`].
    pub fn verify_commitment(&self, internal_key: &Self, data: &[u8]) -> Result<(), TweakError> {
        if internal_key.commit(data)? == *self {
            Ok(())
        } else {
            Err(TweakError::CommitmentDoesNotMatch)
        }
    }

    /// `P + t G` for a number t of yours, the first byte weighing the most.
    ///
    /// This commits to nothing: Q is also `P' + t' G` for any t' you like, with `P' = Q - t' G`, so
    /// showing t proves nothing. Whoever knows t and the secret of Q knows the secret of P.
    ///
    /// # Errors
    ///
    /// A tweak that is not below n, zero, or the opposite of the key.
    pub fn add_raw_tweak(&self, tweak: &[u8; TWEAK_BYTES]) -> Result<Self, TweakError> {
        self.add_tweak(TweakSource::Raw(tweak))
    }

    fn add_tweak(&self, source: TweakSource<'_>) -> Result<Self, TweakError> {
        let mut tweaked_key = *self;
        let verdict = tweak_public_key(&mut tweaked_key, self, source);
        clean_stack();
        match verdict {
            TweakVerdict::Done => Ok(tweaked_key),
            TweakVerdict::Refused(error) => Err(error),
        }
    }
}

impl SecretKey {
    /// The secret key of [`PublicKey::commit`].
    ///
    /// Without the feature `alloc`, giving the key back copies it, and one copy stays on the stack of the caller
    /// until something is written over it. [`SecretKey::commit_into`] leaves none.
    ///
    /// # Errors
    ///
    /// None in practice, as for the public key, unless the memory lost a bit of this one: [`TweakError::ComputationFault`].
    /// The result would be a good key, but not the one of [`PublicKey::commit`].
    pub fn commit(&self, data: &[u8]) -> Result<Self, TweakError> {
        let mut place = None;
        self.commit_into(&mut place, data)?;
        place.take().ok_or(TweakError::CancelsTheKey)
    }

    /// Like [`SecretKey::commit`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`SecretKey::commit`].
    pub fn commit_into(&self, place: &mut Option<Self>, data: &[u8]) -> Result<(), TweakError> {
        self.add_tweak_into(place, TweakSource::Commitment(data))
    }

    /// The secret key of [`PublicKey::add_raw_tweak`], with the same warning.
    ///
    /// # Errors
    ///
    /// Those of [`PublicKey::add_raw_tweak`], and [`TweakError::ComputationFault`] as for [`SecretKey::commit`].
    pub fn add_raw_tweak(&self, tweak: &[u8; TWEAK_BYTES]) -> Result<Self, TweakError> {
        let mut place = None;
        self.add_raw_tweak_into(&mut place, tweak)?;
        place.take().ok_or(TweakError::CancelsTheKey)
    }

    /// Like [`SecretKey::add_raw_tweak`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`SecretKey::add_raw_tweak`].
    pub fn add_raw_tweak_into(
        &self,
        place: &mut Option<Self>,
        tweak: &[u8; TWEAK_BYTES],
    ) -> Result<(), TweakError> {
        self.add_tweak_into(place, TweakSource::Raw(tweak))
    }

    fn add_tweak_into(
        &self,
        place: &mut Option<Self>,
        source: TweakSource<'_>,
    ) -> Result<(), TweakError> {
        *place = None;
        let verdict = tweak_secret_key(place, self, source);
        clean_stack();
        match verdict {
            TweakVerdict::Done => Ok(()),
            TweakVerdict::Refused(error) => Err(error),
        }
    }
}

/// t, from its source and the key it is for, whose bytes are hashed. A tweak can come from data that is still
/// private, so it is handled as a secret.
fn read_tweak(source: TweakSource<'_>, internal_key: &PublicKey) -> Result<Scalar, TweakError> {
    if !internal_key.is_whole() {
        return Err(TweakError::ComputationFault);
    }
    let tweak = match source {
        TweakSource::Raw(bytes) => Scalar::from_bytes(bytes).ok_or(TweakError::NotBelowOrder)?,
        TweakSource::Commitment(data) => {
            let mut draw = hash_fields_of_profile(
                TWEAK_PROFILE_ID,
                COMMITMENT_TAG,
                &[&internal_key.encoding, data],
            );
            scalar_from_draw(&mut draw)
        }
    };
    if tweak.is_zero() {
        return Err(TweakError::Zero);
    }
    Ok(tweak)
}

/// Q = P + t G, in `tweaked_key`, which stays as it is after a refusal.
#[inline(never)]
fn tweak_public_key(
    tweaked_key: &mut PublicKey,
    public_key: &PublicKey,
    source: TweakSource<'_>,
) -> TweakVerdict {
    let tweak = match read_tweak(source, public_key) {
        Ok(tweak) => tweak,
        Err(error) => return TweakVerdict::Refused(error),
    };
    match point_plus_multiple(&public_key.point, &tweak) {
        Ok(point) => {
            *tweaked_key = PublicKey::from_point(&point);
            TweakVerdict::Done
        }
        Err(no_key) => TweakVerdict::Refused(tweak_error(no_key)),
    }
}

/// d' = d + t, in `place`, which stays as it is after a refusal.
#[inline(never)]
fn tweak_secret_key(
    place: &mut Option<SecretKey>,
    secret_key: &SecretKey,
    source: TweakSource<'_>,
) -> TweakVerdict {
    if !secret_key.is_whole() {
        return TweakVerdict::Refused(TweakError::ComputationFault);
    }
    let tweak = match read_tweak(source, &secret_key.public_key) {
        Ok(tweak) => tweak,
        Err(error) => return TweakVerdict::Refused(error),
    };
    match make_secret_key(place, &secret_key.secret.add(&tweak)) {
        Ok(()) => TweakVerdict::Done,
        Err(no_key) => TweakVerdict::Refused(tweak_error(no_key)),
    }
}

fn tweak_error(no_key: NoKey) -> TweakError {
    no_key.named(TweakError::CancelsTheKey, TweakError::ComputationFault)
}
