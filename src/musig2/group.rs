// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The keys joined, and the numbers added to them.

use crate::draft::{PROFILE_ID, scalar_from_draw};
use crate::encoding::PUBLIC_KEY_BYTES;
use crate::key_addition::point_plus_multiple;
use crate::public_sum::PublicSum;
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::transcript::{absorb_length, hash_fields, start_hash};
use crate::verify::PublicKey;

use super::error::GroupError;

/// Bytes of a number added to a joint key: a big-endian number below n.
pub const RAW_TWEAK_BYTES: usize = SCALAR_BYTES;

const LIST_TAG: &[u8] = b"musig/list";
const WEIGHT_TAG: &[u8] = b"musig/weight";
/// Bytes of the hash of the list of the keys.
pub(super) const LIST_HASH_BYTES: usize = 64;

/// The place of the member whose key is not multiplied: `a_2 = 1`.
const PLAIN_MEMBER_INDEX: usize = 1;
const SMALLEST_GROUP: usize = 2;

/// A group of keys that sign together, and its joint key. A signature needs every member: this is not a
/// threshold.
#[derive(Clone, Debug)]
pub struct Group<'members> {
    pub(super) members: &'members [PublicKey],
    pub(crate) list_hash: [u8; LIST_HASH_BYTES],
    total_tweak: TotalTweak,
    pub(crate) public_key: PublicKey,
}

/// T, the sum of the numbers added to the joint key. It is public.
#[derive(Clone)]
struct TotalTweak(Scalar);

impl core::fmt::Debug for TotalTweak {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0.to_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Sorts keys by their 66 bytes. The order of the keys changes the joint key: agree on one, or have
/// everybody sort.
pub fn sort_keys(keys: &mut [PublicKey]) {
    keys.sort_unstable_by_key(|key| key.encoding);
}

impl<'members> Group<'members> {
    /// Joins at least two keys, all different. All the members must give the same keys in the same
    /// order.
    ///
    /// # Errors
    ///
    /// Less than two keys, or a key that comes twice.
    pub fn from_keys(members: &'members [PublicKey]) -> Result<Self, GroupError> {
        if members.len() < SMALLEST_GROUP {
            return Err(GroupError::TooFewMembers);
        }
        check_members_differ(members)?;
        let list_hash = hash_list(members);
        let public_key = join_keys(members, &list_hash)?;
        Ok(Self {
            members,
            list_hash,
            total_tweak: TotalTweak(Scalar::ZERO),
            public_key,
        })
    }

    /// The group whose joint key has a number added to it; zero changes nothing.
    ///
    /// All the members must add the same numbers in the same order, before they draw a nonce for this
    /// group. The number commits to nothing by itself, and whoever knows it and the secrets of the group
    /// knows those of the new key.
    ///
    /// # Errors
    ///
    /// A number that is not below n, or that cancels the key.
    pub fn add_raw_tweak(&self, tweak: &[u8; RAW_TWEAK_BYTES]) -> Result<Self, GroupError> {
        let tweak = Scalar::from_bytes(tweak).ok_or(GroupError::TweakNotBelowOrder)?;
        if !self.public_key.is_whole() {
            return Err(GroupError::ComputationFault);
        }
        let point = point_plus_multiple(&self.public_key.point, &tweak).map_err(|no_key| {
            no_key.named(GroupError::TweakCancelsTheKey, GroupError::ComputationFault)
        })?;
        Ok(Self {
            members: self.members,
            list_hash: self.list_hash,
            total_tweak: TotalTweak(self.total_tweak.0.add(&tweak)),
            public_key: PublicKey::from_point(&point),
        })
    }

    /// The joint key, with the numbers added to it.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The keys that were joined, in their order.
    #[must_use]
    pub fn members(&self) -> &'members [PublicKey] {
        self.members
    }

    /// T.
    pub(super) fn total_tweak(&self) -> &Scalar {
        &self.total_tweak.0
    }

    /// The weight of a member.
    pub(super) fn weight(&self, member_index: usize) -> Scalar {
        weight(&self.list_hash, self.members, member_index)
    }

    /// Whether L is still the hash of the members, and the joint key a whole one.
    pub(super) fn is_whole(&self) -> bool {
        self.public_key.is_whole() && hash_list(self.members) == self.list_hash
    }

    /// The place of a key, if it is in the group.
    pub(super) fn place_of(&self, key: &PublicKey) -> Option<usize> {
        self.members.iter().position(|member| member == key)
    }
}

/// Looks for a key that comes twice.
fn check_members_differ(members: &[PublicKey]) -> Result<(), GroupError> {
    for (index, member) in members.iter().enumerate() {
        if members[..index].contains(member) {
            return Err(GroupError::DuplicateKey { index });
        }
    }
    Ok(())
}

/// L. The list is one field of the hash, as long as all its keys together.
fn hash_list(members: &[PublicKey]) -> [u8; LIST_HASH_BYTES] {
    let mut sponge = start_hash(PROFILE_ID, LIST_TAG, LIST_HASH_BYTES);
    absorb_length(&mut sponge, members.len() * PUBLIC_KEY_BYTES);
    for member in members {
        sponge.absorb(&member.encoding);
    }
    let mut list_hash = [0; LIST_HASH_BYTES];
    sponge.squeeze(&mut list_hash);
    list_hash
}

/// `a_i`.
fn weight(list_hash: &[u8; LIST_HASH_BYTES], members: &[PublicKey], member_index: usize) -> Scalar {
    if member_index == PLAIN_MEMBER_INDEX {
        return Scalar::ONE;
    }
    let mut draw = hash_fields(WEIGHT_TAG, &[list_hash, &members[member_index].encoding]);
    scalar_from_draw(&mut draw)
}

/// `Q_0`.
fn join_keys(
    members: &[PublicKey],
    list_hash: &[u8; LIST_HASH_BYTES],
) -> Result<PublicKey, GroupError> {
    let mut sum = PublicSum::EMPTY;
    for (index, member) in members.iter().enumerate() {
        if !member.is_whole() {
            return Err(GroupError::ComputationFault);
        }
        let weight = weight(list_hash, members, index);
        if weight.is_zero() {
            return Err(GroupError::KeysCancel);
        }
        sum.add_product(&weight, &member.point);
    }
    let point = sum.finish().to_affine().ok_or(GroupError::KeysCancel)?;
    Ok(PublicKey::from_point(&point))
}
