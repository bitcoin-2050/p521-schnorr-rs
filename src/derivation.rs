// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

#![doc = include_str!("../docs/derivation.md")]

use core::error::Error;
use core::fmt::{self, Display, Formatter};
use core::hint::black_box;

use crate::draft::scalar_from_draw;
use crate::encoding::PUBLIC_KEY_BYTES;
use crate::error::{PublicKeyError, SecretKeyError};
use crate::kept::{Kept, Wipe};
use crate::key_addition::point_plus_multiple;
use crate::no_key::{COMPUTATION_FAULT_TEXT, ComputationFault, NoKey};
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::sign::{
    KeyVerdict, SECRET_KEY_BYTES, SecretKey, make_secret_key, read_secret_key, write_checked_secret,
};
use crate::transcript::hash_fields;
use crate::verify::PublicKey;
use crate::wipe::clean_stack;

/// The seed of a tree: random bytes, from 32 to 64.
pub const SEED_MIN_BYTES: usize = 32;
/// The longest seed.
pub const SEED_MAX_BYTES: usize = 64;
/// Bytes of an extended key, secret or public, once written.
pub const EXTENDED_KEY_BYTES: usize = 146;
/// Bytes of the identifier of a key.
pub const KEY_IDENTIFIER_BYTES: usize = 32;

const CHAIN_CODE_BYTES: usize = 64;
const FINGERPRINT_BYTES: usize = 4;
const STREAM_BYTES: usize = SCALAR_BYTES + CHAIN_CODE_BYTES;
/// The first hardened index.
const HARDENED: u32 = 1 << 31;

const MASTER_TAG: &[u8] = b"hd/master";
const NORMAL_TAG: &[u8] = b"hd/normal";
const HARDENED_TAG: &[u8] = b"hd/hardened";
const IDENTIFIER_TAG: &[u8] = b"hd/id";

/// The bytes of an extended key: "P521", version 6, profile 1 (SHAKE256), kind, depth, fingerprint of the
/// parent, index, chain code, key.
const FORMAT: &[u8; 6] = b"P521\x06\x01";
const KIND_AT: usize = 6;
const DEPTH_AT: usize = 7;
const FINGERPRINT_AT: usize = 8;
const INDEX_AT: usize = 12;
const CHAIN_CODE_AT: usize = 16;
const KEY_AT: usize = 80;
const SECRET_KIND: u8 = 0;
const PUBLIC_KIND: u8 = 1;

/// The place of a child under its parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildIndex(u32);

impl ChildIndex {
    /// A normal child, from 0 to 2^31 - 1: a public key has them too.
    #[must_use]
    pub const fn normal(number: u32) -> Option<Self> {
        if number < HARDENED {
            Some(Self(number))
        } else {
            None
        }
    }

    /// A hardened child, from 0 to 2^31 - 1: only a secret key has them.
    #[must_use]
    pub const fn hardened(number: u32) -> Option<Self> {
        if number < HARDENED {
            Some(Self(number + HARDENED))
        } else {
            None
        }
    }

    /// The index as it is hashed and written: a hardened one starts at 2^31.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The same, the other way round.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        self.0
    }

    /// Whether only the secret key has this child.
    #[must_use]
    pub const fn is_hardened(self) -> bool {
        self.0 >= HARDENED
    }
}

/// Why a key is not derived. `position` is the place in the path of the index that was refused: no index is
/// ever skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivationError {
    /// The seed has less than 32 bytes, or more than 64.
    SeedWrongLength {
        /// The length received.
        length: usize,
    },
    /// A public key has no hardened child.
    HardenedFromAPublicKey {
        /// The place in the path.
        position: usize,
    },
    /// A tree has 255 levels under its root.
    TooDeep {
        /// The place in the path.
        position: usize,
    },
    /// The key came out as zero. The probability is about `2^-521`.
    KeyIsZero {
        /// The place in the path.
        position: usize,
    },
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

/// Why the bytes of an extended key are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendedKeyError {
    /// They are not 146.
    WrongLength {
        /// The length received.
        length: usize,
    },
    /// Another curve, version or profile.
    UnknownFormat,
    /// A public key where a secret one is read, the other way round, or neither.
    WrongKind {
        /// The byte that says which.
        kind: u8,
    },
    /// The root of a tree names a parent or an index.
    RootWithAParent,
    /// The secret key inside is refused.
    SecretKey(SecretKeyError),
    /// The public key inside is refused.
    PublicKey(PublicKeyError),
}

impl Display for DerivationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeedWrongLength { length } => {
                write!(formatter, "a seed has from 32 to 64 bytes, not {length}")
            }
            Self::HardenedFromAPublicKey { position } => write!(
                formatter,
                "index {position} of the path is hardened, and a public key has no hardened child"
            ),
            Self::TooDeep { position } => write!(
                formatter,
                "index {position} of the path goes below the 255 levels of a tree"
            ),
            Self::KeyIsZero { position } => write!(
                formatter,
                "the key at index {position} of the path came out as zero"
            ),
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for DerivationError {}

impl Display for ExtendedKeyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength { length } => {
                write!(formatter, "an extended key has 146 bytes, not {length}")
            }
            Self::UnknownFormat => {
                formatter.write_str("the extended key is of another curve, version or profile")
            }
            Self::WrongKind { kind } => write!(
                formatter,
                "the extended key is of kind {kind}: 0 is a secret key and 1 a public one"
            ),
            Self::RootWithAParent => {
                formatter.write_str("the extended key is a root, and names a parent or an index")
            }
            Self::SecretKey(error) => write!(formatter, "in the extended key, {error}"),
            Self::PublicKey(error) => write!(formatter, "in the extended key, {error}"),
        }
    }
}

impl Error for ExtendedKeyError {}

/// Where a key is in its tree.
#[derive(Clone, Copy, PartialEq, Eq)]
struct TreePlace {
    chain_code: [u8; CHAIN_CODE_BYTES],
    parent_fingerprint: [u8; FINGERPRINT_BYTES],
    child_index: u32,
    depth: u8,
}

impl TreePlace {
    /// Whether the two are the same. A chain code is a secret: all of it is read, whatever differs.
    fn is_same_as(&self, other: &Self) -> bool {
        let mut difference = u32::from(self.depth ^ other.depth);
        difference |= self.child_index ^ other.child_index;
        for (byte, other_byte) in self.chain_code.iter().zip(&other.chain_code) {
            difference |= u32::from(byte ^ other_byte);
        }
        for (byte, other_byte) in self
            .parent_fingerprint
            .iter()
            .zip(&other.parent_fingerprint)
        {
            difference |= u32::from(byte ^ other_byte);
        }
        difference == 0
    }
}

/// A place, kept twice. A chain code goes with every good key: if the memory lost a bit of the only one, the children
/// would be good keys, of another tree, and nothing would say so.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlaceTwice {
    first: TreePlace,
    second: TreePlace,
}

impl PlaceTwice {
    fn new(place: TreePlace) -> Self {
        Self {
            first: place,
            second: place,
        }
    }

    fn is_whole(&self) -> bool {
        self.first.is_same_as(&self.second)
    }
}

#[cfg(test)]
impl PlaceTwice {
    /// The bits of one place: a chain code, a fingerprint, an index of 32 bits and a depth.
    const BITS_OF_ONE: usize = 8 * (CHAIN_CODE_BYTES + FINGERPRINT_BYTES + size_of::<u32>() + 1);
    pub(crate) const BIT_COUNT: usize = 2 * Self::BITS_OF_ONE;

    /// Flips one of the bits of the two places: those of the second come after those of the first.
    pub(crate) fn lose_a_bit(&mut self, bit: usize) {
        let place = if bit < Self::BITS_OF_ONE {
            &mut self.first
        } else {
            &mut self.second
        };
        let bit_of_the_place = bit % Self::BITS_OF_ONE;
        let (byte, mask) = (bit_of_the_place / 8, 1 << (bit_of_the_place % 8));
        let index_at = CHAIN_CODE_BYTES + FINGERPRINT_BYTES;
        let depth_at = index_at + size_of::<u32>();
        if byte < CHAIN_CODE_BYTES {
            place.chain_code[byte] ^= mask;
        } else if byte < index_at {
            place.parent_fingerprint[byte - CHAIN_CODE_BYTES] ^= mask;
        } else if byte < depth_at {
            place.child_index ^= u32::from(mask) << (8 * (byte - index_at));
        } else {
            place.depth ^= mask;
        }
    }
}

impl Wipe for PlaceTwice {
    /// The chain codes only: the rest is a place, not a secret.
    fn wipe(&mut self) {
        self.first.chain_code.fill(0);
        self.second.chain_code.fill(0);
        black_box(self);
    }
}

/// What came of one step, without the place in the path.
#[derive(Clone, Copy)]
enum StepVerdict {
    Done,
    HardenedFromAPublicKey,
    TooDeep,
    KeyIsZero,
    ComputationFault,
}

impl StepVerdict {
    fn from_no_key(no_key: NoKey) -> Self {
        no_key.named(Self::KeyIsZero, Self::ComputationFault)
    }

    fn at_position(self, position: usize) -> Result<(), DerivationError> {
        match self {
            Self::Done => Ok(()),
            Self::HardenedFromAPublicKey => {
                Err(DerivationError::HardenedFromAPublicKey { position })
            }
            Self::TooDeep => Err(DerivationError::TooDeep { position }),
            Self::KeyIsZero => Err(DerivationError::KeyIsZero { position }),
            Self::ComputationFault => Err(DerivationError::ComputationFault),
        }
    }
}

/// A secret key and its chain code. It is wiped when it is dropped, chain code included.
///
/// Like a [`SecretKey`], it cannot be cloned, compared or printed, and moving it leaves a copy behind only
/// without the feature `alloc`.
pub struct ExtendedSecretKey {
    pub(crate) secret_key: SecretKey,
    pub(crate) place: Kept<PlaceTwice>,
}

/// A public key and its chain code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExtendedPublicKey {
    public_key: PublicKey,
    pub(crate) place: PlaceTwice,
}

impl ExtendedSecretKey {
    /// The root of the tree of a seed.
    ///
    /// Without the feature `alloc`, giving a key back copies it, and one copy stays on the stack of the caller
    /// until something is written over it. [`ExtendedSecretKey::from_seed_into`] leaves none.
    ///
    /// # Errors
    ///
    /// The length of the seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, DerivationError> {
        let mut place = None;
        Self::from_seed_into(&mut place, seed)?;
        place
            .take()
            .ok_or(DerivationError::KeyIsZero { position: 0 })
    }

    /// Like [`ExtendedSecretKey::from_seed`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// The length of the seed.
    pub fn from_seed_into(place: &mut Option<Self>, seed: &[u8]) -> Result<(), DerivationError> {
        *place = None;
        if seed.len() < SEED_MIN_BYTES || seed.len() > SEED_MAX_BYTES {
            return Err(DerivationError::SeedWrongLength { length: seed.len() });
        }
        let verdict = root_of_seed(place, seed);
        clean_stack();
        verdict.at_position(0)
    }

    /// The descendant at the end of a path, from the first index to the last. An empty path gives the key
    /// itself. The same remark holds as for [`ExtendedSecretKey::from_seed`].
    ///
    /// This key is checked first, whole, once whatever the length of the path: its public key is computed again from
    /// its secret, in the time of making a key.
    ///
    /// # Errors
    ///
    /// A path that goes below the 255 levels of a tree. [`DerivationError::ComputationFault`] when the memory lost a bit
    /// of this key: its child would be a good key, that the seed never gives again.
    pub fn derive(&self, path: &[ChildIndex]) -> Result<Self, DerivationError> {
        let mut place = None;
        self.derive_into(&mut place, path)?;
        place
            .take()
            .ok_or(DerivationError::KeyIsZero { position: 0 })
    }

    /// Like [`ExtendedSecretKey::derive`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`ExtendedSecretKey::derive`].
    pub fn derive_into(
        &self,
        place: &mut Option<Self>,
        path: &[ChildIndex],
    ) -> Result<(), DerivationError> {
        let mut position = 0;
        let verdict = walk_secret(place, self, path, &mut position);
        clean_stack();
        let result = verdict.at_position(position);
        if result.is_err() {
            *place = None;
        }
        result
    }

    /// The public side of the key.
    #[must_use]
    pub fn to_public(&self) -> ExtendedPublicKey {
        ExtendedPublicKey {
            public_key: self.secret_key.public_key().written_again(),
            place: *self.place,
        }
    }

    /// The key inside, to sign with.
    #[must_use]
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Writes the 146 bytes of the key. They are a secret: wipe them when you no longer need them.
    ///
    /// # Errors
    ///
    /// [`ComputationFault`] when the memory lost a bit of the key: the bytes would make another tree on the day they are
    /// read. `bytes` is then zeroed.
    pub fn write(&self, bytes: &mut [u8; EXTENDED_KEY_BYTES]) -> Result<(), ComputationFault> {
        let written = write_secret(bytes, self);
        clean_stack();
        written
    }

    /// Reads the 146 bytes of a secret key. Nothing in them says that the parent is the one it claims: a
    /// fingerprint is only a hint.
    ///
    /// Without the feature `alloc`, giving the key back copies it, and one copy stays on the stack of the caller
    /// until something is written over it. [`ExtendedSecretKey::read_into`] leaves none.
    ///
    /// # Errors
    ///
    /// In this order: the length, the format, the kind, the place, then the key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ExtendedKeyError> {
        let mut place = None;
        Self::read_into(&mut place, bytes)?;
        place
            .take()
            .ok_or(ExtendedKeyError::SecretKey(SecretKeyError::Zero))
    }

    /// Like [`ExtendedSecretKey::from_bytes`], straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// Those of [`ExtendedSecretKey::from_bytes`].
    pub fn read_into(place: &mut Option<Self>, bytes: &[u8]) -> Result<(), ExtendedKeyError> {
        *place = None;
        let bytes = check_envelope(SECRET_KIND, bytes)?;
        let verdict = read_secret(place, bytes);
        clean_stack();
        verdict.to_result().map_err(ExtendedKeyError::SecretKey)
    }
}

impl fmt::Debug for ExtendedSecretKey {
    /// The public key only.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtendedSecretKey")
            .field("public_key", self.secret_key.public_key())
            .finish_non_exhaustive()
    }
}

impl ExtendedPublicKey {
    /// The descendant at the end of a path of normal indexes. An empty path gives the key itself.
    ///
    /// # Errors
    ///
    /// A hardened index, or a path that goes below the 255 levels of a tree. [`DerivationError::ComputationFault`] when
    /// the memory lost a bit of this key.
    pub fn derive(&self, path: &[ChildIndex]) -> Result<Self, DerivationError> {
        if !self.public_key.is_whole() || !self.place.is_whole() {
            return Err(DerivationError::ComputationFault);
        }
        let mut descendant = *self;
        for (position, index) in path.iter().enumerate() {
            descend_public(&mut descendant, *index).at_position(position)?;
        }
        Ok(descendant)
    }

    /// The key inside, to verify with.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The 146 bytes of the key.
    ///
    /// # Errors
    ///
    /// [`ComputationFault`] when the memory lost a bit of the key: whoever reads the bytes would watch other keys.
    pub fn to_bytes(&self) -> Result<[u8; EXTENDED_KEY_BYTES], ComputationFault> {
        if !self.public_key.is_whole() || !self.place.is_whole() {
            return Err(ComputationFault);
        }
        let mut bytes = [0; EXTENDED_KEY_BYTES];
        write_envelope(
            &mut bytes,
            PUBLIC_KIND,
            &self.place.first,
            &self.public_key.encoding,
        );
        Ok(bytes)
    }

    /// Reads the 146 bytes of a public key.
    ///
    /// # Errors
    ///
    /// In this order: the length, the format, the kind, the place, then the key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ExtendedKeyError> {
        let bytes = check_envelope(PUBLIC_KIND, bytes)?;
        let public_key =
            PublicKey::from_bytes(&bytes[KEY_AT..]).map_err(ExtendedKeyError::PublicKey)?;
        Ok(Self {
            public_key,
            place: PlaceTwice::new(read_place(bytes)),
        })
    }
}

impl fmt::Debug for ExtendedPublicKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExtendedPublicKey")
            .field("public_key", &self.public_key)
            .field("depth", &self.place.first.depth)
            .field("child_index", &self.place.first.child_index)
            .finish_non_exhaustive()
    }
}

/// The identifier of a key, a hash of it. Its first four bytes are the fingerprint its children carry.
#[must_use]
pub fn key_identifier(public_key: &PublicKey) -> [u8; KEY_IDENTIFIER_BYTES] {
    hash_fields(IDENTIFIER_TAG, &[&public_key.encoding])
}

/// Splits the 130 bytes of a hash into a number and a chain code.
fn split_stream(stream: &[u8; STREAM_BYTES]) -> (Scalar, [u8; CHAIN_CODE_BYTES]) {
    let mut draw = [0; SCALAR_BYTES];
    draw.copy_from_slice(&stream[..SCALAR_BYTES]);
    let mut chain_code = [0; CHAIN_CODE_BYTES];
    chain_code.copy_from_slice(&stream[SCALAR_BYTES..]);
    (scalar_from_draw(&mut draw), chain_code)
}

/// The number added to a parent and the chain code of the child. `key` is C(P) for a normal index, S(d) for
/// a hardened one.
fn hash_child(
    parent: &TreePlace,
    key: &[u8; PUBLIC_KEY_BYTES],
    index: ChildIndex,
) -> (Scalar, [u8; CHAIN_CODE_BYTES]) {
    let tag = if index.is_hardened() {
        HARDENED_TAG
    } else {
        NORMAL_TAG
    };
    let index_bytes = index.to_raw().to_be_bytes();
    split_stream(&hash_fields(tag, &[&parent.chain_code, key, &index_bytes]))
}

/// The place of a child.
fn child_place(
    parent: &TreePlace,
    parent_key: &PublicKey,
    index: ChildIndex,
    chain_code: &[u8; CHAIN_CODE_BYTES],
) -> TreePlace {
    let identifier = key_identifier(parent_key);
    let mut parent_fingerprint = [0; FINGERPRINT_BYTES];
    parent_fingerprint.copy_from_slice(&identifier[..FINGERPRINT_BYTES]);
    TreePlace {
        chain_code: *chain_code,
        parent_fingerprint,
        child_index: index.to_raw(),
        depth: parent.depth.saturating_add(1),
    }
}

#[inline(never)]
fn root_of_seed(root: &mut Option<ExtendedSecretKey>, seed: &[u8]) -> StepVerdict {
    let (secret, chain_code) = split_stream(&hash_fields(MASTER_TAG, &[seed]));
    let mut secret_key = None;
    if let Err(no_key) = make_secret_key(&mut secret_key, &secret) {
        return StepVerdict::from_no_key(no_key);
    }
    *root = secret_key.map(|secret_key| ExtendedSecretKey {
        secret_key,
        place: Kept::new(PlaceTwice::new(TreePlace {
            chain_code,
            parent_fingerprint: [0; FINGERPRINT_BYTES],
            child_index: 0,
            depth: 0,
        })),
    });
    StepVerdict::Done
}

/// Follows a path from `start`, in `place`, and says in `position` how far it went. The verdict has no data:
/// an error returned by value would carry, in the bytes it does not use, what the stack held before.
#[inline(never)]
fn walk_secret(
    place: &mut Option<ExtendedSecretKey>,
    start: &ExtendedSecretKey,
    path: &[ChildIndex],
    position: &mut usize,
) -> StepVerdict {
    if !start.secret_key.is_whole() || !start.place.is_whole() {
        return StepVerdict::ComputationFault;
    }
    let descendant = place.insert(ExtendedSecretKey {
        secret_key: SecretKey {
            secret: Kept::new((*start.secret_key.secret).clone()),
            public_key: start.secret_key.public_key,
        },
        place: Kept::new(*start.place),
    });
    while *position < path.len() {
        let verdict = descend_secret(descendant, path[*position]);
        if !matches!(verdict, StepVerdict::Done) {
            return verdict;
        }
        *position += 1;
    }
    StepVerdict::Done
}

/// Replaces a secret key by its child.
#[inline(never)]
fn descend_secret(key: &mut ExtendedSecretKey, index: ChildIndex) -> StepVerdict {
    let parent = &key.place.first;
    if parent.depth == u8::MAX {
        return StepVerdict::TooDeep;
    }
    let parent_key = *key.secret_key.public_key();
    let hashed_key = if index.is_hardened() {
        key.secret_key.secret.to_bytes()
    } else {
        parent_key.encoding
    };
    let (tweak, chain_code) = hash_child(parent, &hashed_key, index);
    let mut child_key = None;
    if let Err(no_key) = make_secret_key(&mut child_key, &key.secret_key.secret.add(&tweak)) {
        return StepVerdict::from_no_key(no_key);
    }
    if let Some(child_key) = child_key {
        let place = child_place(parent, &parent_key, index, &chain_code);
        key.secret_key = child_key;
        *key.place = PlaceTwice::new(place);
    }
    StepVerdict::Done
}

/// Replaces a public key by its child.
fn descend_public(key: &mut ExtendedPublicKey, index: ChildIndex) -> StepVerdict {
    if index.is_hardened() {
        return StepVerdict::HardenedFromAPublicKey;
    }
    let parent = &key.place.first;
    if parent.depth == u8::MAX {
        return StepVerdict::TooDeep;
    }
    let (tweak, chain_code) = hash_child(parent, &key.public_key.encoding, index);
    let point = match point_plus_multiple(&key.public_key.point, &tweak) {
        Ok(point) => point,
        Err(no_key) => return StepVerdict::from_no_key(no_key),
    };
    let place = child_place(parent, &key.public_key, index, &chain_code);
    key.place = PlaceTwice::new(place);
    key.public_key = PublicKey::from_point(&point);
    StepVerdict::Done
}

fn write_envelope(
    bytes: &mut [u8; EXTENDED_KEY_BYTES],
    kind: u8,
    place: &TreePlace,
    key: &[u8; PUBLIC_KEY_BYTES],
) {
    bytes[..KIND_AT].copy_from_slice(FORMAT);
    bytes[KIND_AT] = kind;
    bytes[DEPTH_AT] = place.depth;
    bytes[FINGERPRINT_AT..INDEX_AT].copy_from_slice(&place.parent_fingerprint);
    bytes[INDEX_AT..CHAIN_CODE_AT].copy_from_slice(&place.child_index.to_be_bytes());
    bytes[CHAIN_CODE_AT..KEY_AT].copy_from_slice(&place.chain_code);
    bytes[KEY_AT..].copy_from_slice(key);
}

/// Writes a key that is still whole, or zeroes.
#[inline(never)]
fn write_secret(
    bytes: &mut [u8; EXTENDED_KEY_BYTES],
    key: &ExtendedSecretKey,
) -> Result<(), ComputationFault> {
    bytes.fill(0);
    if !key.place.is_whole() {
        return Err(ComputationFault);
    }
    let mut secret_bytes = [0; SECRET_KEY_BYTES];
    write_checked_secret(&mut secret_bytes, &key.secret_key)?;
    write_envelope(bytes, SECRET_KIND, &key.place.first, &secret_bytes);
    Ok(())
}

/// Checks all but the key, and copies nothing: the chain code of a secret key is a secret.
fn check_envelope(
    expected_kind: u8,
    bytes: &[u8],
) -> Result<&[u8; EXTENDED_KEY_BYTES], ExtendedKeyError> {
    let Ok(bytes) = <&[u8; EXTENDED_KEY_BYTES]>::try_from(bytes) else {
        return Err(ExtendedKeyError::WrongLength {
            length: bytes.len(),
        });
    };
    if bytes[..KIND_AT] != *FORMAT {
        return Err(ExtendedKeyError::UnknownFormat);
    }
    if bytes[KIND_AT] != expected_kind {
        return Err(ExtendedKeyError::WrongKind {
            kind: bytes[KIND_AT],
        });
    }
    let has_a_parent = bytes[FINGERPRINT_AT..CHAIN_CODE_AT]
        .iter()
        .any(|byte| *byte != 0);
    if bytes[DEPTH_AT] == 0 && has_a_parent {
        return Err(ExtendedKeyError::RootWithAParent);
    }
    Ok(bytes)
}

fn read_place(bytes: &[u8; EXTENDED_KEY_BYTES]) -> TreePlace {
    let mut place = TreePlace {
        chain_code: [0; CHAIN_CODE_BYTES],
        parent_fingerprint: [0; FINGERPRINT_BYTES],
        child_index: 0,
        depth: bytes[DEPTH_AT],
    };
    place
        .parent_fingerprint
        .copy_from_slice(&bytes[FINGERPRINT_AT..INDEX_AT]);
    let mut index_bytes = [0; 4];
    index_bytes.copy_from_slice(&bytes[INDEX_AT..CHAIN_CODE_AT]);
    place.child_index = u32::from_be_bytes(index_bytes);
    place
        .chain_code
        .copy_from_slice(&bytes[CHAIN_CODE_AT..KEY_AT]);
    place
}

/// Reads a secret key whose envelope is checked into `key`, which stays as it is when it is refused.
#[inline(never)]
fn read_secret(
    key: &mut Option<ExtendedSecretKey>,
    bytes: &[u8; EXTENDED_KEY_BYTES],
) -> KeyVerdict {
    let mut key_bytes = [0; SECRET_KEY_BYTES];
    key_bytes.copy_from_slice(&bytes[KEY_AT..]);
    let mut secret_key = None;
    let verdict = read_secret_key(&mut secret_key, &key_bytes);
    if let Some(secret_key) = secret_key {
        *key = Some(ExtendedSecretKey {
            secret_key,
            place: Kept::new(PlaceTwice::new(read_place(bytes))),
        });
    }
    verdict
}
