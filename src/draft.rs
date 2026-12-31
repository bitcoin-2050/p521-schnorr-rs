// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Everything that changes from one draft of libp521 to the next: the name of the profile, the tags of
//! the hashes, and the way 66 bytes of a hash become a scalar.
//!
//! This is draft 6: `Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e`,
//! `docs/wiki/specs/packed.md`. To follow another draft, change this file.

use crate::scalar::{SCALAR_BYTES, Scalar};

/// The draft of libp521 this version follows. Two drafts never accept each other's signatures.
pub const DRAFT: u32 = 6;

/// Every hash starts with the profile, so two drafts share no hash.
pub(crate) const PROFILE_ID: &[u8] = b"libp521/v6";
pub(crate) const HASH_ID: &[u8] = b"SHAKE256";

/// The challenge of a signature.
pub(crate) const CHALLENGE_TAG: &[u8] = b"schnorr/challenge";
/// The mask put on the secret key before it is hashed.
pub(crate) const AUXILIARY_TAG: &[u8] = b"schnorr/aux";
/// The nonce.
pub(crate) const NONCE_TAG: &[u8] = b"schnorr/nonce";

/// Bytes of a challenge, read whole as a number: it is always below n.
pub(crate) const CHALLENGE_BYTES: usize = 32;

/// The bits of the first byte of a draw that a scalar keeps: bit 520, and not the seven above.
const DRAW_FIRST_BYTE_MASK: u8 = 0x01;

/// The scalar of a 66-byte draw: the number of its low 521 bits, modulo n. The other bits are cleared in
/// the draw itself: a draw can be a secret, and is not copied.
pub fn scalar_from_draw(draw: &mut [u8; SCALAR_BYTES]) -> Scalar {
    draw[0] &= DRAW_FIRST_BYTE_MASK;
    Scalar::from_bytes_reduced(draw)
}
