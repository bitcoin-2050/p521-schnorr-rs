// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The hash of the scheme: SHAKE256 of a list of byte strings, each one preceded by its length.
//!
//! ```text
//! D(L, tag, x1, ..., xN) = SHAKE256(F(profile) || F("SHAKE256") || F(tag) || U64(L) ||
//!                                   F(x1) || ... || F(xN), L bytes)
//! F(x) = U64(length of x) || x,   U64 = 8 bytes, the first one weighing the most
//! ```
//!
//! Source: libp521, `docs/wiki/specs/packed.md`, "Domain separation", and
//! `docs/wiki/specs/expansion.md`. The profile and the tags are in `draft.rs`.

use crate::draft::{HASH_ID, PROFILE_ID};
use crate::keccak::Shake256;

/// Absorbs U64(value).
#[allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "a length in memory fits in 64 bits"
)]
pub(crate) fn absorb_length(sponge: &mut Shake256, value: usize) {
    sponge.absorb(&(value as u64).to_be_bytes());
}

/// Absorbs F(field).
fn absorb_field(sponge: &mut Shake256, field: &[u8]) {
    absorb_length(sponge, field.len());
    sponge.absorb(field);
}

/// D(LENGTH, tag, fields) under the profile of the draft.
#[must_use]
pub fn hash_fields<const LENGTH: usize>(tag: &[u8], fields: &[&[u8]]) -> [u8; LENGTH] {
    hash_fields_of_profile(PROFILE_ID, tag, fields)
}

/// D(LENGTH, tag, first, second, third) under the profile of the draft: what [`hash_fields`] gives for three
/// fields, written without a list of slices, which the tools that translate Rust for a proof cannot read.
pub(crate) fn hash_three_fields<const LENGTH: usize>(
    tag: &[u8],
    first: &[u8],
    second: &[u8],
    third: &[u8],
) -> [u8; LENGTH] {
    let mut sponge = start_hash(PROFILE_ID, tag, LENGTH);
    absorb_field(&mut sponge, first);
    absorb_field(&mut sponge, second);
    absorb_field(&mut sponge, third);
    let mut output = [0; LENGTH];
    sponge.squeeze(&mut output);
    output
}

/// A sponge that absorbed everything that comes before the fields.
pub(crate) fn start_hash(profile: &[u8], tag: &[u8], output_length: usize) -> Shake256 {
    let mut sponge = Shake256::new();
    absorb_field(&mut sponge, profile);
    absorb_field(&mut sponge, HASH_ID);
    absorb_field(&mut sponge, tag);
    absorb_length(&mut sponge, output_length);
    sponge
}

/// The same under a given profile.
#[must_use]
pub fn hash_fields_of_profile<const LENGTH: usize>(
    profile: &[u8],
    tag: &[u8],
    fields: &[&[u8]],
) -> [u8; LENGTH] {
    let mut sponge = start_hash(profile, tag, LENGTH);
    let mut i = 0;
    while i < fields.len() {
        absorb_field(&mut sponge, fields[i]);
        i += 1;
    }
    let mut output = [0; LENGTH];
    sponge.squeeze(&mut output);
    output
}
