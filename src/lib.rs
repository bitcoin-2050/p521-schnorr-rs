// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Schnorr signatures on the curve P-521: public keys of 66 bytes, signatures of 131 bytes.
//!
//! The format is draft 6 of libp521, profile `libp521/v6`
//! (`Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e`, `docs/wiki/specs/packed.md`).
//!
//! P-521 is an elliptic curve. A large quantum computer breaks it: **this is not post-quantum**.
//!
//! 1. [`SecretKey::from_bytes`] reads a secret key and computes its public key;
//! 2. [`SecretKey::sign`] signs, and verifies the result before giving it;
//! 3. [`PublicKey::verify`] checks a signature, and says exactly why it refuses one;
//! 4. `verify_batch` checks many signatures at once (feature `alloc`, on by default).
//!
//! The crate has no dependency, no `unsafe` code, and needs no operating system: the random bytes come
//! from you. Making a key and signing are written so that their time does not depend on the secret.

#![no_std]
#![forbid(unsafe_code)]
// The arithmetic is written with indexes, on arrays whose size is known: that is what the tools that
// translate Rust for a proof can read. An index out of bounds would be a mistake of the crate, never
// the effect of an input, and the lengths that come from outside are checked first.
#![allow(
    clippy::indexing_slicing,
    reason = "every index is bounded by the condition of its loop or by a constant"
)]
#![cfg_attr(
    not(all(feature = "alloc", feature = "hazmat")),
    allow(
        dead_code,
        reason = "some of the arithmetic serves the batches or the tests alone"
    )
)]
#![cfg_attr(
    not(feature = "hazmat"),
    allow(
        unreachable_pub,
        clippy::wrong_self_convention,
        reason = "the arithmetic is public only through the feature `hazmat`, where its `to_*(&self)` \
                  are part of the interface"
    )
)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "adaptor")]
pub mod adaptor;
#[cfg(feature = "alloc")]
mod batch;
mod constant_time;
mod curve;
#[cfg(feature = "derivation")]
pub mod derivation;
mod divsteps;
mod draft;
mod encoding;
mod error;
#[cfg(test)]
mod failing_machine;
mod field;
#[cfg(feature = "frost")]
pub mod frost;
mod generator_multiply;
#[cfg(any(feature = "musig2", feature = "frost"))]
mod joint;
mod keccak;
mod kept;
#[cfg(any(
    feature = "adaptor",
    feature = "derivation",
    feature = "musig2",
    feature = "tweak"
))]
mod key_addition;
mod key_order;
mod limb_layout;
#[cfg(feature = "alloc")]
mod multiscalar;
#[cfg(feature = "musig2")]
pub mod musig2;
mod no_key;
mod point;
#[cfg(any(feature = "musig2", feature = "frost"))]
mod public_sum;
mod scalar;
mod sign;
mod tables;
mod transcript;
#[cfg(feature = "tweak")]
pub mod tweak;
mod verify;
mod verify_multiply;
mod whole_key;
mod wipe;
mod wnaf;

#[cfg(feature = "alloc")]
pub use batch::{BatchItem, WEIGHT_BYTES, WeightSourceError, verify_batch};
pub use draft::DRAFT;
pub use encoding::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "alloc")]
pub use error::BatchError;
pub use error::{PublicKeyError, SecretKeyError, SignError, VerificationError};
pub use no_key::ComputationFault;
pub use sign::{AUXILIARY_BYTES, SECRET_KEY_BYTES, SecretKey};
pub use verify::PublicKey;
pub use wipe::wipe;

/// The arithmetic behind the signatures, for the tests, the measurements and the fuzz targets.
///
/// Not for programs: it changes without notice, and some of it takes a time that depends on its
/// inputs.
#[cfg(feature = "hazmat")]
pub mod hazmat {
    #[cfg(feature = "alloc")]
    pub use crate::batch::{
        PreparedSignature, SMALLEST_BATCH_FOR_THE_EQUATION, batch_equation_holds, draw_weights,
        prepare_batch,
    };
    pub use crate::constant_time::Mask;
    pub use crate::curve::ORDER_BYTES;
    pub use crate::divsteps::{SECRET_INVERSION_STEPS, invert_secret};
    pub use crate::draft::scalar_from_draw;
    pub use crate::encoding::{
        PointError, SignatureParts, decode_coordinate, decode_point, encode_point,
    };
    pub use crate::field::{FIELD_BYTES, FieldElement};
    pub use crate::generator_multiply::multiply_generator_secret;
    pub use crate::keccak::{SHAKE256_RATE_BYTES, Shake256};
    pub use crate::limb_layout::{LIMB_COUNT, NUMBER_BYTES};
    #[cfg(feature = "alloc")]
    pub use crate::multiscalar::{
        Term, best_window, join_equal_points, multi_scalar_sum, sum_joined_terms,
    };
    pub use crate::point::{AffinePoint, JacobianPoint};
    #[cfg(any(feature = "musig2", feature = "frost"))]
    pub use crate::public_sum::PublicSum;
    pub use crate::scalar::{SCALAR_BYTES, Scalar, WIDE_INPUT_MAX_BYTES};
    pub use crate::sign::{check_own_signature, sign_parts};
    pub use crate::tables::{
        CHUNK_BITS, CHUNK_COUNT, FULL_CHUNK_ENTRIES, SIGNING_ENTRIES, SIGNING_WINDOW_BITS,
        SIGNING_WINDOW_COUNT, TOP_CHUNK_ENTRIES,
    };
    pub use crate::transcript::{hash_fields, hash_fields_of_profile};
    pub use crate::verify::challenge;
    pub use crate::verify_multiply::generator_minus_point;
    pub use crate::wipe::clean_registers;
    pub use crate::wnaf::{LARGEST_WINDOW, PublicNumber, SMALLEST_WINDOW};
}

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(all(doctest, feature = "alloc"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
