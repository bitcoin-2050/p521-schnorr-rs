// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Verification of many signatures at once. Source: libp521, `docs/wiki/specs/packed.md`, "Schnorr and
//! batch verification":
//!
//! ```text
//! (sum of a_i s_i) G = sum of a_i R_i + sum of (a_i e_i) P_i
//! ```
//!
//! with `a_1 = 1`, and every other weight `a_i` drawn from 66 fresh bytes, the seven high bits cleared,
//! and refused when it is zero or not below n. Every challenge is computed before the first draw.
//!
//! When the equation does not hold, each signature is verified alone. So a batch passes only if its
//! equation holds, and is refused only for a signature that is bad on its own.

use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::error::{BatchError, VerificationError};
use crate::multiscalar::{Term, multi_scalar_sum};
use crate::point::AffinePoint;
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::verify::{PublicKey, challenge, decode_parts, read_wire};
use crate::verify_multiply::generator_minus_point;
use crate::wnaf::PublicNumber;

/// Bytes of one random draw.
pub const WEIGHT_BYTES: usize = SCALAR_BYTES;
/// The smallest batch whose equation costs less than its signatures one by one, by measurement.
pub const SMALLEST_BATCH_FOR_THE_EQUATION: usize = 64;

/// One signature of a batch.
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'data> {
    /// The key it is checked with.
    pub public_key: &'data PublicKey,
    /// The message.
    pub message: &'data [u8],
    /// The 131 bytes.
    pub signature: &'data [u8],
}

/// Your source of random bytes could give none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightSourceError;

impl Display for WeightSourceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("the source of random bytes gave none")
    }
}

impl Error for WeightSourceError {}

/// A signature ready for the equation.
pub struct PreparedSignature {
    nonce_point: AffinePoint,
    key_point: AffinePoint,
    response: Scalar,
    challenge: Scalar,
}

/// Checks many signatures at once, faster than one by one from 64 signatures on. Below that they are
/// checked one by one, and no random byte is drawn.
///
/// It takes 1.2 KB of memory for each signature. A long list goes in parts of a few thousand, `items.chunks(16_384)` for
/// instance: 20 MB then, and nearly the same speed.
///
/// `draw_weight` fills 66 bytes that must be impossible to guess for whoever made the signatures: with
/// bytes known in advance, false signatures can be built that pass together.
///
/// # Errors
///
/// [`BatchError::Empty`] for no signature at all: nothing was checked, and a caller whose list was lost on the way
/// must not take it for a success.
///
/// A batch that does not pass is checked again one by one, so a refusal always names a signature that is
/// bad on its own. Signatures that are not even well formed are looked for first: the one named is not
/// always the first bad one.
pub fn verify_batch(
    items: &[BatchItem<'_>],
    draw_weight: impl FnMut(&mut [u8; WEIGHT_BYTES]) -> Result<(), WeightSourceError>,
) -> Result<(), BatchError> {
    if items.is_empty() {
        return Err(BatchError::Empty);
    }
    if items.len() < SMALLEST_BATCH_FOR_THE_EQUATION {
        return verify_one_by_one(items);
    }
    let prepared = prepare_batch(items)?;
    let weights = draw_weights(items.len(), draw_weight)?;
    if batch_equation_holds(&prepared, &weights) {
        Ok(())
    } else {
        verify_one_by_one(items)
    }
}

/// Verifies each signature alone, up to the first bad one.
fn verify_one_by_one(items: &[BatchItem<'_>]) -> Result<(), BatchError> {
    for (index, item) in items.iter().enumerate() {
        item.public_key
            .verify(item.message, item.signature)
            .map_err(|error| BatchError::InvalidSignature { index, error })?;
    }
    Ok(())
}

/// Reads one signature, and computes its challenge.
fn prepare_signature(item: &BatchItem<'_>) -> Result<PreparedSignature, VerificationError> {
    let parts = read_wire(item.signature)?;
    let decoded = decode_parts(&parts)?;
    let challenge_bytes = challenge(&parts.nonce_point, &item.public_key.encoding, item.message);
    Ok(PreparedSignature {
        nonce_point: decoded.nonce_point,
        key_point: item.public_key.point,
        response: decoded.response,
        challenge: Scalar::from_bytes_reduced(&challenge_bytes),
    })
}

/// Prepares every signature, before any weight is drawn.
///
/// # Errors
///
/// The first signature that is not well formed.
pub fn prepare_batch(items: &[BatchItem<'_>]) -> Result<Vec<PreparedSignature>, BatchError> {
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            prepare_signature(item).map_err(|error| BatchError::InvalidSignature { index, error })
        })
        .collect()
}

/// `a_1 = 1`, then one draw for each other signature.
///
/// # Errors
///
/// A source that fails, or that gives a number out of range.
pub fn draw_weights(
    count: usize,
    mut draw_weight: impl FnMut(&mut [u8; WEIGHT_BYTES]) -> Result<(), WeightSourceError>,
) -> Result<Vec<Scalar>, BatchError> {
    let mut weights = Vec::with_capacity(count);
    weights.push(Scalar::ONE);
    for index in 1..count {
        let mut draw = [0; WEIGHT_BYTES];
        draw_weight(&mut draw)
            .map_err(|WeightSourceError| BatchError::WeightSourceFailed { index })?;
        draw[0] &= 1;
        match Scalar::from_bytes(&draw) {
            Some(weight) if !weight.is_zero() => weights.push(weight),
            _ => return Err(BatchError::WeightOutOfRange { index }),
        }
    }
    Ok(weights)
}

/// Whether the equation of the batch holds. Two sides at infinity count as a failure: the caller then
/// looks at each signature.
#[must_use]
pub fn batch_equation_holds(prepared: &[PreparedSignature], weights: &[Scalar]) -> bool {
    let mut generator_scalar = Scalar::ZERO;
    let mut terms = Vec::with_capacity(2 * prepared.len());
    for (signature, weight) in prepared.iter().zip(weights) {
        generator_scalar = generator_scalar.add(&weight.mul(&signature.response));
        terms.push(Term::new(weight.clone(), &signature.nonce_point));
        terms.push(Term::new(
            weight.mul(&signature.challenge),
            &signature.key_point,
        ));
    }
    let left_side = generator_minus_point(
        &PublicNumber::from_bytes(&generator_scalar.to_bytes()),
        &PublicNumber::ZERO,
        &AffinePoint::GENERATOR,
    );
    left_side.equals(&multi_scalar_sum(terms))
}
