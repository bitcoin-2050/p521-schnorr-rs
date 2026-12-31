// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The key that the members create together, without a dealer (Pedersen, 1991; Komlo and Goldberg, 2020).
//!
//! Every member proves that it has the key it brings: without that, the last one to speak could choose a
//! key that takes the others away. And nobody uses the key before all have seen the same contributions:
//! without that, a member could give different ones to different members, who would hold shares of different
//! keys.

use core::num::NonZeroU16;

use crate::encoding::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use crate::error::SignError;
use crate::keccak::Shake256;
use crate::point::JacobianPoint;
use crate::scalar::Scalar;
use crate::sign::{AUXILIARY_BYTES, SecretKey};
use crate::transcript::{absorb_length, start_hash};
use crate::verify::PublicKey;
use crate::wipe::{clean_stack, wipe};

use super::PROFILE_ID;
use super::error::{AcceptError, CreationError, FinishError, PossessionError, TermsError};
use super::group::{Group, KeyShare, SECRET_SHARE_BYTES, check_threshold};

/// Bytes that make a creation different from all others.
pub const CONTEXT_BYTES: usize = 32;
/// Bytes of the proof that a member has its key: a signature.
pub const POSSESSION_PROOF_BYTES: usize = SIGNATURE_BYTES;
/// Bytes of the hash of all the contributions.
pub const TRANSCRIPT_BYTES: usize = 64;

const POSSESSION_TAG: &[u8] = b"possession";
const TRANSCRIPT_TAG: &[u8] = b"transcript";
const NUMBER_BYTES: usize = 2;
/// The context, the threshold and the number of members.
const TERMS_BYTES: usize = CONTEXT_BYTES + 2 * NUMBER_BYTES;
/// The message that a proof of possession signs.
const POSSESSION_MESSAGE_BYTES: usize = 64;

/// What a creation is about, the same for all the members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreationTerms {
    /// 32 bytes that no other creation has: random ones that all the members agreed on.
    pub context: [u8; CONTEXT_BYTES],
    /// How many members must sign, at least.
    pub threshold: usize,
    /// How many members there are. Their identifiers are 1, 2, 3 and so on.
    pub member_count: usize,
}

/// What a member publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contribution<'commitment> {
    /// The public keys of its secret keys, as many as the threshold, in their order.
    pub commitment: &'commitment [PublicKey],
    /// The proof that it has the first one.
    pub possession_proof: [u8; POSSESSION_PROOF_BYTES],
}

/// A number of at most 65535, in 2 bytes: the terms are checked before they are hashed.
#[allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    reason = "the thresholds and the numbers of members above 65535 are refused before"
)]
fn number_bytes(number: usize) -> [u8; NUMBER_BYTES] {
    (number as u16).to_be_bytes()
}

impl CreationTerms {
    fn check(&self) -> Result<(), TermsError> {
        check_threshold(self.threshold).map_err(TermsError::Threshold)?;
        if self.member_count < self.threshold || self.member_count > usize::from(u16::MAX) {
            return Err(TermsError::MemberCount {
                count: self.member_count,
            });
        }
        Ok(())
    }

    fn has_member(&self, identifier: NonZeroU16) -> bool {
        usize::from(identifier.get()) <= self.member_count
    }

    fn absorb(&self, sponge: &mut Shake256) {
        sponge.absorb(&self.context);
        sponge.absorb(&number_bytes(self.threshold));
        sponge.absorb(&number_bytes(self.member_count));
    }

    /// Proves that a member has the first of its keys, for these terms and this member only.
    ///
    /// `own_keys` holds as many secret keys as the threshold, all drawn at random for this creation; their
    /// public keys, in the same order, are the commitment of the member. `auxiliary` is 32 fresh random
    /// bytes, as in [`SecretKey::sign`].
    ///
    /// # Errors
    ///
    /// Bad terms, a member they do not have, or another number of keys.
    pub fn prove_possession(
        &self,
        identifier: NonZeroU16,
        own_keys: &[SecretKey],
        auxiliary: &[u8; AUXILIARY_BYTES],
    ) -> Result<[u8; POSSESSION_PROOF_BYTES], PossessionError> {
        self.check().map_err(PossessionError::Terms)?;
        if !self.has_member(identifier) {
            return Err(PossessionError::NoSuchMember);
        }
        if own_keys.len() != self.threshold {
            return Err(PossessionError::WrongKeyCount {
                count: own_keys.len(),
            });
        }
        if !own_keys.iter().all(|own_key| own_key.public_key.is_whole()) {
            return Err(PossessionError::Sign(SignError::ComputationFault));
        }
        let points = own_keys.iter().map(SecretKey::public_key);
        let message = self.possession_message(usize::from(identifier.get()), points);
        own_keys[0]
            .sign(&message, auxiliary)
            .map_err(PossessionError::Sign)
    }

    /// The message that the proof of a member signs.
    fn possession_message<'points>(
        &self,
        identifier: usize,
        points: impl Iterator<Item = &'points PublicKey>,
    ) -> [u8; POSSESSION_MESSAGE_BYTES] {
        let mut sponge = start_hash(PROFILE_ID, POSSESSION_TAG, POSSESSION_MESSAGE_BYTES);
        let points_bytes = self.threshold * PUBLIC_KEY_BYTES;
        absorb_length(&mut sponge, TERMS_BYTES + NUMBER_BYTES + points_bytes);
        self.absorb(&mut sponge);
        sponge.absorb(&number_bytes(identifier));
        for point in points {
            sponge.absorb(&point.encoding);
        }
        let mut message = [0; POSSESSION_MESSAGE_BYTES];
        sponge.squeeze(&mut message);
        message
    }
}

/// A key in creation, once every contribution is there.
pub struct Creation<'creation> {
    terms: &'creation CreationTerms,
    contributions: &'creation [Contribution<'creation>],
    group: Group<'creation>,
    transcript: [u8; TRANSCRIPT_BYTES],
}

impl<'creation> Creation<'creation> {
    /// Checks the contributions, one for each member in the order of the identifiers, its own included, and
    /// writes the commitment of the group in `group_commitment`: as many public keys as the threshold,
    /// whatever they were before.
    ///
    /// # Errors
    ///
    /// The refusal names the place of the member whose contribution is bad, from 0.
    pub fn start(
        terms: &'creation CreationTerms,
        contributions: &'creation [Contribution<'creation>],
        group_commitment: &'creation mut [PublicKey],
    ) -> Result<Self, CreationError> {
        terms.check().map_err(CreationError::Terms)?;
        if contributions.len() != terms.member_count {
            return Err(CreationError::WrongCount {
                count: contributions.len(),
            });
        }
        if group_commitment.len() != terms.threshold {
            return Err(CreationError::WrongGroupCommitmentLength {
                length: group_commitment.len(),
            });
        }
        for (index, contribution) in contributions.iter().enumerate() {
            check_contribution(terms, index, contribution)?;
        }
        for (index, sum) in group_commitment.iter_mut().enumerate() {
            *sum = sum_commitments(contributions, index)
                .ok_or(CreationError::ContributionsCancel { index })?;
        }
        let group = Group::from_commitment(group_commitment)
            .map_err(|error| CreationError::Terms(TermsError::Threshold(error)))?;
        Ok(Self {
            terms,
            contributions,
            group,
            transcript: hash_transcript(terms, contributions),
        })
    }

    /// The hash of everything that was published. Send it to all the members, by a way that shows who
    /// speaks.
    #[must_use]
    pub fn transcript(&self) -> [u8; TRANSCRIPT_BYTES] {
        self.transcript
    }

    /// The group of the key. Do not use it before every member has said that its creation is finished.
    #[must_use]
    pub fn group(&self) -> &Group<'creation> {
        &self.group
    }

    /// Ends the creation for a member. `dealt_shares` holds the 66 bytes that each member dealt to this one
    /// with [`deal_share`](super::deal_share), and `transcripts` the 64 bytes that each member sent, in the
    /// order of the identifiers, its own included.
    ///
    /// The share goes straight into `place`, which holds nothing after a refusal.
    ///
    /// # Errors
    ///
    /// The refusal names the place of the member whose share does not match its contribution, or who did not
    /// see the same contributions: there is no key then, and all start again.
    pub fn finish_into(
        &self,
        place: &mut Option<KeyShare>,
        identifier: NonZeroU16,
        dealt_shares: &[[u8; SECRET_SHARE_BYTES]],
        transcripts: &[[u8; TRANSCRIPT_BYTES]],
    ) -> Result<(), FinishError> {
        *place = None;
        if !self.terms.has_member(identifier) {
            return Err(FinishError::NoSuchMember);
        }
        for count in [dealt_shares.len(), transcripts.len()] {
            if count != self.terms.member_count {
                return Err(FinishError::WrongCount { count });
            }
        }
        for (index, transcript) in transcripts.iter().enumerate() {
            if *transcript != self.transcript {
                return Err(FinishError::TranscriptsDiffer { index });
            }
        }
        let mut secret_share = [0; SECRET_SHARE_BYTES];
        let mut verdict = self.sum_dealt_shares(&mut secret_share, identifier, dealt_shares);
        clean_stack();
        if verdict.is_ok() {
            let accepted = KeyShare::accept_into(place, &self.group, identifier, &secret_share);
            verdict = accepted.map_err(FinishError::Share);
        }
        wipe(&mut secret_share);
        verdict
    }

    /// `f(i)`, the sum of what all the members dealt to this one, each share checked against its
    /// contribution: `f_j(i) G` is the sum of `i^k C_jk`.
    #[inline(never)]
    fn sum_dealt_shares(
        &self,
        secret_share: &mut [u8; SECRET_SHARE_BYTES],
        identifier: NonZeroU16,
        dealt_shares: &[[u8; SECRET_SHARE_BYTES]],
    ) -> Result<(), FinishError> {
        let mut total = Scalar::ZERO;
        for (index, dealt_share) in dealt_shares.iter().enumerate() {
            let commitment = self.contributions[index].commitment;
            let share = read_dealt_share(commitment, identifier, dealt_share)
                .map_err(|error| dealt_share_refusal(error, index))?;
            total = total.add(&share);
        }
        *secret_share = total.to_bytes();
        Ok(())
    }
}

impl core::fmt::Debug for Creation<'_> {
    /// The terms and the key of the group.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Creation")
            .field("terms", self.terms)
            .field("public_key", self.group.public_key())
            .finish_non_exhaustive()
    }
}

/// A computation that failed accuses nobody.
fn dealt_share_refusal(error: AcceptError, index: usize) -> FinishError {
    match error {
        AcceptError::ComputationFault => FinishError::Share(error),
        _ => FinishError::DealtShareDoesNotMatch { index },
    }
}

/// Reads the share that a member dealt, once it matches its commitment.
fn read_dealt_share(
    commitment: &[PublicKey],
    identifier: NonZeroU16,
    dealt_share: &[u8; SECRET_SHARE_BYTES],
) -> Result<Scalar, AcceptError> {
    let dealer_group = Group::from_commitment(commitment).map_err(|_| AcceptError::DoesNotMatch)?;
    let mut place = None;
    KeyShare::accept_into(&mut place, &dealer_group, identifier, dealt_share)?;
    let accepted = place.as_ref().ok_or(AcceptError::DoesNotMatch)?;
    Ok(accepted.secret_share.secret.clone())
}

/// Checks the commitment of a member and its proof.
fn check_contribution(
    terms: &CreationTerms,
    index: usize,
    contribution: &Contribution<'_>,
) -> Result<(), CreationError> {
    if contribution.commitment.len() != terms.threshold {
        return Err(CreationError::WrongCommitmentLength { index });
    }
    let message = terms.possession_message(index + 1, contribution.commitment.iter());
    contribution.commitment[0]
        .verify(&message, &contribution.possession_proof)
        .map_err(|error| CreationError::PossessionNotProved { index, error })
}

/// `C_k`, the sum of the points of all the members at a place of their commitments.
fn sum_commitments(
    contributions: &[Contribution<'_>],
    coefficient_index: usize,
) -> Option<PublicKey> {
    let mut total = JacobianPoint::INFINITY;
    for contribution in contributions {
        let point = &contribution.commitment[coefficient_index].point;
        total = total.add_checked(&point.to_jacobian());
    }
    Some(PublicKey::from_point(&total.to_affine()?))
}

/// The hash of the terms and of every contribution, as one field.
fn hash_transcript(
    terms: &CreationTerms,
    contributions: &[Contribution<'_>],
) -> [u8; TRANSCRIPT_BYTES] {
    let contribution_bytes = terms.threshold * PUBLIC_KEY_BYTES + POSSESSION_PROOF_BYTES;
    let mut sponge = start_hash(PROFILE_ID, TRANSCRIPT_TAG, TRANSCRIPT_BYTES);
    absorb_length(
        &mut sponge,
        TERMS_BYTES + contributions.len() * contribution_bytes,
    );
    terms.absorb(&mut sponge);
    for contribution in contributions {
        for point in contribution.commitment {
            sponge.absorb(&point.encoding);
        }
        sponge.absorb(&contribution.possession_proof);
    }
    let mut transcript = [0; TRANSCRIPT_BYTES];
    sponge.squeeze(&mut transcript);
    transcript
}
