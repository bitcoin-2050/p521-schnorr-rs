// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of a key created together by the members of `threshold_signatures`. The commitments of all the
//! members are one field, and so are their proofs, the shares they dealt and their transcripts.
//!
//! ```text
//! p521-frost-prove <context> <threshold> <member count> <identifier> <own keys> <auxiliary>    ok <proof>
//! p521-frost-create <context> <threshold> <member count> <commitments> <proofs>
//!                                                                    ok <transcript> <hash of the group>
//! p521-frost-finish <context> <threshold> <member count> <commitments> <proofs> <identifier> <dealt shares>
//!     <transcripts>                                                  ok <public share>
//! ```

use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::PublicKey;
use bitcoin2050_p521_schnorr::frost::{
    Contribution, Creation, CreationError, CreationTerms, FinishError, PossessionError, TermsError,
};

use crate::threshold_signatures::{
    accept_refusal, read_commitment, read_identifier, read_secret_keys, share_is_zero,
    threshold_refusal,
};
use crate::{Answer, Refusal, array, bad_request, hex, read_list, sign_text, verification_text};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-frost-prove", [context, threshold, count, identifier, keys, auxiliary]) => {
            let terms = read_terms(context, threshold, count)?;
            prove(&terms, identifier, keys, auxiliary)
        }
        ("p521-frost-create", [context, threshold, count, commitments, proofs]) => {
            let terms = read_terms(context, threshold, count)?;
            create(&terms, commitments, proofs, |creation| {
                let group_hash = creation.group().hash();
                Ok([creation.transcript(), group_hash]
                    .map(|hash| hex(&hash))
                    .join(" "))
            })
        }
        ("p521-frost-finish", [context, threshold, count, commitments, proofs, own @ ..]) => {
            let terms = read_terms(context, threshold, count)?;
            create(&terms, commitments, proofs, |creation| {
                finish(creation, own)
            })
        }
        _ => Err(bad_request("argument-count")),
    }
}

fn read_terms(
    context: &str,
    threshold: &str,
    member_count: &str,
) -> Result<CreationTerms, Refusal> {
    let number = |field: &str| field.parse().map_err(|_| bad_request("decimal-field"));
    Ok(CreationTerms {
        context: array(context)?,
        threshold: number(threshold)?,
        member_count: number(member_count)?,
    })
}

fn prove(terms: &CreationTerms, identifier: &str, keys: &str, auxiliary: &str) -> Answer {
    let secrets: Vec<[u8; 66]> = read_list(keys)?;
    let own_keys = read_secret_keys(&secrets)?;
    let auxiliary = array(auxiliary)?;
    // The terms are refused before the identifier, as in C, where an identifier can be zero.
    let first = NonZeroU16::MIN;
    if let Err(PossessionError::Terms(error)) = terms.prove_possession(first, &own_keys, &auxiliary)
    {
        return Err(terms_refusal(error));
    }
    let proof = terms
        .prove_possession(read_identifier(identifier)?, &own_keys, &auxiliary)
        .map_err(|error| match error {
            PossessionError::Terms(error) => terms_refusal(error),
            PossessionError::NoSuchMember => no_such_member(),
            PossessionError::WrongKeyCount { .. } => bad_request("key-count"),
            PossessionError::Sign(error) => Refusal(sign_text(error)),
        })?;
    Ok(hex(&proof))
}

/// Starts a creation and does something with it.
fn create(
    terms: &CreationTerms,
    commitments: &str,
    proofs: &str,
    work: impl FnOnce(&Creation<'_>) -> Answer,
) -> Answer {
    let points = read_commitment(commitments)?;
    let proofs: Vec<[u8; 131]> = read_list(proofs)?;
    let threshold = terms.threshold.max(1);
    let contributions: Vec<Contribution<'_>> = points
        .chunks(threshold)
        .zip(&proofs)
        .map(|(commitment, proof)| Contribution {
            commitment,
            possession_proof: *proof,
        })
        .collect();
    let mut group_commitment: Vec<PublicKey> = points.iter().copied().take(threshold).collect();
    let creation = Creation::start(terms, &contributions, &mut group_commitment)
        .map_err(|error| creation_refusal(&error))?;
    work(&creation)
}

fn finish(creation: &Creation<'_>, operands: &[&str]) -> Answer {
    let [identifier, dealt_shares, transcripts] = operands else {
        return Err(bad_request("argument-count"));
    };
    let identifier = read_identifier(identifier)?;
    let dealt_shares: Vec<[u8; 66]> = read_list(dealt_shares)?;
    let transcripts: Vec<[u8; 64]> = read_list(transcripts)?;
    let mut place = None;
    creation
        .finish_into(&mut place, identifier, &dealt_shares, &transcripts)
        .map_err(|error| match error {
            FinishError::NoSuchMember => no_such_member(),
            FinishError::WrongCount { .. } => bad_request("share-count"),
            FinishError::TranscriptsDiffer { index } => {
                Refusal(format!("frost-transcripts-differ index={index}"))
            }
            FinishError::DealtShareDoesNotMatch { index } => {
                Refusal(format!("frost-dealt-share-does-not-match index={index}"))
            }
            FinishError::Share(error) => accept_refusal(error),
        })?;
    let public_share = creation.group().public_share(identifier);
    Ok(hex(&public_share.ok_or_else(share_is_zero)?.to_bytes()))
}

fn no_such_member() -> Refusal {
    Refusal("frost-no-such-member".to_owned())
}

fn terms_refusal(error: TermsError) -> Refusal {
    match error {
        TermsError::Threshold(error) => threshold_refusal(error),
        TermsError::MemberCount { count } => {
            Refusal(format!("frost-bad-member-count index={count}"))
        }
    }
}

fn creation_refusal(error: &CreationError) -> Refusal {
    match error {
        CreationError::Terms(error) => terms_refusal(*error),
        CreationError::PossessionNotProved { index, error } => Refusal(format!(
            "frost-possession-not-proved index={index} cause={}",
            verification_text(error, "cause_")
        )),
        CreationError::ContributionsCancel { index } => {
            Refusal(format!("frost-contributions-cancel index={index}"))
        }
        CreationError::WrongCount { .. }
        | CreationError::WrongGroupCommitmentLength { .. }
        | CreationError::WrongCommitmentLength { .. } => bad_request("contribution-count"),
    }
}
