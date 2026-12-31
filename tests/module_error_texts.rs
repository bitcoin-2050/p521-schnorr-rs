// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the errors of the modules say, `adaptor`, `derivation`, `frost` and `musig2`: what went wrong, with
//! the place of the member it comes from, and the error it was made of.

use std::error::Error;

use bitcoin2050_p521_schnorr::adaptor::{CompletionError, ExtractionError, PreSignatureError};
use bitcoin2050_p521_schnorr::derivation::{DerivationError, ExtendedKeyError};
use bitcoin2050_p521_schnorr::frost::{
    self, AcceptError, CreationError, DealError, FinishError, PossessionError, PublicNonceError,
    TermsError, ThresholdError,
};
use bitcoin2050_p521_schnorr::musig2::{self, GroupError};
use bitcoin2050_p521_schnorr::tweak::TweakError;
use bitcoin2050_p521_schnorr::{
    ComputationFault, PublicKeyError, SecretKeyError, SignError, VerificationError,
};

const NOT_VERIFIED: &str = "the signature just made does not verify";
const NOT_A_SIGNATURE: &str = "this is not a signature of this message by this key";
const NOT_A_THRESHOLD: ThresholdError = ThresholdError { threshold: 1 };
const NOT_A_THRESHOLD_TEXT: &str = "a threshold is from 2 to 65535, not 1";
const BAD_POINT: PublicNonceError = PublicNonceError::NotOnCurve;
const BAD_POINT_TEXT: &str = "a point is not on the curve";

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, text) in cases {
        assert_eq!(error.to_string(), *text);
        assert!(error.source().is_none(), "{text}");
    }
}

/// Errors made of another one, which they give back.
fn assert_texts_and_sources(cases: &[(&dyn Error, &str, &str)]) {
    for (error, text, source_text) in cases {
        assert_eq!(error.to_string(), *text);
        let source = error.source().map(ToString::to_string);
        assert_eq!(source.as_deref(), Some(*source_text), "{text}");
    }
}

#[test]
fn derived_a_pre_signature_refused_says_why() {
    assert_texts(&[
        (
            &PreSignatureError::WrongLength { length: 131 },
            "a pre-signature has 132 bytes, not 131",
        ),
        (
            &PreSignatureError::ReservedBitsSet { first_byte: 0x04 },
            "a reserved bit is set in the first byte of the pre-signature, 0x04",
        ),
        (
            &PreSignatureError::CoordinateNotBelowPrime,
            "the point of the pre-signature is not below the prime of the field",
        ),
        (
            &PreSignatureError::ResponseNotBelowOrder,
            "the number of the pre-signature is not below the order of the curve",
        ),
        (
            &PreSignatureError::NotOnCurve,
            "the point of the pre-signature is not on the curve",
        ),
        (
            &PreSignatureError::WithoutANonce,
            "the point of the pre-signature is the adaptor point itself",
        ),
        (
            &PreSignatureError::EquationFails,
            "the pre-signature does not match",
        ),
        (&CompletionError::SelfVerificationFailed, NOT_VERIFIED),
        (
            &ExtractionError::OfAnotherSignature,
            "the signature does not come from this pre-signature",
        ),
        (
            &ExtractionError::SecretNotFound,
            "the signature does not hold the secret of the adaptor point",
        ),
    ]);
    let not_matching = PreSignatureError::EquationFails;
    let not_a_signature = VerificationError::EquationFails;
    assert_texts_and_sources(&[
        (
            &CompletionError::PreSignature(not_matching),
            "the pre-signature does not match",
            "the pre-signature does not match",
        ),
        (
            &ExtractionError::Signature(not_a_signature),
            NOT_A_SIGNATURE,
            NOT_A_SIGNATURE,
        ),
    ]);
}

/// A processor or a memory that failed is told with the same words by every function: no key and no member is accused.
#[test]
fn derived_a_computation_that_failed_is_told_with_the_same_words_everywhere() {
    let errors: [&dyn Error; 15] = [
        &ComputationFault,
        &SecretKeyError::ComputationFault,
        &SignError::ComputationFault,
        &TweakError::ComputationFault,
        &DerivationError::ComputationFault,
        &ExtractionError::ComputationFault,
        &GroupError::ComputationFault,
        &musig2::NonceError::ComputationFault,
        &musig2::SessionError::ComputationFault,
        &musig2::CombineError::ComputationFault,
        &DealError::ComputationFault,
        &AcceptError::ComputationFault,
        &frost::NonceError::ComputationFault,
        &frost::SessionError::ComputationFault,
        &frost::CombineError::ComputationFault,
    ];
    let words = "a point came out wrong or a key changed: the processor or the memory failed";
    for error in errors {
        assert_eq!(error.to_string(), words);
        assert!(error.source().is_none());
    }
}

#[test]
fn derived_a_key_that_is_not_derived_says_where_in_the_path() {
    assert_texts(&[
        (
            &DerivationError::SeedWrongLength { length: 31 },
            "a seed has from 32 to 64 bytes, not 31",
        ),
        (
            &DerivationError::HardenedFromAPublicKey { position: 2 },
            "index 2 of the path is hardened, and a public key has no hardened child",
        ),
        (
            &DerivationError::TooDeep { position: 2 },
            "index 2 of the path goes below the 255 levels of a tree",
        ),
        (
            &DerivationError::KeyIsZero { position: 2 },
            "the key at index 2 of the path came out as zero",
        ),
    ]);
}

#[test]
fn derived_an_extended_key_refused_says_why() {
    assert_texts(&[
        (
            &ExtendedKeyError::WrongLength { length: 145 },
            "an extended key has 146 bytes, not 145",
        ),
        (
            &ExtendedKeyError::UnknownFormat,
            "the extended key is of another curve, version or profile",
        ),
        (
            &ExtendedKeyError::WrongKind { kind: 2 },
            "the extended key is of kind 2: 0 is a secret key and 1 a public one",
        ),
        (
            &ExtendedKeyError::RootWithAParent,
            "the extended key is a root, and names a parent or an index",
        ),
        (
            &ExtendedKeyError::SecretKey(SecretKeyError::Zero),
            "in the extended key, the secret key is zero",
        ),
        (
            &ExtendedKeyError::PublicKey(PublicKeyError::NotOnCurve),
            "in the extended key, the public key is not a point of the curve",
        ),
    ]);
}

#[test]
fn derived_a_public_nonce_refused_names_its_signer() {
    assert_texts(&[
        (
            &PublicNonceError::ReservedBitsSet { first_byte: 0x04 },
            "a reserved bit is set in the first byte of a point, 0x04",
        ),
        (
            &PublicNonceError::CoordinateNotBelowPrime,
            "a point is not below the prime of the field",
        ),
        (&BAD_POINT, BAD_POINT_TEXT),
    ]);
    let (index, error) = (3, BAD_POINT);
    assert_texts_and_sources(&[
        (
            &frost::SessionError::BadPublicNonce { index, error },
            "the public nonce of signer 3, counted from 0: a point is not on the curve",
            BAD_POINT_TEXT,
        ),
        (
            &musig2::SessionError::BadPublicNonce { index, error },
            "the public nonce of member 3, counted from 0: a point is not on the curve",
            BAD_POINT_TEXT,
        ),
    ]);
}

#[test]
fn derived_a_group_or_a_session_of_musig2_refused_says_why() {
    assert_texts(&[
        (&GroupError::TooFewMembers, "a group has at least two keys"),
        (
            &GroupError::DuplicateKey { index: 3 },
            "key 3 is in the group twice",
        ),
        (
            &GroupError::KeysCancel,
            "the keys of the group cancel each other",
        ),
        (
            &GroupError::TweakNotBelowOrder,
            "the number added is not below the order of the curve",
        ),
        (
            &GroupError::TweakCancelsTheKey,
            "the number added cancels the joint key",
        ),
        (
            &musig2::NonceError::FreshBytesAreZero,
            "the random bytes of the nonce are all zero",
        ),
        (
            &musig2::NonceError::NotAMember,
            "the key of the signer is not in the group",
        ),
        (
            &musig2::NonceError::NonceIsZero,
            "the nonce came out as zero",
        ),
        (
            &musig2::SessionError::WrongCount { count: 1 },
            "1 public nonces, not one for each member",
        ),
        (
            &musig2::SessionError::DuplicatePublicNonce { index: 3 },
            "the public nonce of member 3, counted from 0, comes twice",
        ),
        (
            &musig2::SessionError::NoncesCancel,
            "the public nonces cancel each other",
        ),
    ]);
}

#[test]
fn derived_a_share_of_musig2_refused_says_why() {
    assert_texts(&[
        (
            &musig2::ShareError::NonceAlreadyUsed,
            "the nonce was used already",
        ),
        (
            &musig2::ShareError::NonceOfAnotherKey,
            "the nonce was made with another key",
        ),
        (
            &musig2::ShareError::NotAMember,
            "the key of the signer is not in the group",
        ),
        (
            &musig2::ShareError::NonceOfAnotherGroup,
            "the nonce was made for another group",
        ),
        (
            &musig2::ShareError::NonceOfAnotherMessage,
            "the nonce was made for another message",
        ),
        (
            &musig2::ShareError::NonceNotInTheSession,
            "the session has another public nonce for this signer",
        ),
        (
            &musig2::ShareError::SelfVerificationFailed,
            "the share just made is not good",
        ),
        (
            &musig2::CombineError::WrongCount { count: 1 },
            "1 shares, not one for each member",
        ),
        (
            &musig2::CombineError::NoSuchMember { index: 3 },
            "the group has no member 3, counted from 0",
        ),
        (
            &musig2::CombineError::ShareNotBelowOrder { index: 3 },
            "the share of member 3, counted from 0, is not below the order of the curve",
        ),
        (
            &musig2::CombineError::ShareInvalid { index: 3 },
            "the share of member 3, counted from 0, is not good",
        ),
        (&musig2::CombineError::SelfVerificationFailed, NOT_VERIFIED),
    ]);
}

#[test]
fn derived_a_share_dealt_by_frost_and_refused_says_why() {
    assert_texts(&[
        (&NOT_A_THRESHOLD, NOT_A_THRESHOLD_TEXT),
        (&DealError::ShareIsZero, "the share of this member is zero"),
        (
            &AcceptError::NotBelowOrder,
            "the secret share is not below the order of the curve",
        ),
        (
            &AcceptError::DoesNotMatch,
            "the secret share does not match the commitment",
        ),
        (
            &AcceptError::ShareIsZero,
            "the commitment gives this member a share of zero",
        ),
    ]);
    assert_texts_and_sources(&[(
        &DealError::Threshold(NOT_A_THRESHOLD),
        NOT_A_THRESHOLD_TEXT,
        NOT_A_THRESHOLD_TEXT,
    )]);
}

#[test]
fn derived_a_session_of_frost_refused_says_why() {
    assert_texts(&[
        (
            &frost::NonceError::FreshBytesAreBad,
            "the bytes given as random are not",
        ),
        (
            &frost::NonceError::NonceIsZero,
            "the nonce came out as zero",
        ),
        (
            &frost::SessionError::NotEnoughSigners { count: 1 },
            "too few signers for the threshold: 1",
        ),
        (
            &frost::SessionError::OutOfOrder { index: 3 },
            "the identifier of signer 3, counted from 0, is not above the one before",
        ),
        (
            &frost::SessionError::NoncesCancel,
            "the public nonces cancel each other",
        ),
        (
            &frost::ShareError::NonceAlreadyUsed,
            "the nonce was used already",
        ),
        (
            &frost::ShareError::NonceOfAnotherShare,
            "the nonce was made with another share",
        ),
        (
            &frost::ShareError::ShareOfAnotherGroup,
            "the share belongs to another group",
        ),
        (
            &frost::ShareError::NotASigner,
            "the member is not in the list of the signers",
        ),
        (
            &frost::ShareError::NonceNotInTheSession,
            "the session has another public nonce for this signer",
        ),
        (
            &frost::ShareError::SelfVerificationFailed,
            "the share just made is not good",
        ),
    ]);
}

#[test]
fn derived_shares_of_frost_that_make_no_signature_say_why() {
    assert_texts(&[
        (
            &frost::CombineError::WrongCount { count: 1 },
            "1 shares, not one for each signer",
        ),
        (
            &frost::CombineError::NoSuchSigner { index: 3 },
            "the list has no signer 3, counted from 0",
        ),
        (
            &frost::CombineError::ShareNotBelowOrder { index: 3 },
            "the share of signer 3, counted from 0, is not below the order of the curve",
        ),
        (
            &frost::CombineError::ShareInvalid { index: 3 },
            "the share of signer 3, counted from 0, is not good",
        ),
        (&frost::CombineError::SelfVerificationFailed, NOT_VERIFIED),
    ]);
}

#[test]
fn derived_a_key_that_is_not_created_says_why() {
    assert_texts(&[
        (
            &TermsError::MemberCount { count: 1 },
            "1 members, fewer than the threshold or more than 65535",
        ),
        (
            &PossessionError::NoSuchMember,
            "the creation has no such member",
        ),
        (
            &PossessionError::WrongKeyCount { count: 1 },
            "1 keys, not as many as the threshold",
        ),
        (
            &CreationError::WrongCount { count: 1 },
            "1 contributions, not one for each member",
        ),
        (
            &CreationError::WrongGroupCommitmentLength { length: 1 },
            "room for 1 points of the group, not as many as the threshold",
        ),
        (
            &CreationError::WrongCommitmentLength { index: 3 },
            "the commitment of member 4 is not as long as the threshold",
        ),
        (
            &CreationError::ContributionsCancel { index: 3 },
            "the points 3 of the members cancel each other",
        ),
    ]);
}

#[test]
fn derived_a_member_left_without_a_share_is_told_why() {
    assert_texts(&[
        (
            &FinishError::NoSuchMember,
            "the creation has no such member",
        ),
        (
            &FinishError::WrongCount { count: 1 },
            "1 shares or transcripts, not one for each member",
        ),
        (
            &FinishError::TranscriptsDiffer { index: 3 },
            "member 4 did not see the same contributions",
        ),
        (
            &FinishError::DealtShareDoesNotMatch { index: 3 },
            "the share that member 4 dealt does not match its contribution",
        ),
    ]);
}

#[test]
fn derived_an_error_of_a_creation_gives_back_its_cause() {
    let terms = TermsError::Threshold(NOT_A_THRESHOLD);
    let (index, error) = (3, VerificationError::EquationFails);
    let refused_share = "the secret share does not match the commitment";
    assert_texts_and_sources(&[
        (&terms, NOT_A_THRESHOLD_TEXT, NOT_A_THRESHOLD_TEXT),
        (
            &PossessionError::Terms(terms),
            NOT_A_THRESHOLD_TEXT,
            NOT_A_THRESHOLD_TEXT,
        ),
        (
            &PossessionError::Sign(SignError::NonceIsZero),
            "the nonce is zero",
            "the nonce is zero",
        ),
        (
            &CreationError::Terms(terms),
            NOT_A_THRESHOLD_TEXT,
            NOT_A_THRESHOLD_TEXT,
        ),
        (
            &CreationError::PossessionNotProved { index, error },
            &format!("the proof of member 4: {NOT_A_SIGNATURE}"),
            NOT_A_SIGNATURE,
        ),
        (
            &FinishError::Share(AcceptError::DoesNotMatch),
            refused_share,
            refused_share,
        ),
    ]);
}
