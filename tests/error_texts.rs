// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Every error a caller may log says what went wrong and with which values, and is a standard error.

use std::error::Error;

use bitcoin2050_p521_schnorr::hazmat::PointError;
use bitcoin2050_p521_schnorr::{
    BatchError, PublicKeyError, SecretKeyError, SignError, VerificationError, WeightSourceError,
};

/// An error with the sentence that a caller reads.
type ErrorAndText = (Box<dyn Error>, &'static str);

fn errors_of_one_signature() -> Vec<ErrorAndText> {
    vec![
        (
            Box::new(PublicKeyError::WrongLength { length: 65 }),
            "a public key has 66 bytes, not 65",
        ),
        (
            Box::new(PublicKeyError::ReservedBitsSet { first_byte: 0x02 }),
            "a reserved bit is set in the first byte of the public key, 0x02",
        ),
        (
            Box::new(PublicKeyError::CoordinateNotBelowPrime),
            "the public key is not below the prime of the field",
        ),
        (
            Box::new(PublicKeyError::NotOnCurve),
            "the public key is not a point of the curve",
        ),
        (
            Box::new(SecretKeyError::WrongLength { length: 65 }),
            "a secret key has 66 bytes, not 65",
        ),
        (
            Box::new(SecretKeyError::NotBelowOrder),
            "the secret key is not below the order of the curve",
        ),
        (Box::new(SecretKeyError::Zero), "the secret key is zero"),
        (
            Box::new(SignError::SelfVerificationFailed),
            "the signature just made does not verify",
        ),
        (Box::new(SignError::NonceIsZero), "the nonce is zero"),
        (
            Box::new(VerificationError::EquationFails),
            "this is not a signature of this message by this key",
        ),
        (
            Box::new(PointError::ReservedBitsSet),
            "a reserved bit is set in the first byte of the point",
        ),
        (
            Box::new(PointError::CoordinateNotBelowPrime),
            "the point is not below the prime of the field",
        ),
        (
            Box::new(PointError::NotOnCurve),
            "no point of the curve has this x coordinate",
        ),
    ]
}

fn errors_of_a_batch() -> Vec<ErrorAndText> {
    vec![
        (Box::new(BatchError::Empty), "the batch has no signature"),
        (
            Box::new(BatchError::WeightSourceFailed { index: 3 }),
            "no random bytes for signature 3 of the batch",
        ),
        (
            Box::new(BatchError::WeightOutOfRange { index: 3 }),
            "the random bytes for signature 3 of the batch are zero or too large",
        ),
        (
            Box::new(WeightSourceError),
            "the source of random bytes gave none",
        ),
    ]
}

#[test]
fn derived_every_error_says_what_went_wrong_with_its_values() {
    let of_a_batch = errors_of_a_batch();
    for (error, text) in errors_of_one_signature().into_iter().chain(of_a_batch) {
        assert_eq!(error.to_string(), text);
    }
}

/// The bad signature of a batch is named with its place and its own cause.
#[test]
fn derived_the_error_of_a_batch_holds_that_of_its_signature() {
    let cause = VerificationError::WrongSignatureLength { length: 130 };
    let error = BatchError::InvalidSignature {
        index: 3,
        error: cause,
    };
    assert_eq!(
        error.to_string(),
        format!("signature 3 of the batch is bad: {cause}")
    );
}

/// The bytes of a signature that are refused before the signature is checked.
#[test]
fn derived_a_malformed_signature_says_which_part_is_wrong() {
    for (error, text) in [
        (
            VerificationError::WrongSignatureLength { length: 130 },
            "a signature has 131 bytes, not 130",
        ),
        (
            VerificationError::SignatureReservedBitsSet { first_byte: 0x04 },
            "a reserved bit is set in the first byte of the signature, 0x04",
        ),
        (
            VerificationError::NonceCoordinateNotBelowPrime,
            "the point of the signature is not below the prime of the field",
        ),
        (
            VerificationError::ResponseNotBelowOrder,
            "the number of the signature is not below the order of the curve",
        ),
        (
            VerificationError::NonceNotOnCurve,
            "the point of the signature is not on the curve",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
