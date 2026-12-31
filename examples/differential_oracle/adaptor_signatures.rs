// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of the adaptor signatures. The secret that is found is answered as its 66 bytes.
//!
//! ```text
//! p521-adaptor-presign <secret> <auxiliary> <message> <adaptor point>                 ok <pre-signature>
//! p521-adaptor-verify <public key> <message> <adaptor point> <pre-signature>          ok
//! p521-adaptor-complete <public key> <message> <adaptor secret> <pre-signature>       ok <signature>
//! p521-adaptor-extract <adaptor point> <pre-signature> <signature>                    ok <adaptor secret>
//! ```

use bitcoin2050_p521_schnorr::adaptor::{
    CompletionError, ExtractionError, PreSignature, PreSignatureError,
};
use bitcoin2050_p521_schnorr::hazmat::{Scalar, SignatureParts};

use crate::{
    Answer, Refusal, array, bad_request, bytes, hex, read_public_key, read_secret_key, sign_text,
    verification_text,
};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-adaptor-presign", [secret, auxiliary, message, adaptor_point]) => {
            let secret_key = read_secret_key(secret)?;
            let auxiliary = array(auxiliary)?;
            let message = bytes(message)?;
            let adaptor_point = read_public_key(adaptor_point)?;
            let made = secret_key
                .presign(&message, &adaptor_point, &auxiliary)
                .map_err(|error| Refusal(sign_text(error)))?;
            Ok(hex(&made.to_bytes()))
        }
        ("p521-adaptor-verify", [public_key, message, adaptor_point, pre_signature]) => {
            let public_key = read_public_key(public_key)?;
            let message = bytes(message)?;
            let adaptor_point = read_public_key(adaptor_point)?;
            read_pre_signature(pre_signature)?
                .verify(&public_key, &message, &adaptor_point)
                .map_err(refusal)?;
            Ok(String::new())
        }
        ("p521-adaptor-complete", [public_key, message, adaptor_secret, pre_signature]) => {
            let public_key = read_public_key(public_key)?;
            let message = bytes(message)?;
            let adaptor_secret = read_secret_key(adaptor_secret)?;
            let signature = read_pre_signature(pre_signature)?
                .complete(&public_key, &message, &adaptor_secret)
                .map_err(|error| match error {
                    CompletionError::PreSignature(error) => refusal(error),
                    CompletionError::SelfVerificationFailed => {
                        Refusal("sign-self-verification-failed cause=equation-fails".to_owned())
                    }
                })?;
            Ok(hex(&signature))
        }
        ("p521-adaptor-extract", [adaptor_point, pre_signature, signature]) => {
            extract(adaptor_point, pre_signature, signature)
        }
        _ => Err(bad_request("argument-count")),
    }
}

/// The crate does not show a secret: it is found again from the two numbers, once the crate says that it
/// holds the right one.
fn extract(adaptor_point: &str, pre_signature: &str, signature: &str) -> Answer {
    let adaptor_point = read_public_key(adaptor_point)?;
    let pre_signature = read_pre_signature(pre_signature)?;
    let signature = bytes(signature)?;
    pre_signature
        .extract(&adaptor_point, &signature)
        .map_err(|error| {
            Refusal(match error {
                ExtractionError::Signature(error) => verification_text(&error, ""),
                ExtractionError::OfAnotherSignature => {
                    "presignature-of-another-signature".to_owned()
                }
                ExtractionError::SecretNotFound => "adaptor-secret-not-found".to_owned(),
                ExtractionError::ComputationFault => "computation-fault".to_owned(),
            })
        })?;
    let wire = signature
        .try_into()
        .map_err(|_| bad_request("field-length"))?;
    let completed = read_scalar(&SignatureParts::split(&wire).response)?;
    let locked = read_scalar(&pre_signature.to_bytes()[66..])?;
    Ok(hex(&completed.add(&locked.negate()).to_bytes()))
}

fn read_scalar(bytes: &[u8]) -> Result<Scalar, Refusal> {
    <&[u8; 66]>::try_from(bytes)
        .ok()
        .and_then(Scalar::from_bytes)
        .ok_or_else(|| bad_request("scalar"))
}

fn read_pre_signature(field: &str) -> Result<PreSignature, Refusal> {
    PreSignature::from_bytes(&bytes(field)?).map_err(refusal)
}

fn refusal(error: PreSignatureError) -> Refusal {
    Refusal(match error {
        PreSignatureError::WrongLength { length } => {
            format!("presignature-wrong-length length={length}")
        }
        PreSignatureError::ReservedBitsSet { first_byte } => {
            format!("presignature-reserved-bits-set first_byte={first_byte}")
        }
        PreSignatureError::CoordinateNotBelowPrime => {
            "presignature-coordinate-not-below-prime".to_owned()
        }
        PreSignatureError::ResponseNotBelowOrder => {
            "presignature-response-not-below-order".to_owned()
        }
        PreSignatureError::NotOnCurve => "presignature-not-on-curve".to_owned(),
        PreSignatureError::WithoutANonce => "presignature-without-a-nonce".to_owned(),
        PreSignatureError::EquationFails => "presignature-equation-fails".to_owned(),
    })
}
