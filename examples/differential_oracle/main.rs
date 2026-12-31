// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The crate behind a line protocol: a request on standard input, an answer on standard output. Another
//! implementation that speaks the same protocol can be compared with it answer for answer: the C library
//! `bitcoin2050-p521-schnorr` does, and brings the programs that compare
//! (`tests/differential` of its repository).
//!
//! ```text
//! p521-public-key <secret>                        ok <public key>
//! p521-sign <secret> <auxiliary> <message>        ok <signature>
//! p521-verify <public key> <message> <signature>  ok
//! p521-field <operation> <limbs> [<limbs>]        ok <66 bytes>
//! p521-scalar <operation> <scalar> [<scalar>]     ok <scalar>
//! p521-scalar-reduce <bytes>                      ok <scalar>
//! p521-generator-minus-point <s> <e> <C(P)>       ok <x> <y> | ok infinity
//! p521-batch draft <count> <weights> (<key> <message> <signature>)...   ok
//! ```
//!
//! With the features `tweak`, `derivation`, `musig2`, `adaptor` and `frost`, those of the files
//! beside this one.
//!
//! Bytes are hexadecimal, `-` is no byte. A refusal is `error <name>` with its values.

#[cfg(feature = "adaptor")]
mod adaptor_signatures;
#[cfg(feature = "derivation")]
mod derivations;
#[cfg(feature = "musig2")]
mod joint_signatures;
#[cfg(feature = "frost")]
mod key_creations;
#[cfg(feature = "frost")]
mod threshold_signatures;
#[cfg(feature = "tweak")]
mod tweaks;

use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};

use bitcoin2050_p521_schnorr::hazmat::{
    FieldElement, LIMB_COUNT, PublicNumber, Scalar, decode_point, generator_minus_point,
};
use bitcoin2050_p521_schnorr::{
    BatchError, BatchItem, PublicKey, PublicKeyError, SecretKey, SecretKeyError, SignError,
    VerificationError, WEIGHT_BYTES, WeightSourceError, verify_batch,
};

/// A request that cannot be read, or the refusal of the crate, as the text of the answer.
struct Refusal(String);

type Answer = Result<String, Refusal>;

fn main() -> Result<(), Box<dyn Error>> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let fields: Vec<&str> = line.split(' ').collect();
        match answer(&fields) {
            Ok(text) if text.is_empty() => writeln!(output, "ok")?,
            Ok(text) => writeln!(output, "ok {text}")?,
            Err(Refusal(text)) => writeln!(output, "error {text}")?,
        }
        output.flush()?;
    }
    Ok(())
}

fn answer(fields: &[&str]) -> Answer {
    match fields {
        ["p521-public-key", secret] => {
            let secret_key = read_secret_key(secret)?;
            Ok(hex(&secret_key.public_key().to_bytes()))
        }
        ["p521-sign", secret, auxiliary, message] => {
            let secret_key = read_secret_key(secret)?;
            let signature = secret_key
                .sign(&bytes(message)?, &array(auxiliary)?)
                .map_err(|error| Refusal(sign_text(error)))?;
            Ok(hex(&signature))
        }
        ["p521-verify", public_key, message, signature] => {
            let public_key = read_public_key(public_key)?;
            public_key
                .verify(&bytes(message)?, &bytes(signature)?)
                .map_err(|error| Refusal(verification_text(&error, "")))?;
            Ok(String::new())
        }
        ["p521-field", operation, operands @ ..] => field(operation, operands),
        ["p521-scalar", operation, operands @ ..] => scalar(operation, operands),
        ["p521-scalar-reduce", number] => {
            Ok(hex(&Scalar::from_bytes_reduced(&bytes(number)?).to_bytes()))
        }
        ["p521-generator-minus-point", response, challenge, point] => {
            multiplication(response, challenge, point)
        }
        ["p521-batch", "draft", count, weights, items @ ..] => batch(count, weights, items),
        #[cfg(feature = "tweak")]
        [command, operands @ ..] if command.starts_with("p521-tweak-") => {
            tweaks::answer(command, operands)
        }
        #[cfg(feature = "derivation")]
        [command, operands @ ..] if command.starts_with("p521-derivation-") => {
            derivations::answer(command, operands)
        }
        #[cfg(feature = "musig2")]
        [command, operands @ ..] if command.starts_with("p521-musig-") => {
            joint_signatures::answer(command, operands)
        }
        #[cfg(feature = "adaptor")]
        [command, operands @ ..] if command.starts_with("p521-adaptor-") => {
            adaptor_signatures::answer(command, operands)
        }
        #[cfg(feature = "frost")]
        [command, operands @ ..] if command.starts_with("p521-frost-") => {
            threshold_signatures::answer(command, operands)
        }
        _ => Err(bad_request("unknown-command")),
    }
}

fn bad_request(reason: &str) -> Refusal {
    Refusal(format!("oracle-bad-request {reason}"))
}

fn bytes(field: &str) -> Result<Vec<u8>, Refusal> {
    if field == "-" {
        return Ok(Vec::new());
    }
    let (pairs, []) = field.as_bytes().as_chunks::<2>() else {
        return Err(bad_request("hexadecimal-field"));
    };
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| bad_request("hexadecimal-field"))
        })
        .collect()
}

fn array<const LENGTH: usize>(field: &str) -> Result<[u8; LENGTH], Refusal> {
    bytes(field)?
        .try_into()
        .map_err(|_| bad_request("field-length"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing into a String cannot fail.
        let _infallible = write!(text, "{byte:02x}");
        text
    })
}

fn read_secret_key(field: &str) -> Result<SecretKey, Refusal> {
    SecretKey::from_bytes(&bytes(field)?).map_err(|error| Refusal(secret_key_text(error)))
}

fn read_public_key(field: &str) -> Result<PublicKey, Refusal> {
    PublicKey::from_bytes(&bytes(field)?).map_err(|error| Refusal(public_key_text(error)))
}

fn secret_key_text(error: SecretKeyError) -> String {
    match error {
        SecretKeyError::WrongLength { length } => {
            format!("secret-key-wrong-length length={length}")
        }
        SecretKeyError::NotBelowOrder => "secret-key-not-below-order".to_owned(),
        SecretKeyError::Zero => "secret-key-zero".to_owned(),
        SecretKeyError::ComputationFault => "computation-fault".to_owned(),
    }
}

fn public_key_text(error: PublicKeyError) -> String {
    match error {
        PublicKeyError::WrongLength { length } => {
            format!("public-key-wrong-length length={length}")
        }
        PublicKeyError::ReservedBitsSet { first_byte } => {
            format!("public-key-reserved-bits-set first_byte={first_byte}")
        }
        PublicKeyError::CoordinateNotBelowPrime => {
            "public-key-coordinate-not-below-prime".to_owned()
        }
        PublicKeyError::NotOnCurve => "public-key-not-on-curve".to_owned(),
    }
}

/// The name of a refusal and its values, each one after `prefix`.
fn verification_text(error: &VerificationError, prefix: &str) -> String {
    match error {
        VerificationError::WrongSignatureLength { length } => {
            format!("signature-wrong-length {prefix}length={length}")
        }
        VerificationError::SignatureReservedBitsSet { first_byte } => {
            format!("signature-reserved-bits-set {prefix}first_byte={first_byte}")
        }
        VerificationError::NonceCoordinateNotBelowPrime => {
            "nonce-coordinate-not-below-prime".to_owned()
        }
        VerificationError::ResponseNotBelowOrder => "response-not-below-order".to_owned(),
        VerificationError::NonceNotOnCurve => "nonce-not-on-curve".to_owned(),
        VerificationError::EquationFails => "equation-fails".to_owned(),
    }
}

fn sign_text(error: SignError) -> String {
    match error {
        SignError::NonceIsZero => "sign-nonce-is-zero".to_owned(),
        SignError::SelfVerificationFailed => "sign-self-verification-failed".to_owned(),
        SignError::ComputationFault => "computation-fault".to_owned(),
    }
}

fn batch_text(error: &BatchError) -> String {
    match error {
        BatchError::Empty => "batch-empty".to_owned(),
        BatchError::InvalidSignature { index, error } => format!(
            "batch-invalid-signature index={index} cause={}",
            verification_text(error, "cause_")
        ),
        BatchError::WeightSourceFailed { index } => {
            format!("batch-weight-source-failed index={index}")
        }
        BatchError::WeightOutOfRange { index } => {
            format!("batch-weight-out-of-range index={index}")
        }
    }
}

/// Nine hexadecimal limbs separated by commas, the lowest first.
fn limbs(field: &str) -> Result<FieldElement, Refusal> {
    let limbs: Vec<u64> = field
        .split(',')
        .map(|limb| u64::from_str_radix(limb, 16).map_err(|_| bad_request("limbs-field")))
        .collect::<Result<_, _>>()?;
    let limbs: [u64; LIMB_COUNT] = limbs.try_into().map_err(|_| bad_request("limbs-field"))?;
    FieldElement::from_tight_limbs(limbs).ok_or_else(|| bad_request("limbs-not-tight"))
}

fn field(operation: &str, operands: &[&str]) -> Answer {
    let result = match (operation, operands) {
        ("add", [left, right]) => limbs(left)?.add(&limbs(right)?),
        ("sub", [left, right]) => limbs(left)?.sub(&limbs(right)?),
        ("mul", [left, right]) => limbs(left)?.mul(&limbs(right)?),
        ("square", [operand]) => limbs(operand)?.square(),
        ("negate", [operand]) => limbs(operand)?.negate(),
        ("double", [operand]) => limbs(operand)?.double(),
        ("invert", [operand]) => limbs(operand)?.invert(),
        ("identity", [operand]) => limbs(operand)?,
        ("sqrt", [operand]) => match limbs(operand)?.sqrt() {
            Some(root) => root,
            None => return Ok("none".to_owned()),
        },
        _ => return Err(bad_request("field-operation")),
    };
    Ok(hex(&result.to_bytes()))
}

fn scalar_operand(field: &str) -> Result<Scalar, Refusal> {
    Scalar::from_bytes(&array(field)?).ok_or_else(|| bad_request("scalar-not-below-order"))
}

fn scalar(operation: &str, operands: &[&str]) -> Answer {
    let result = match (operation, operands) {
        ("add", [left, right]) => scalar_operand(left)?.add(&scalar_operand(right)?),
        ("mul", [left, right]) => scalar_operand(left)?.mul(&scalar_operand(right)?),
        ("negate", [operand]) => scalar_operand(operand)?.negate(),
        _ => return Err(bad_request("scalar-operation")),
    };
    Ok(hex(&result.to_bytes()))
}

fn multiplication(response: &str, challenge: &str, point: &str) -> Answer {
    let response: [u8; 66] = array(response)?;
    let challenge: [u8; 32] = array(challenge)?;
    let point = decode_point(&array(point)?).map_err(|_| bad_request("point"))?;
    let result = generator_minus_point(
        &PublicNumber::from_bytes(&response),
        &PublicNumber::from_bytes(&challenge),
        &point,
    );
    Ok(match result.to_affine() {
        Some(affine) => format!(
            "{} {}",
            hex(&affine.x_coordinate().to_bytes()),
            hex(&affine.y_coordinate().to_bytes())
        ),
        None => "infinity".to_owned(),
    })
}

fn batch(count: &str, weights: &str, fields: &[&str]) -> Answer {
    let count: usize = count.parse().map_err(|_| bad_request("decimal-field"))?;
    let (item_fields, []) = fields.as_chunks::<3>() else {
        return Err(bad_request("batch-shape"));
    };
    if item_fields.len() != count {
        return Err(bad_request("batch-shape"));
    }
    let mut keys = Vec::new();
    let mut messages = Vec::new();
    let mut signatures = Vec::new();
    for [public_key, message, signature] in item_fields {
        keys.push(read_public_key(public_key)?);
        messages.push(bytes(message)?);
        signatures.push(bytes(signature)?);
    }
    let items: Vec<BatchItem<'_>> = keys
        .iter()
        .zip(&messages)
        .zip(&signatures)
        .map(|((public_key, message), signature)| BatchItem {
            public_key,
            message,
            signature,
        })
        .collect();
    let weights = bytes(weights)?;
    let (draws, _incomplete_draw) = weights.as_chunks::<WEIGHT_BYTES>();
    let mut draws = draws.iter();
    verify_batch(&items, |weight| {
        *weight = *draws.next().ok_or(WeightSourceError)?;
        Ok(())
    })
    .map_err(|error| Refusal(batch_text(&error)))?;
    Ok(String::new())
}

/// Values of one size, one after the other in a field.
#[cfg(any(feature = "musig2", feature = "frost"))]
fn read_list<const LENGTH: usize>(field: &str) -> Result<Vec<[u8; LENGTH]>, Refusal> {
    let bytes = bytes(field)?;
    let (values, rest) = bytes.as_chunks();
    if rest.is_empty() {
        Ok(values.to_vec())
    } else {
        Err(bad_request("field-length"))
    }
}
