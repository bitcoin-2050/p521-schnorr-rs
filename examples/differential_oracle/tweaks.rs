// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of the tweaks. A secret key is answered by its public key and by a signature of no byte made
//! with it: the signature is the same only if the secret is.
//!
//! ```text
//! p521-tweak-commit-public <internal key> <data>               ok <committed key>
//! p521-tweak-commit-secret <internal secret> <data>            ok <committed key> <signature>
//! p521-tweak-verify <committed key> <internal key> <data>      ok
//! p521-tweak-raw-public <public key> <tweak>                   ok <tweaked key>
//! p521-tweak-raw-secret <secret> <tweak>                       ok <tweaked key> <signature>
//! ```

use bitcoin2050_p521_schnorr::tweak::TweakError;
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey};

use crate::{
    Answer, Refusal, array, bad_request, bytes, hex, read_public_key, read_secret_key, sign_text,
};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-tweak-commit-public", [key, data]) => {
            public(read_public_key(key)?.commit(&bytes(data)?))
        }
        ("p521-tweak-commit-secret", [secret, data]) => {
            secret_key(read_secret_key(secret)?.commit(&bytes(data)?))
        }
        ("p521-tweak-verify", [committed_key, internal_key, data]) => {
            let committed_key = read_public_key(committed_key)?;
            let internal_key = read_public_key(internal_key)?;
            committed_key
                .verify_commitment(&internal_key, &bytes(data)?)
                .map_err(refusal)?;
            Ok(String::new())
        }
        ("p521-tweak-raw-public", [key, tweak]) => {
            public(read_public_key(key)?.add_raw_tweak(&array(tweak)?))
        }
        ("p521-tweak-raw-secret", [secret, tweak]) => {
            secret_key(read_secret_key(secret)?.add_raw_tweak(&array(tweak)?))
        }
        _ => Err(bad_request("argument-count")),
    }
}

fn public(key: Result<PublicKey, TweakError>) -> Answer {
    Ok(hex(&key.map_err(refusal)?.to_bytes()))
}

fn secret_key(key: Result<SecretKey, TweakError>) -> Answer {
    let key = key.map_err(refusal)?;
    let signature = key
        .sign(&[], &[0; 32])
        .map_err(|error| Refusal(sign_text(error)))?;
    Ok(format!(
        "{} {}",
        hex(&key.public_key().to_bytes()),
        hex(&signature)
    ))
}

fn refusal(error: TweakError) -> Refusal {
    Refusal(
        match error {
            TweakError::NotBelowOrder => "tweak-not-below-order",
            TweakError::Zero => "tweak-zero",
            TweakError::CancelsTheKey => "tweak-cancels-the-key",
            TweakError::CommitmentDoesNotMatch => "commitment-does-not-match",
            TweakError::ComputationFault => "computation-fault",
        }
        .to_owned(),
    )
}
