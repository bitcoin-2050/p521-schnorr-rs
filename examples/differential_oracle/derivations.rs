// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of the key derivation. A path is written `-` when it is empty, or its indexes in decimal,
//! separated by commas; an extended key is its 146 bytes.
//!
//! ```text
//! p521-derivation-root <seed>                                  ok <extended secret key>
//! p521-derivation-secret <extended secret key> <path>          ok <extended secret key>
//! p521-derivation-public <extended public key> <path>          ok <extended public key>
//! p521-derivation-neuter <extended secret key>                 ok <extended public key>
//! p521-derivation-identifier <public key>                      ok <identifier>
//! ```

use bitcoin2050_p521_schnorr::ComputationFault;
use bitcoin2050_p521_schnorr::derivation::{
    ChildIndex, DerivationError, EXTENDED_KEY_BYTES, ExtendedKeyError, ExtendedPublicKey,
    ExtendedSecretKey, key_identifier,
};

use crate::{
    Answer, Refusal, bad_request, bytes, hex, public_key_text, read_public_key, secret_key_text,
};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-derivation-root", [seed]) => {
            secret_answer(ExtendedSecretKey::from_seed(&bytes(seed)?))
        }
        ("p521-derivation-secret", [key, path]) => {
            secret_answer(read_secret(key)?.derive(&read_path(path)?))
        }
        ("p521-derivation-public", [key, path]) => {
            let key = ExtendedPublicKey::from_bytes(&bytes(key)?).map_err(key_refusal)?;
            let descendant = key.derive(&read_path(path)?).map_err(refusal)?;
            public_answer(&descendant)
        }
        ("p521-derivation-neuter", [key]) => public_answer(&read_secret(key)?.to_public()),
        ("p521-derivation-identifier", [key]) => Ok(hex(&key_identifier(&read_public_key(key)?))),
        _ => Err(bad_request("argument-count")),
    }
}

fn read_path(field: &str) -> Result<Vec<ChildIndex>, Refusal> {
    if field == "-" {
        return Ok(Vec::new());
    }
    field
        .split(',')
        .map(|index| {
            index
                .parse()
                .map(ChildIndex::from_raw)
                .map_err(|_| bad_request("path-field"))
        })
        .collect()
}

fn read_secret(field: &str) -> Result<ExtendedSecretKey, Refusal> {
    ExtendedSecretKey::from_bytes(&bytes(field)?).map_err(key_refusal)
}

fn secret_answer(key: Result<ExtendedSecretKey, DerivationError>) -> Answer {
    let mut written = [0; EXTENDED_KEY_BYTES];
    key.map_err(refusal)?
        .write(&mut written)
        .map_err(|ComputationFault| refusal(DerivationError::ComputationFault))?;
    Ok(hex(&written))
}

fn public_answer(key: &ExtendedPublicKey) -> Answer {
    key.to_bytes()
        .map(|written| hex(&written))
        .map_err(|ComputationFault| refusal(DerivationError::ComputationFault))
}

fn refusal(error: DerivationError) -> Refusal {
    Refusal(match error {
        DerivationError::SeedWrongLength { length } => {
            format!("seed-wrong-length length={length}")
        }
        DerivationError::HardenedFromAPublicKey { position } => {
            format!("hardened-from-a-public-key index={position}")
        }
        DerivationError::TooDeep { position } => {
            format!("derivation-too-deep index={position}")
        }
        DerivationError::KeyIsZero { position } => {
            format!("derived-key-is-zero index={position}")
        }
        DerivationError::ComputationFault => "computation-fault".to_owned(),
    })
}

fn key_refusal(error: ExtendedKeyError) -> Refusal {
    Refusal(match error {
        ExtendedKeyError::WrongLength { length } => {
            format!("extended-key-wrong-length length={length}")
        }
        ExtendedKeyError::UnknownFormat => "extended-key-unknown-format".to_owned(),
        ExtendedKeyError::WrongKind { kind } => {
            format!("extended-key-wrong-kind first_byte={kind}")
        }
        ExtendedKeyError::RootWithAParent => "extended-key-root-with-a-parent".to_owned(),
        ExtendedKeyError::SecretKey(error) => secret_key_text(error),
        ExtendedKeyError::PublicKey(error) => public_key_text(error),
    })
}
