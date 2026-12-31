// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Any bytes as a key, a message and a signature, judged by the crate and by the same scheme on the
//! functions of OpenSSL. An input whose first byte is odd signs instead: the signature must be the one
//! OpenSSL gives, and be accepted.
//!
//! An input: one byte, 66 bytes of a key, one byte of message length, the message, the signature.

#![no_main]
#![allow(
    missing_docs,
    reason = "the macro of libFuzzer declares a function of its own"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a disagreement, or a helper that fails, must stop the run"
)]

#[path = "../../tests/common/mod.rs"]
mod common;

use bitcoin2050_p521_schnorr::{PublicKey, SecretKey};
use common::OpensslCurve;
use libfuzzer_sys::fuzz_target;
use openssl::bn::BigNum;

fuzz_target!(|input: &[u8]| {
    let Some((&[mode], rest)) = input.split_first_chunk::<1>() else {
        return;
    };
    let Some((key, rest)) = rest.split_first_chunk::<66>() else {
        return;
    };
    let Some((message_length, rest)) = rest.split_first() else {
        return;
    };
    let Some((message, signature)) = rest.split_at_checked(usize::from(*message_length)) else {
        return;
    };
    let mut curve = OpensslCurve::new();
    if mode & 1 == 0 {
        judge(&mut curve, key, message, signature);
    } else {
        sign(&mut curve, key, message);
    }
});

/// Both sides give the same verdict.
fn judge(curve: &mut OpensslCurve, key: &[u8; 66], message: &[u8], signature: &[u8]) {
    let ours = PublicKey::from_bytes(key)
        .is_ok_and(|public_key| public_key.verify(message, signature).is_ok());
    assert_eq!(ours, curve.verify(key, message, signature));
}

/// Both sides make the same signature, and it is accepted.
fn sign(curve: &mut OpensslCurve, key: &[u8; 66], message: &[u8]) {
    let Ok(secret_key) = SecretKey::from_bytes(key) else {
        return;
    };
    let auxiliary = [0x5a; 32];
    let signature = secret_key.sign(message, &auxiliary).unwrap();
    let secret_number = BigNum::from_slice(key).unwrap();
    assert_eq!(signature, curve.sign(&secret_number, &auxiliary, message));
    assert_eq!(secret_key.public_key().verify(message, &signature), Ok(()));
}
