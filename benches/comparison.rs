// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! This crate against the same scheme put together from the functions of OpenSSL on the curve:
//! `cargo bench`, under a minute, on one thread. Both sides read the same bytes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a benchmark whose fixed inputs do not work must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "../tests/common/mod.rs"]
mod common;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use bitcoin2050_p521_schnorr::{BatchItem, PublicKey, SecretKey, verify_batch};
use common::{OpensslCurve, SeededGenerator};
use openssl::bn::BigNum;
use openssl::ec::EcPoint;

const CASE_COUNT: usize = 256;
const MESSAGE_BYTES: usize = 32;
const OPENSSL: &str = "OpenSSL";

/// A signer, its message and its signature, in the types of both sides.
struct Case {
    secret_key: SecretKey,
    secret_number: BigNum,
    public_key: PublicKey,
    public_point: EcPoint,
    message: [u8; MESSAGE_BYTES],
    auxiliary: [u8; 32],
    signature: [u8; 131],
}

fn draw_case(generator: &mut SeededGenerator, curve: &mut OpensslCurve) -> Case {
    let mut secret = [0; 66];
    generator.fill(&mut secret);
    secret[0] &= 1;
    let mut message = [0; MESSAGE_BYTES];
    generator.fill(&mut message);
    let mut auxiliary = [0; 32];
    generator.fill(&mut auxiliary);
    let secret_key = SecretKey::from_bytes(&secret).unwrap();
    let public_key = *secret_key.public_key();
    Case {
        secret_number: BigNum::from_slice(&secret).unwrap(),
        public_point: curve.decode_packed(&public_key.to_bytes()).unwrap(),
        signature: secret_key.sign(&message, &auxiliary).unwrap(),
        secret_key,
        public_key,
        message,
        auxiliary,
    }
}

/// Goes through the cases, one at each call.
struct Turn(usize);

impl Turn {
    fn next<'cases>(&mut self, cases: &'cases [Case]) -> &'cases Case {
        self.0 = (self.0 + 1) % cases.len();
        &cases[self.0]
    }
}

fn main() {
    let mut generator = SeededGenerator::new(0x2050_0521);
    let mut curve = OpensslCurve::new();
    let cases: Vec<Case> = (0..CASE_COUNT)
        .map(|_| draw_case(&mut generator, &mut curve))
        .collect();
    println!("openssl: {}", openssl::version::version());
    print_table_header();
    compare_one_by_one(&cases, &mut curve);
    compare_batch(&cases);
}

fn compare_one_by_one(cases: &[Case], curve: &mut OpensslCurve) {
    let (mut ours, mut theirs) = (Turn(0), Turn(0));
    compare(
        "Verify",
        || {
            let case = ours.next(cases);
            case.public_key
                .verify(&case.message, &case.signature)
                .unwrap();
        },
        OPENSSL,
        || {
            let case = theirs.next(cases);
            let key = case.public_key.to_bytes();
            assert!(curve.verify_with_point(
                &case.public_point,
                &key,
                &case.message,
                &case.signature
            ));
        },
    );
    compare(
        "Read a public key",
        || PublicKey::from_bytes(black_box(&ours.next(cases).public_key.to_bytes())).unwrap(),
        OPENSSL,
        || {
            let key = theirs.next(cases).public_key.to_bytes();
            curve.decode_packed(black_box(&key)).unwrap()
        },
    );
    compare(
        // Both sides verify what they signed: the crate never gives out a signature it did not check.
        "Sign, with the check of the result",
        || {
            let case = ours.next(cases);
            case.secret_key
                .sign(&case.message, &case.auxiliary)
                .unwrap()
        },
        OPENSSL,
        || {
            let case = theirs.next(cases);
            let signature = curve.sign(&case.secret_number, &case.auxiliary, &case.message);
            let key = case.public_key.to_bytes();
            assert!(curve.verify_with_point(&case.public_point, &key, &case.message, &signature));
            signature
        },
    );
}

fn compare_batch(cases: &[Case]) {
    let items: Vec<BatchItem<'_>> = cases
        .iter()
        .map(|case| BatchItem {
            public_key: &case.public_key,
            message: &case.message,
            signature: &case.signature,
        })
        .collect();
    let mut weights = SeededGenerator::new(7);
    compare(
        "Verify 256 signatures, as a batch or one by one",
        || {
            verify_batch(&items, |weight| {
                weights.fill(weight);
                Ok(())
            })
            .unwrap();
        },
        "this crate, one by one",
        || {
            for case in cases {
                case.public_key
                    .verify(&case.message, &case.signature)
                    .unwrap();
            }
        },
    );
}
