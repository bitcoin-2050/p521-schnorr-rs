// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The adaptor signatures (`docs/adaptor.md`), against the reference written in Python and against
//! themselves.

#![cfg(feature = "adaptor")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::adaptor::{
    CompletionError, ExtractionError, PreSignature, PreSignatureError,
};
use bitcoin2050_p521_schnorr::hazmat::{
    ORDER_BYTES, Scalar, SignatureParts, challenge, scalar_from_draw,
};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, SignError, VerificationError};
use common::SeededGenerator;

const ROUNDS: u64 = 16;
const MESSAGE: &[u8] = b"pay the holder of the secret";
const AUXILIARY: [u8; 32] = [3; 32];

fn draw_secret(seed: u64) -> [u8; 66] {
    let mut bytes = [0; 66];
    SeededGenerator::new(seed).fill(&mut bytes);
    scalar_from_draw(&mut bytes).to_bytes()
}

/// A signer, and a secret to lock to.
struct Exchange {
    signer: SecretKey,
    lock: SecretKey,
}

impl Exchange {
    fn draw(seed: u64) -> Self {
        Self {
            signer: SecretKey::from_bytes(&draw_secret(2 * seed)).unwrap(),
            lock: SecretKey::from_bytes(&draw_secret(2 * seed + 1)).unwrap(),
        }
    }

    fn presign(&self) -> PreSignature {
        let adaptor_point = self.lock.public_key();
        self.signer
            .presign(MESSAGE, adaptor_point, &AUXILIARY)
            .unwrap()
    }

    fn complete(&self, pre_signature: &PreSignature) -> [u8; 131] {
        pre_signature
            .complete(self.signer.public_key(), MESSAGE, &self.lock)
            .unwrap()
    }
}

/// A line of `adaptor_signatures.txt`.
struct Vector {
    name: String,
    secret_key: SecretKey,
    auxiliary: [u8; 32],
    message: Vec<u8>,
    adaptor_secret: SecretKey,
    public_key: Vec<u8>,
    adaptor_point: Vec<u8>,
    pre_signature: Vec<u8>,
    signature: Vec<u8>,
}

/// The exchanges of the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    include_str!("data/adaptor_signatures.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split(' ');
            let name = fields.next().unwrap().to_owned();
            let mut bytes = || match fields.next().unwrap() {
                "-" => Vec::new(),
                hex => common::bytes_from_hex(hex),
            };
            Vector {
                name,
                secret_key: SecretKey::from_bytes(&bytes()).unwrap(),
                auxiliary: bytes().try_into().unwrap(),
                message: bytes(),
                adaptor_secret: SecretKey::from_bytes(&bytes()).unwrap(),
                public_key: bytes(),
                adaptor_point: bytes(),
                pre_signature: bytes(),
                signature: bytes(),
            }
        })
        .collect()
}

/// Two secret keys are the same when they sign the same.
fn assert_same_secret(left: &SecretKey, right: &SecretKey) {
    assert_eq!(left.public_key(), right.public_key());
    assert_eq!(
        left.sign(b"", &[0; 32]).unwrap(),
        right.sign(b"", &[0; 32]).unwrap()
    );
}

#[test]
fn passing_every_exchange_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 24);
    for vector in vectors {
        let name = &vector.name;
        let message = &vector.message;
        let public_key = vector.secret_key.public_key();
        let adaptor_point = vector.adaptor_secret.public_key();
        assert_eq!(public_key.to_bytes().to_vec(), vector.public_key, "{name}");
        assert_eq!(adaptor_point.to_bytes().to_vec(), vector.adaptor_point);
        let made = vector
            .secret_key
            .presign(message, adaptor_point, &vector.auxiliary)
            .unwrap();
        assert_eq!(made.to_bytes().to_vec(), vector.pre_signature, "{name}");
        let read = PreSignature::from_bytes(&vector.pre_signature).unwrap();
        assert_eq!(read.verify(public_key, message, adaptor_point), Ok(()));
        let signature = read
            .complete(public_key, message, &vector.adaptor_secret)
            .unwrap();
        assert_eq!(signature.to_vec(), vector.signature, "{name}");
        let found = read.extract(adaptor_point, &signature).unwrap();
        assert_same_secret(&found, &vector.adaptor_secret);
    }
}

#[test]
fn passing_a_completed_pre_signature_is_an_ordinary_signature() {
    for seed in 0..ROUNDS {
        let exchange = Exchange::draw(seed);
        let signature = exchange.complete(&exchange.presign());
        let public_key = exchange.signer.public_key();
        assert_eq!(public_key.verify(MESSAGE, &signature), Ok(()));
    }
}

/// The bytes of an x coordinate that no point has, found by trying the first numbers.
fn coordinate_without_a_point() -> [u8; 66] {
    (1..=u8::MAX)
        .map(|value| {
            let mut bytes = [0; 66];
            bytes[65] = value;
            bytes
        })
        .find(|bytes| PublicKey::from_bytes(bytes).is_err())
        .unwrap()
}

#[test]
fn breaking_each_refusal_of_the_bytes_has_its_error() {
    let good = Exchange::draw(100).presign().to_bytes();
    for length in [0, 131, 133] {
        let mut bytes = good.to_vec();
        bytes.resize(length, 0);
        assert_eq!(
            PreSignature::from_bytes(&bytes).unwrap_err(),
            PreSignatureError::WrongLength { length }
        );
    }
    let mut with_a_reserved_bit = good;
    with_a_reserved_bit[0] |= 0x02;
    let mut with_the_prime = good;
    with_the_prime[..66].fill(0xff);
    with_the_prime[0] = 0x01;
    let mut off_the_curve = good;
    off_the_curve[..66].copy_from_slice(&coordinate_without_a_point());
    let mut with_the_order = good;
    with_the_order[66..].copy_from_slice(&ORDER_BYTES);
    let cases = [
        (
            with_a_reserved_bit,
            PreSignatureError::ReservedBitsSet {
                first_byte: with_a_reserved_bit[0],
            },
        ),
        (with_the_prime, PreSignatureError::CoordinateNotBelowPrime),
        (off_the_curve, PreSignatureError::NotOnCurve),
        (with_the_order, PreSignatureError::ResponseNotBelowOrder),
    ];
    for (bytes, error) in cases {
        assert_eq!(PreSignature::from_bytes(&bytes).unwrap_err(), error);
    }
}

/// Checks that verifying and completing refuse for the same reason.
fn assert_refused(
    exchange: &Exchange,
    pre_signature: &PreSignature,
    message: &[u8],
    error: PreSignatureError,
) {
    let public_key = exchange.signer.public_key();
    assert_eq!(
        pre_signature.verify(public_key, message, exchange.lock.public_key()),
        Err(error)
    );
    assert_eq!(
        pre_signature.complete(public_key, message, &exchange.lock),
        Err(CompletionError::PreSignature(error))
    );
}

#[test]
fn breaking_another_message_key_or_point_fails_the_equation() {
    let exchange = Exchange::draw(101);
    let pre_signature = exchange.presign();
    let fails = PreSignatureError::EquationFails;
    assert_refused(&exchange, &pre_signature, b"another", fails);
    let mut changed = pre_signature.to_bytes();
    changed[120] ^= 1;
    let changed = PreSignature::from_bytes(&changed).unwrap();
    assert_refused(&exchange, &changed, MESSAGE, fails);
    let mut other_lock = Exchange::draw(101);
    other_lock.lock = Exchange::draw(102).lock;
    assert_refused(&other_lock, &pre_signature, MESSAGE, fails);
    let mut other_signer = Exchange::draw(101);
    other_signer.signer = Exchange::draw(102).signer;
    assert_refused(&other_signer, &pre_signature, MESSAGE, fails);
}

/// The holder of the key could sign without a nonce: `s' = e d` gives d to everybody.
#[test]
fn breaking_a_pre_signature_without_a_nonce_is_refused() {
    let exchange = Exchange::draw(103);
    let nonce_point = exchange.lock.public_key().to_bytes();
    let public_key = exchange.signer.public_key().to_bytes();
    let challenge_bytes = challenge(&nonce_point, &public_key, MESSAGE);
    let secret = Scalar::from_bytes(&draw_secret(206)).unwrap();
    let response = Scalar::from_bytes_reduced(&challenge_bytes).mul(&secret);
    let bytes = [nonce_point, response.to_bytes()].concat();
    let made = PreSignature::from_bytes(&bytes).unwrap();
    assert_refused(&exchange, &made, MESSAGE, PreSignatureError::WithoutANonce);
}

#[test]
fn breaking_a_pre_signature_is_not_a_signature() {
    let exchange = Exchange::draw(104);
    let bytes = exchange.presign().to_bytes();
    let public_key = exchange.signer.public_key();
    let joined = SignatureParts {
        nonce_point: bytes[..66].try_into().unwrap(),
        response: bytes[66..].try_into().unwrap(),
    }
    .join();
    assert_eq!(
        public_key.verify(MESSAGE, &joined),
        Err(VerificationError::EquationFails)
    );
    assert_eq!(
        public_key.verify(MESSAGE, &bytes),
        Err(VerificationError::WrongSignatureLength { length: 132 })
    );
}

#[test]
fn breaking_a_signature_that_reveals_nothing_is_refused() {
    let exchange = Exchange::draw(105);
    let other = Exchange::draw(106);
    let pre_signature = exchange.presign();
    let signature = exchange.complete(&pre_signature);
    let other_signature = other.complete(&other.presign());
    let mut with_a_bit_changed = signature;
    with_a_bit_changed[100] ^= 1;
    let mut with_a_reserved_bit = signature;
    with_a_reserved_bit[0] |= 0x04;
    let bytes = pre_signature.to_bytes();
    // The number of the pre-signature itself: nothing was added to it.
    let with_nothing_added = SignatureParts {
        nonce_point: bytes[..66].try_into().unwrap(),
        response: bytes[66..].try_into().unwrap(),
    }
    .join();
    let cases = [
        (other_signature, ExtractionError::OfAnotherSignature),
        (with_a_bit_changed, ExtractionError::SecretNotFound),
        (with_nothing_added, ExtractionError::SecretNotFound),
        (
            with_a_reserved_bit,
            ExtractionError::Signature(VerificationError::SignatureReservedBitsSet {
                first_byte: with_a_reserved_bit[0],
            }),
        ),
    ];
    for (refused, error) in cases {
        let mut place = Some(Exchange::draw(107).lock);
        let answer = pre_signature.extract_into(&mut place, exchange.lock.public_key(), &refused);
        assert_eq!(answer, Err(error));
        assert!(place.is_none());
    }
    // Another point than the one it was made for.
    assert_eq!(
        pre_signature
            .extract(other.lock.public_key(), &signature)
            .unwrap_err(),
        ExtractionError::SecretNotFound
    );
}

#[test]
fn breaking_a_failing_memory_gives_nothing() {
    let mut exchange = Exchange::draw(108);
    let pre_signature = exchange.presign();
    exchange.signer.damage();
    let adaptor_point = exchange.lock.public_key();
    assert!(matches!(
        exchange.signer.presign(MESSAGE, adaptor_point, &AUXILIARY),
        Err(SignError::SelfVerificationFailed)
    ));
    exchange.lock.damage();
    assert_eq!(
        pre_signature.complete(exchange.signer.public_key(), MESSAGE, &exchange.lock),
        Err(CompletionError::SelfVerificationFailed)
    );
}

/// The bytes that the signer keeps of its public key go into the challenge of a pre-signature, as into that of a
/// signature.
#[test]
fn breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_pre_signature() {
    let mut exchange = Exchange::draw(111);
    exchange.signer.damage_public_bytes(320);
    let answer = exchange
        .signer
        .presign(MESSAGE, exchange.lock.public_key(), &AUXILIARY);
    assert_eq!(answer.err(), Some(SignError::SelfVerificationFailed));
}

/// Whoever has a key whose bytes changed still reads, completes and gives what is good for its point.
#[test]
fn neutral_a_bit_lost_in_the_bytes_of_a_public_key_changes_no_answer() {
    let exchange = Exchange::draw(112);
    let pre_signature = exchange.presign();
    let signature = exchange.complete(&pre_signature);
    let mut damaged_key = *exchange.signer.public_key();
    damaged_key.damage_bytes(320);
    let adaptor_point = exchange.lock.public_key();
    let verdict = pre_signature.verify(&damaged_key, MESSAGE, adaptor_point);
    assert_eq!(verdict, Ok(()));
    let completed = pre_signature.complete(&damaged_key, MESSAGE, &exchange.lock);
    assert_eq!(completed, Ok(signature));
}

#[test]
fn neutral_the_signer_signs_as_before() {
    let exchange = Exchange::draw(109);
    let before = exchange.signer.sign(MESSAGE, &AUXILIARY).unwrap();
    let pre_signature = exchange.presign();
    exchange.complete(&pre_signature);
    assert_eq!(exchange.signer.sign(MESSAGE, &AUXILIARY).unwrap(), before);
    assert_eq!(exchange.presign().to_bytes(), pre_signature.to_bytes());
}

#[test]
fn neutral_an_empty_message_is_a_message() {
    let exchange = Exchange::draw(110);
    let public_key = exchange.signer.public_key();
    let made = exchange
        .signer
        .presign(b"", exchange.lock.public_key(), &AUXILIARY)
        .unwrap();
    let signature = made.complete(public_key, b"", &exchange.lock).unwrap();
    assert_eq!(public_key.verify(b"", &signature), Ok(()));
}

#[test]
fn inverse_the_signature_gives_the_secret_back() {
    for seed in 0..ROUNDS {
        let exchange = Exchange::draw(120 + seed);
        let pre_signature = exchange.presign();
        let signature = exchange.complete(&pre_signature);
        let adaptor_point = exchange.lock.public_key();
        let by_value = pre_signature.extract(adaptor_point, &signature).unwrap();
        assert_same_secret(&by_value, &exchange.lock);
        let mut place = None;
        pre_signature
            .extract_into(&mut place, adaptor_point, &signature)
            .unwrap();
        assert_same_secret(&place.unwrap(), &exchange.lock);
    }
}

#[test]
fn inverse_the_bytes_are_read_back() {
    let made = Exchange::draw(140).presign();
    let read = PreSignature::from_bytes(&made.to_bytes()).unwrap();
    assert_eq!(read.to_bytes(), made.to_bytes());
}

/// Two answers with one nonce give the key away. The nonce of each statement is found from its answer:
/// `k = s - e d`.
#[test]
fn derived_no_two_statements_share_a_nonce() {
    let exchange = Exchange::draw(141);
    let other_point = *Exchange::draw(142).lock.public_key();
    let public_key = exchange.signer.public_key().to_bytes();
    let secret = Scalar::from_bytes(&draw_secret(282)).unwrap();
    let nonce_of = |nonce_point: &[u8; 66], response: &[u8; 66]| {
        let challenge_bytes = challenge(nonce_point, &public_key, MESSAGE);
        let secret_part = Scalar::from_bytes_reduced(&challenge_bytes).mul(&secret);
        let response = Scalar::from_bytes(response).unwrap();
        response.add(&secret_part.negate()).to_bytes()
    };
    let signature = exchange.signer.sign(MESSAGE, &AUXILIARY).unwrap();
    let parts = SignatureParts::split(&signature);
    let mut nonces = vec![nonce_of(&parts.nonce_point, &parts.response)];
    for adaptor_point in [exchange.lock.public_key(), &other_point] {
        let made = exchange
            .signer
            .presign(MESSAGE, adaptor_point, &AUXILIARY)
            .unwrap()
            .to_bytes();
        nonces.push(nonce_of(
            &made[..66].try_into().unwrap(),
            &made[66..].try_into().unwrap(),
        ));
    }
    assert_ne!(nonces[0], nonces[1]);
    assert_ne!(nonces[0], nonces[2]);
    assert_ne!(nonces[1], nonces[2]);
}

#[test]
fn derived_each_error_says_what_is_wrong() {
    let completion = CompletionError::PreSignature(PreSignatureError::WithoutANonce);
    let extraction = ExtractionError::Signature(VerificationError::EquationFails);
    assert_eq!(
        PreSignatureError::WrongLength { length: 131 }.to_string(),
        "a pre-signature has 132 bytes, not 131"
    );
    assert_eq!(
        completion.to_string(),
        PreSignatureError::WithoutANonce.to_string()
    );
    assert_eq!(
        extraction.to_string(),
        VerificationError::EquationFails.to_string()
    );
    assert!(std::error::Error::source(&completion).is_some());
    assert!(std::error::Error::source(&extraction).is_some());
    assert!(std::error::Error::source(&ExtractionError::SecretNotFound).is_none());
}

#[test]
fn derived_a_pre_signature_is_printed_whole() {
    let pre_signature = Exchange::draw(3).presign();
    let hex = common::hex_from_bytes(&pre_signature.to_bytes());
    assert_eq!(format!("{pre_signature:?}"), format!("PreSignature({hex})"));
}
