// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The tweaks (`docs/tweak.md`), against the reference written in Python and against themselves.

#![cfg(feature = "tweak")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{ORDER_BYTES, Scalar, hash_fields, scalar_from_draw};
use bitcoin2050_p521_schnorr::tweak::TweakError;
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, VerificationError};
use common::SeededGenerator;

const ROUNDS: usize = 16;

/// A line of `tweaks.txt`.
struct Vector {
    name: String,
    internal_secret: Vec<u8>,
    data: Vec<u8>,
    internal_key: Vec<u8>,
    committed_key: Vec<u8>,
    committed_secret: Vec<u8>,
}

/// The commitments made by the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    let bytes = |field: &str| match field {
        "-" => Vec::new(),
        hex => common::bytes_from_hex(hex),
    };
    include_str!("data/tweaks.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            Vector {
                name: fields[0].to_owned(),
                internal_secret: bytes(fields[1]),
                data: bytes(fields[2]),
                internal_key: bytes(fields[3]),
                committed_key: bytes(fields[4]),
                committed_secret: bytes(fields[5]),
            }
        })
        .collect()
}

/// A scalar from 1 to n - 1, and its bytes.
fn draw_scalar(generator: &mut SeededGenerator) -> (Scalar, [u8; 66]) {
    let mut bytes = [0; 66];
    generator.fill(&mut bytes);
    let scalar = Scalar::from_bytes_reduced(&bytes);
    let scalar_bytes = scalar.to_bytes();
    (scalar, scalar_bytes)
}

fn draw_key(generator: &mut SeededGenerator) -> SecretKey {
    SecretKey::from_bytes(&draw_scalar(generator).1).unwrap()
}

fn small_number(value: u8) -> [u8; 66] {
    let mut bytes = [0; 66];
    bytes[65] = value;
    bytes
}

/// Two secret keys are the same when they have the same public key and make the same signature.
fn assert_same_secret(left: &SecretKey, right: &SecretKey) {
    assert_eq!(left.public_key(), right.public_key());
    assert_eq!(
        left.sign(b"same", &[1; 32]).unwrap(),
        right.sign(b"same", &[1; 32]).unwrap()
    );
}

#[test]
fn passing_every_commitment_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 32);
    for vector in vectors {
        let internal_secret = SecretKey::from_bytes(&vector.internal_secret).unwrap();
        let internal_key = internal_secret.public_key();
        assert_eq!(
            internal_key.to_bytes().to_vec(),
            vector.internal_key,
            "{}",
            vector.name
        );
        let committed_key = internal_key.commit(&vector.data).unwrap();
        assert_eq!(
            committed_key.to_bytes().to_vec(),
            vector.committed_key,
            "{}",
            vector.name
        );
        assert_eq!(
            committed_key.verify_commitment(internal_key, &vector.data),
            Ok(())
        );
        let expected_secret = SecretKey::from_bytes(&vector.committed_secret).unwrap();
        assert_same_secret(
            &internal_secret.commit(&vector.data).unwrap(),
            &expected_secret,
        );
    }
}

#[test]
fn passing_a_committed_key_signs_like_any_other() {
    let internal_secret = draw_key(&mut SeededGenerator::new(0x2800));
    let internal_key = internal_secret.public_key();
    let signature = internal_secret
        .commit(b"data")
        .unwrap()
        .sign(b"message", &[7; 32])
        .unwrap();
    let committed_key = internal_key.commit(b"data").unwrap();
    assert_eq!(committed_key.verify(b"message", &signature), Ok(()));
    assert_eq!(
        internal_key.verify(b"message", &signature),
        Err(VerificationError::EquationFails)
    );
}

#[test]
fn passing_a_raw_tweak_adds_a_number() {
    let five = SecretKey::from_bytes(&small_number(5)).unwrap();
    let twelve = SecretKey::from_bytes(&small_number(12)).unwrap();
    assert_same_secret(&five.add_raw_tweak(&small_number(7)).unwrap(), &twelve);
    assert_eq!(
        five.public_key().add_raw_tweak(&small_number(7)),
        Ok(*twelve.public_key())
    );
}

#[test]
fn breaking_other_data_or_another_key_does_not_match() {
    let mut generator = SeededGenerator::new(0x2801);
    let internal_key = *draw_key(&mut generator).public_key();
    let other_key = *draw_key(&mut generator).public_key();
    let mut data = [0; 40];
    generator.fill(&mut data);
    let committed_key = internal_key.commit(&data).unwrap();
    let mismatch = Err(TweakError::CommitmentDoesNotMatch);
    for bit in 0..8 * data.len() {
        let mut other_data = data;
        other_data[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            committed_key.verify_commitment(&internal_key, &other_data),
            mismatch
        );
    }
    assert_eq!(
        committed_key.verify_commitment(&internal_key, &data[..39]),
        mismatch
    );
    assert_eq!(committed_key.verify_commitment(&other_key, &data), mismatch);
    assert_eq!(
        internal_key.verify_commitment(&internal_key, &data),
        mismatch
    );
}

#[test]
fn breaking_each_raw_tweak_refusal_has_its_error() {
    let (secret, secret_bytes) = draw_scalar(&mut SeededGenerator::new(0x2802));
    let secret_key = SecretKey::from_bytes(&secret_bytes).unwrap();
    let cases = [
        ([0; 66], TweakError::Zero),
        (ORDER_BYTES, TweakError::NotBelowOrder),
        ([0xff; 66], TweakError::NotBelowOrder),
        (secret.negate().to_bytes(), TweakError::CancelsTheKey),
    ];
    for (tweak, error) in cases {
        assert_eq!(secret_key.public_key().add_raw_tweak(&tweak), Err(error));
        assert_eq!(secret_key.add_raw_tweak(&tweak).err(), Some(error));
        let mut place = Some(SecretKey::from_bytes(&small_number(9)).unwrap());
        assert_eq!(
            secret_key.add_raw_tweak_into(&mut place, &tweak),
            Err(error)
        );
        assert!(place.is_none());
    }
}

/// The bytes that a key keeps beside its point are hashed with the data. With a bit lost, they are the key of nobody, and
/// so would be the key that comes out.
#[test]
fn breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_tweaked_key() {
    let mut generator = SeededGenerator::new(0x2c0a);
    let mut secret_key = SecretKey::from_bytes(&draw_scalar(&mut generator).1).unwrap();
    let committed_key = secret_key.public_key().commit(b"data").unwrap();
    secret_key.damage_public_bytes(320);
    let public_key = secret_key.public_key();
    let tweak = draw_scalar(&mut generator).1;
    let refusals = [
        secret_key.commit(b"data").err(),
        secret_key.add_raw_tweak(&tweak).err(),
        public_key.commit(b"data").err(),
        public_key.add_raw_tweak(&tweak).err(),
        committed_key.verify_commitment(public_key, b"data").err(),
    ];
    assert_eq!(refusals, [Some(TweakError::ComputationFault); 5]);
}

#[test]
fn neutral_the_key_that_is_tweaked_stays_as_it_is() {
    let secret_key = draw_key(&mut SeededGenerator::new(0x2803));
    let public_key = *secret_key.public_key();
    let signature = secret_key.sign(b"message", &[2; 32]).unwrap();
    assert!(secret_key.commit(b"data").is_ok());
    assert!(secret_key.add_raw_tweak(&small_number(1)).is_ok());
    assert!(public_key.commit(b"data").is_ok());
    assert_eq!(*secret_key.public_key(), public_key);
    assert_eq!(secret_key.sign(b"message", &[2; 32]).unwrap(), signature);
}

#[test]
fn neutral_by_value_and_in_place_give_the_same_key() {
    let secret_key = draw_key(&mut SeededGenerator::new(0x2804));
    let mut place = None;
    secret_key.commit_into(&mut place, b"data").unwrap();
    assert_same_secret(&place.take().unwrap(), &secret_key.commit(b"data").unwrap());
    let tweak = small_number(3);
    secret_key.add_raw_tweak_into(&mut place, &tweak).unwrap();
    assert_same_secret(
        &place.take().unwrap(),
        &secret_key.add_raw_tweak(&tweak).unwrap(),
    );
}

#[test]
fn inverse_a_tweak_and_its_opposite_give_the_key_back() {
    let mut generator = SeededGenerator::new(0x2805);
    for _ in 0..ROUNDS {
        let secret_key = draw_key(&mut generator);
        let public_key: PublicKey = *secret_key.public_key();
        let (tweak, tweak_bytes) = draw_scalar(&mut generator);
        let opposite_bytes = tweak.negate().to_bytes();
        let tweaked_key = public_key.add_raw_tweak(&tweak_bytes).unwrap();
        assert_ne!(tweaked_key, public_key);
        assert_eq!(tweaked_key.add_raw_tweak(&opposite_bytes), Ok(public_key));
        let tweaked_secret = secret_key.add_raw_tweak(&tweak_bytes).unwrap();
        assert_eq!(*tweaked_secret.public_key(), tweaked_key);
        assert_same_secret(
            &tweaked_secret.add_raw_tweak(&opposite_bytes).unwrap(),
            &secret_key,
        );
    }
}

#[test]
fn derived_both_sides_reach_the_same_key() {
    let mut generator = SeededGenerator::new(0x2806);
    for length in 0..ROUNDS {
        let secret_key = draw_key(&mut generator);
        let mut data = vec![0; 17 * length];
        generator.fill(&mut data);
        assert_eq!(
            secret_key.public_key().commit(&data),
            Ok(*secret_key.commit(&data).unwrap().public_key())
        );
    }
}

/// P + P is a doubling, which the plain addition leaves out: t = d.
#[test]
fn derived_a_tweak_equal_to_the_secret_doubles_the_key() {
    let (secret, secret_bytes) = draw_scalar(&mut SeededGenerator::new(0x2807));
    let secret_key = SecretKey::from_bytes(&secret_bytes).unwrap();
    let doubled_key = SecretKey::from_bytes(&secret.add(&secret).to_bytes()).unwrap();
    assert_eq!(
        secret_key.public_key().add_raw_tweak(&secret_bytes),
        Ok(*doubled_key.public_key())
    );
    assert_same_secret(
        &secret_key.add_raw_tweak(&secret_bytes).unwrap(),
        &doubled_key,
    );
}

/// Our profile shares no hash with the draft: the same fields under the other name give another number.
#[test]
fn derived_the_commitment_is_not_a_hash_of_the_draft() {
    let internal_key = *draw_key(&mut SeededGenerator::new(0x2808)).public_key();
    let mut draw = hash_fields(b"tweak/commitment", &[&internal_key.to_bytes(), b"data"]);
    let draft_tweak = scalar_from_draw(&mut draw).to_bytes();
    assert_ne!(
        internal_key.add_raw_tweak(&draft_tweak),
        internal_key.commit(b"data")
    );
}

#[test]
fn derived_each_error_says_what_is_wrong() {
    for (error, text) in [
        (TweakError::NotBelowOrder, "order"),
        (TweakError::Zero, "zero"),
        (TweakError::CancelsTheKey, "cancels"),
        (TweakError::CommitmentDoesNotMatch, "commit"),
    ] {
        assert!(error.to_string().contains(text), "{error}");
    }
}
