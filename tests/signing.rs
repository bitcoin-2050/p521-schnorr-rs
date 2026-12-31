// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Keys and signatures: the bytes of two references, keys equal to OpenSSL's `d G`, and the refusals.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};

use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, PublicNumber, SCALAR_BYTES, Scalar, SignatureParts, challenge,
    check_own_signature, decode_point, encode_point, generator_minus_point,
    multiply_generator_secret, sign_parts,
};
use bitcoin2050_p521_schnorr::{
    PUBLIC_KEY_BYTES, PublicKey, SecretKey, SecretKeyError, SignError, VerificationError,
};
use common::{OpensslCurve, OpensslField, SeededGenerator, integer_message};
use openssl::bn::BigNum;

/// Signatures per differential test.
const SIGNATURE_DRAWS: usize = 10_000;

/// The order n, big-endian (SEC 2 v2.0, section 2.6.1).
const ORDER_HEX: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// The 66-byte big-endian encoding of a small secret.
fn small_secret(value: u8) -> [u8; SCALAR_BYTES] {
    let mut bytes = [0; SCALAR_BYTES];
    bytes[SCALAR_BYTES - 1] = value;
    bytes
}

/// A random secret below n, nonzero.
fn random_secret(generator: &mut SeededGenerator, curve: &mut OpensslCurve) -> [u8; SCALAR_BYTES] {
    loop {
        let mut bytes = [0; SCALAR_BYTES];
        generator.fill(&mut bytes);
        let reduced = curve.reduce(&bytes);
        if reduced.num_bits() > 0 {
            return OpensslField::bytes(&reduced);
        }
    }
}

/// Secrets where the recoding turns: the smallest, the largest, both parities, powers of
/// two around the windows.
fn edge_secrets() -> Vec<[u8; SCALAR_BYTES]> {
    let order = common::bytes_from_hex(ORDER_HEX);
    let mut secrets = vec![
        small_secret(1),
        small_secret(2),
        small_secret(3),
        small_secret(16),
    ];
    for decrement in [1_u8, 2, 3] {
        let mut below_order: [u8; SCALAR_BYTES] = order.clone().try_into().unwrap();
        below_order[SCALAR_BYTES - 1] -= decrement;
        secrets.push(below_order);
    }
    let mut two_to_the_520 = [0; SCALAR_BYTES];
    two_to_the_520[0] = 1;
    secrets.push(two_to_the_520);
    let mut all_low_ones = [0xff; SCALAR_BYTES];
    all_low_ones[0] = 0;
    secrets.push(all_low_ones);
    secrets
}

/// A line of `signatures.txt`: secret, auxiliary bytes, message, public key, signature.
struct Vector {
    name: String,
    secret: Vec<u8>,
    auxiliary: [u8; 32],
    message: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

/// The keys and signatures made by the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    read_vectors(include_str!("data/signatures.txt"))
}

fn read_vectors(text: &str) -> Vec<Vector> {
    let bytes = |field: &str| match field {
        "-" => Vec::new(),
        hex => common::bytes_from_hex(hex),
    };
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            Vector {
                name: fields[0].to_owned(),
                secret: bytes(fields[1]),
                auxiliary: bytes(fields[2]).try_into().unwrap(),
                message: bytes(fields[3]),
                public_key: bytes(fields[4]),
                signature: bytes(fields[5]),
            }
        })
        .collect()
}

#[test]
fn passing_keys_and_signatures_of_the_python_reference_are_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 64);
    for vector in vectors {
        let secret_key = SecretKey::from_bytes(&vector.secret).unwrap();
        let public_key = secret_key.public_key();
        assert_eq!(
            public_key.to_bytes().to_vec(),
            vector.public_key,
            "{}",
            vector.name
        );
        let signature = secret_key.sign(&vector.message, &vector.auxiliary).unwrap();
        assert_eq!(signature.to_vec(), vector.signature, "{}", vector.name);
        assert_eq!(
            public_key.verify(&vector.message, &signature),
            Ok(()),
            "{}",
            vector.name
        );
    }
}

/// Two drafts share no hash: a signature of the other one is a false signature, under the same key.
#[test]
fn breaking_every_signature_of_the_draft_before_is_refused() {
    let older_vectors = read_vectors(include_str!("data/signatures_of_draft_5.txt"));
    assert_eq!(older_vectors.len(), 64);
    for vector in older_vectors {
        let public_key = PublicKey::from_bytes(&vector.public_key).unwrap();
        assert_eq!(
            public_key.verify(&vector.message, &vector.signature),
            Err(VerificationError::EquationFails),
            "{}",
            vector.name
        );
    }
}

/// A memory that lost a bit of the secret must not make a signature come out.
#[test]
fn breaking_a_damaged_key_gives_no_signature() {
    let mut secret_key = SecretKey::from_bytes(&small_secret(5)).unwrap();
    secret_key.damage();
    assert_eq!(
        secret_key.sign(b"message", &[0; 32]),
        Err(SignError::SelfVerificationFailed)
    );
}

/// The 66 bytes that a secret key keeps of its public one go into the challenge. Whichever of their bits is lost, the
/// signature is one that the true key refuses: it does not come out.
#[test]
fn breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_signature() {
    for bit in 0..8 * PUBLIC_KEY_BYTES {
        let mut secret_key = SecretKey::from_bytes(&small_secret(5)).unwrap();
        secret_key.damage_public_bytes(bit);
        assert_eq!(
            secret_key.sign(b"message", &[3; 32]),
            Err(SignError::SelfVerificationFailed),
            "bit {bit}"
        );
    }
}

#[test]
fn passing_our_signatures_are_the_reference_signers_bytes_and_verify_there() {
    let mut generator = SeededGenerator::new(0x2771);
    let mut curve = OpensslCurve::new();
    for _ in 0..SIGNATURE_DRAWS {
        let secret_bytes = random_secret(&mut generator, &mut curve);
        let mut auxiliary = [0; 32];
        generator.fill(&mut auxiliary);
        let message_length = usize::try_from(generator.next_word() % 80).unwrap();
        let mut message = vec![0; message_length];
        generator.fill(&mut message);
        let secret_key = SecretKey::from_bytes(&secret_bytes).unwrap();
        let ours = secret_key.sign(&message, &auxiliary).unwrap();
        let secret_number = BigNum::from_slice(&secret_bytes).unwrap();
        let theirs = curve.sign(&secret_number, &auxiliary, &message);
        assert_eq!(ours, theirs);
        let key_bytes = secret_key.public_key().to_bytes();
        assert!(curve.verify(&key_bytes, &message, &ours));
    }
}

#[test]
fn passing_public_keys_equal_openssl_multiples_of_the_generator() {
    let mut generator = SeededGenerator::new(0x2772);
    let mut curve = OpensslCurve::new();
    let mut secrets = edge_secrets();
    for _ in 0..SIGNATURE_DRAWS {
        secrets.push(random_secret(&mut generator, &mut curve));
    }
    for secret_bytes in secrets {
        let secret_key = SecretKey::from_bytes(&secret_bytes).unwrap();
        let expected = curve.multiply_generator(&BigNum::from_slice(&secret_bytes).unwrap());
        assert_eq!(secret_key.public_key().to_bytes(), curve.packed(&expected));
    }
}

#[test]
fn breaking_zero_large_and_misshapen_secret_keys_are_refused() {
    let order: [u8; SCALAR_BYTES] = common::bytes_from_hex(ORDER_HEX).try_into().unwrap();
    assert_eq!(
        SecretKey::from_bytes(&[0; SCALAR_BYTES]).map(|key| key.public_key().to_bytes()),
        Err(SecretKeyError::Zero)
    );
    assert_eq!(
        SecretKey::from_bytes(&order).map(|key| key.public_key().to_bytes()),
        Err(SecretKeyError::NotBelowOrder)
    );
    assert_eq!(
        SecretKey::from_bytes(&[1; 65]).map(|key| key.public_key().to_bytes()),
        Err(SecretKeyError::WrongLength { length: 65 })
    );
}

#[test]
fn breaking_a_secret_key_followed_by_a_byte_is_refused() {
    let longer_secret = [&small_secret(7)[..], &[0]].concat();
    assert_eq!(
        SecretKey::from_bytes(&longer_secret).map(|key| key.public_key().to_bytes()),
        Err(SecretKeyError::WrongLength { length: 67 })
    );
}

/// The key that was there before does not survive a refusal, whatever the reason.
#[test]
fn breaking_a_refusal_empties_the_place_of_the_key() {
    let order = common::bytes_from_hex(ORDER_HEX);
    let zero = [0; SCALAR_BYTES];
    let refusals: [(&[u8], SecretKeyError); 4] = [
        (&zero[..65], SecretKeyError::WrongLength { length: 65 }),
        (&[], SecretKeyError::WrongLength { length: 0 }),
        (&zero, SecretKeyError::Zero),
        (&order, SecretKeyError::NotBelowOrder),
    ];
    for (bytes, error) in refusals {
        let mut place = None;
        SecretKey::read_into(&mut place, &small_secret(7)).unwrap();
        assert!(place.is_some());
        assert_eq!(SecretKey::read_into(&mut place, bytes), Err(error));
        assert!(place.is_none(), "a key is left after {error:?}");
    }
}

#[test]
fn breaking_a_signature_does_not_verify_another_message() {
    let secret_key = SecretKey::from_bytes(&small_secret(7)).unwrap();
    let signature = secret_key.sign(b"first", &[0; 32]).unwrap();
    assert_eq!(
        secret_key.public_key().verify(b"second", &signature),
        Err(VerificationError::EquationFails)
    );
}

#[test]
fn neutral_signing_is_deterministic_and_the_auxiliary_bytes_only_change_the_nonce() {
    let secret_key = SecretKey::from_bytes(&small_secret(9)).unwrap();
    let first = secret_key.sign(b"message", &[0; 32]).unwrap();
    let again = secret_key.sign(b"message", &[0; 32]).unwrap();
    assert_eq!(first, again);
    let other = secret_key.sign(b"message", &[1; 32]).unwrap();
    assert_ne!(first, other);
    assert_eq!(secret_key.public_key().verify(b"message", &other), Ok(()));
}

#[test]
fn inverse_every_signature_verifies_under_its_key() {
    let mut generator = SeededGenerator::new(0x2773);
    let mut curve = OpensslCurve::new();
    for message in [Vec::new(), integer_message(1), vec![0xab; 1_000]] {
        for _ in 0..50 {
            let secret_key =
                SecretKey::from_bytes(&random_secret(&mut generator, &mut curve)).unwrap();
            let mut auxiliary = [0; 32];
            generator.fill(&mut auxiliary);
            let signature = secret_key.sign(&message, &auxiliary).unwrap();
            let decoded_key = PublicKey::from_bytes(&secret_key.public_key().to_bytes()).unwrap();
            assert_eq!(decoded_key.verify(&message, &signature), Ok(()));
        }
    }
}

#[test]
fn derived_the_constant_time_multiplication_equals_the_variable_time_one() {
    let mut generator = SeededGenerator::new(0x2774);
    let mut curve = OpensslCurve::new();
    let zero_bits = PublicNumber::ZERO;
    let mut secrets = edge_secrets();
    for _ in 0..1_000 {
        secrets.push(random_secret(&mut generator, &mut curve));
    }
    for secret_bytes in secrets {
        let scalar = Scalar::from_bytes(&secret_bytes).unwrap();
        let constant_time = multiply_generator_secret(&scalar).unwrap();
        let variable_time = generator_minus_point(
            &PublicNumber::from_bytes(&secret_bytes),
            &zero_bits,
            &AffinePoint::GENERATOR,
        )
        .to_affine()
        .unwrap();
        assert!(constant_time.equals(&variable_time));
    }
}

/// `2^521 - n`, and `2n - 2^521`, which is even and is signed with n minus it: the sum of every digit but the
/// last is then the very point that the last digit adds, so the last addition is a doubling.
#[test]
fn derived_the_secrets_whose_last_addition_is_a_doubling_give_their_keys() {
    let mut curve = OpensslCurve::new();
    let order = BigNum::from_slice(&common::bytes_from_hex(ORDER_HEX)).unwrap();
    let mut two_to_the_521 = BigNum::new().unwrap();
    two_to_the_521
        .lshift(&BigNum::from_u32(1).unwrap(), 521)
        .unwrap();
    let mut odd_secret = BigNum::new().unwrap();
    odd_secret.checked_sub(&two_to_the_521, &order).unwrap();
    let mut even_secret = BigNum::new().unwrap();
    even_secret.checked_sub(&order, &odd_secret).unwrap();
    let padded_length = i32::try_from(SCALAR_BYTES).unwrap();
    for secret in [odd_secret, even_secret] {
        let secret_bytes: [u8; SCALAR_BYTES] = secret
            .to_vec_padded(padded_length)
            .unwrap()
            .try_into()
            .unwrap();
        let secret_key = SecretKey::from_bytes(&secret_bytes).unwrap();
        let expected = curve.multiply_generator(&secret);
        assert_eq!(secret_key.public_key().to_bytes(), curve.packed(&expected));
    }
}

/// The check of the signer refuses bytes of R that are not those of its point, and an s that is not below n, each
/// with its own error, as a faulty processor could give them.
#[test]
fn breaking_the_check_of_the_signer_refuses_what_its_point_does_not_give() {
    let secret_key = SecretKey::from_bytes(&small_secret(7)).unwrap();
    let public_key = secret_key.public_key();
    let message = b"the check of the signer";
    let parts = sign_parts(&secret_key, message, &[5; 32]).unwrap();
    let nonce_point = decode_point(&parts.nonce_point).unwrap();
    assert_eq!(
        check_own_signature(public_key, message, &parts, &nonce_point),
        Ok(())
    );
    assert_eq!(
        check_own_signature(public_key, message, &parts, &nonce_point.negate()),
        Err(VerificationError::EquationFails)
    );
    let mut other_bytes = parts.nonce_point;
    other_bytes[SCALAR_BYTES - 1] ^= 1;
    let with_other_bytes = SignatureParts {
        nonce_point: other_bytes,
        response: parts.response,
    };
    assert_eq!(
        check_own_signature(public_key, message, &with_other_bytes, &nonce_point),
        Err(VerificationError::EquationFails)
    );
    let with_too_large_response = SignatureParts {
        nonce_point: parts.nonce_point,
        response: common::bytes_from_hex(ORDER_HEX).try_into().unwrap(),
    };
    assert_eq!(
        check_own_signature(public_key, message, &with_too_large_response, &nonce_point),
        Err(VerificationError::ResponseNotBelowOrder)
    );
}

/// The signature that a signer makes when the bytes of R that it hashes and gives out are `nonce_bytes`:
/// `s = k + e d`, with the e of those bytes.
fn sign_over_nonce_bytes(
    secret: &Scalar,
    nonce: &Scalar,
    public_key: &PublicKey,
    message: &[u8],
    nonce_bytes: [u8; PUBLIC_KEY_BYTES],
) -> SignatureParts {
    let challenge_bytes = challenge(&nonce_bytes, &public_key.to_bytes(), message);
    let challenge_scalar = Scalar::from_bytes_reduced(&challenge_bytes);
    SignatureParts {
        nonce_point: nonce_bytes,
        response: nonce.add(&challenge_scalar.mul(secret)).to_bytes(),
    }
}

/// Whether `s G - e P` is this point R, whatever the bytes of R are.
fn equation_holds_on_the_point(
    public_key: &PublicKey,
    message: &[u8],
    parts: &SignatureParts,
    nonce_point: &AffinePoint,
) -> bool {
    let public_key_bytes = public_key.to_bytes();
    let challenge_bytes = challenge(&parts.nonce_point, &public_key_bytes, message);
    generator_minus_point(
        &PublicNumber::from_bytes(&parts.response),
        &PublicNumber::from_bytes(&challenge_bytes),
        &decode_point(&public_key_bytes).unwrap(),
    )
    .equals_affine(nonce_point)
}

/// A fault between the computation of R and the writing of its bytes: e and s follow from the wrong bytes, so the
/// equation still holds on the point, and only the comparison of the bytes refuses the signature. Beside a good
/// signature of the same nonce, it would give the secret key away.
#[test]
fn breaking_a_fault_in_the_bytes_of_r_before_they_are_hashed_gives_no_signature() {
    let secret_key = SecretKey::from_bytes(&small_secret(7)).unwrap();
    let public_key = secret_key.public_key();
    let secret = Scalar::from_bytes(&small_secret(7)).unwrap();
    let nonce = Scalar::from_bytes(&small_secret(11)).unwrap();
    let nonce_point = multiply_generator_secret(&nonce).unwrap();
    let message = b"the bytes of R";
    let right_bytes = encode_point(&nonce_point);

    let without_fault = sign_over_nonce_bytes(&secret, &nonce, public_key, message, right_bytes);
    assert_eq!(
        check_own_signature(public_key, message, &without_fault, &nonce_point),
        Ok(())
    );

    let one_bit_away = (0..PUBLIC_KEY_BYTES).map(|position| {
        let mut wrong_bytes = right_bytes;
        wrong_bytes[position] ^= 1;
        wrong_bytes
    });
    let opposite_point = encode_point(&nonce_point.negate());
    for wrong_bytes in one_bit_away.chain([opposite_point]) {
        let with_fault = sign_over_nonce_bytes(&secret, &nonce, public_key, message, wrong_bytes);
        assert!(equation_holds_on_the_point(
            public_key,
            message,
            &with_fault,
            &nonce_point
        ));
        assert_eq!(
            check_own_signature(public_key, message, &with_fault, &nonce_point),
            Err(VerificationError::EquationFails)
        );
    }
}

/// What the check of the signer accepts, the verifier accepts, and the other way round: on good signatures, and
/// on each of them with one bit of s changed.
#[test]
fn derived_the_check_of_the_signer_agrees_with_the_verifier() {
    let mut generator = SeededGenerator::new(0x2780);
    let mut curve = OpensslCurve::new();
    for round in 0..16 {
        let secret_key = SecretKey::from_bytes(&random_secret(&mut generator, &mut curve)).unwrap();
        let public_key = secret_key.public_key();
        let message = [u8::try_from(round).unwrap(); 48];
        let parts = sign_parts(&secret_key, &message, &[9; 32]).unwrap();
        let nonce_point = decode_point(&parts.nonce_point).unwrap();
        for is_changed in [false, true] {
            let mut response = parts.response;
            response[SCALAR_BYTES - 1 - round] ^= u8::from(is_changed);
            let checked = SignatureParts {
                nonce_point: parts.nonce_point,
                response,
            };
            let by_the_verifier = public_key.verify(&message, &checked.join());
            assert_eq!(
                check_own_signature(public_key, &message, &checked, &nonce_point),
                by_the_verifier
            );
            let expected = if is_changed {
                Err(VerificationError::EquationFails)
            } else {
                Ok(())
            };
            assert_eq!(by_the_verifier, expected);
        }
    }
}

#[test]
fn derived_printing_a_secret_key_shows_its_public_key_only() {
    let secret_key = SecretKey::from_bytes(&small_secret(3)).unwrap();
    let public_key = secret_key.public_key();
    let public_hex = common::hex_from_bytes(&public_key.to_bytes());
    assert_eq!(
        format!("{public_key:?}"),
        format!("PublicKey({public_hex})")
    );
    assert_eq!(
        format!("{secret_key:?}"),
        format!("SecretKey {{ public_key: {public_key:?}, .. }}")
    );
}

/// The bytes of a key, those it was made from: with them it signs the same, on another day.
#[test]
fn inverse_a_key_written_is_read_back_as_the_same_key() {
    for secret in [[1; 66], std::array::from_fn(|place| u8::from(place == 65))] {
        let secret_key = SecretKey::from_bytes(&secret).unwrap();
        let mut written = [0xff; 66];
        secret_key.write_to(&mut written).unwrap();
        assert_eq!(written, secret);

        let read_back = SecretKey::from_bytes(&written).unwrap();
        assert_eq!(
            read_back.sign(b"message", &[2; 32]),
            secret_key.sign(b"message", &[2; 32])
        );
    }
}

/// A map finds a key among those of the same hash: this looks at the hash itself, and at `<`.
#[test]
fn derived_public_keys_are_hashed_and_compared_by_their_bytes() {
    let [first, second] = [1, 2].map(|value| {
        let secret_key = SecretKey::from_bytes(&small_secret(value)).unwrap();
        *secret_key.public_key()
    });
    let hash_of = |key: PublicKey| BuildHasherDefault::<DefaultHasher>::default().hash_one(key);
    assert_ne!(hash_of(first), hash_of(second));
    assert_eq!(first < second, first.to_bytes() < second.to_bytes());
    assert_eq!(second < first, second.to_bytes() < first.to_bytes());
}

/// A server looks its customer up by their key: read twice from the same bytes, it is the same one.
#[test]
fn derived_a_public_key_finds_its_owner_in_a_map() {
    let keys: Vec<PublicKey> = (1..=20)
        .map(|value| {
            *SecretKey::from_bytes(&small_secret(value))
                .unwrap()
                .public_key()
        })
        .collect();
    let by_hash: HashMap<PublicKey, usize> = keys.iter().copied().zip(0..).collect();
    let by_order: BTreeMap<PublicKey, usize> = keys.iter().copied().zip(0..).collect();
    for (owner, key) in keys.iter().enumerate() {
        let read_again = PublicKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(
            (by_hash[&read_again], by_order[&read_again]),
            (owner, owner)
        );
    }
    let in_order: Vec<_> = by_order.keys().map(PublicKey::to_bytes).collect();
    assert!(in_order.is_sorted());
}
