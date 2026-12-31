// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Verification against the reference verifier and signer built on OpenSSL's arithmetic
//! (`tests/common/mod.rs`), and every refusal with its exact error.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    FieldElement, SCALAR_BYTES, Scalar, SignatureParts, challenge, encode_point,
    multiply_generator_secret,
};
use bitcoin2050_p521_schnorr::{
    PublicKey, PublicKeyError, SIGNATURE_BYTES, SecretKey, VerificationError,
};
use common::{OpensslCurve, SeededGenerator, hex_from_bytes};
use openssl::bn::BigNum;

/// Signatures per differential test.
const SIGNATURE_DRAWS: usize = 10_000;

/// The order n, big-endian (SEC 2 v2.0, section 2.6.1).
const ORDER_HEX: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// A signing case drawn from the generator: secret, auxiliary bytes and message.
struct SigningCase {
    secret: BigNum,
    auxiliary: [u8; 32],
    message: Vec<u8>,
}

fn draw_case(generator: &mut SeededGenerator, curve: &mut OpensslCurve) -> SigningCase {
    let mut secret_bytes = [0; SCALAR_BYTES];
    generator.fill(&mut secret_bytes);
    let mut secret = curve.reduce(&secret_bytes);
    if secret.num_bits() == 0 {
        secret = BigNum::from_u32(1).unwrap();
    }
    let mut auxiliary = [0; 32];
    generator.fill(&mut auxiliary);
    let message_length = usize::try_from(generator.next_word() % 100).unwrap();
    let mut message = vec![0; message_length];
    generator.fill(&mut message);
    SigningCase {
        secret,
        auxiliary,
        message,
    }
}

/// A valid signature by the reference, with its key.
fn reference_signature(
    generator: &mut SeededGenerator,
    curve: &mut OpensslCurve,
) -> ([u8; 66], Vec<u8>, [u8; SIGNATURE_BYTES]) {
    let case = draw_case(generator, curve);
    let public_point = curve.multiply_generator(&case.secret);
    let public_key = curve.packed(&public_point);
    let signature = curve.sign(&case.secret, &case.auxiliary, &case.message);
    (public_key, case.message, signature)
}

/// A first wire byte with its reserved bits cleared.
fn with_reserved_bits_cleared(mut wire: [u8; SIGNATURE_BYTES]) -> [u8; SIGNATURE_BYTES] {
    wire[0] &= !0x7c;
    wire
}

#[test]
fn passing_signatures_of_the_reference_verify_with_ours() {
    let mut generator = SeededGenerator::new(0x2731);
    let mut curve = OpensslCurve::new();
    for _ in 0..SIGNATURE_DRAWS {
        let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
        assert!(curve.verify(&public_key, &message, &signature));
        let key = PublicKey::from_bytes(&public_key).unwrap();
        assert_eq!(
            key.verify(&message, &signature),
            Ok(()),
            "{}",
            hex_from_bytes(&signature)
        );
    }
}

#[test]
fn passing_our_verdict_equals_the_reference_on_altered_signatures() {
    let mut generator = SeededGenerator::new(0x2732);
    let mut curve = OpensslCurve::new();
    let mut accepted = 0;
    for _ in 0..SIGNATURE_DRAWS {
        let (public_key, message, mut signature) = reference_signature(&mut generator, &mut curve);
        let bit = usize::try_from(generator.next_word() % (8 * SIGNATURE_BYTES as u64)).unwrap();
        signature[bit / 8] ^= 1 << (bit % 8);
        let theirs = curve.verify(&public_key, &message, &signature);
        let key = PublicKey::from_bytes(&public_key).unwrap();
        let ours = key.verify(&message, &signature);
        assert_eq!(ours.is_ok(), theirs, "bit {bit}: {ours:?}");
        accepted += usize::from(theirs);
    }
    // Flipping a bit never leaves a valid signature.
    assert_eq!(accepted, 0);
}

#[test]
fn breaking_each_malformed_signature_has_its_exact_error() {
    let mut generator = SeededGenerator::new(0x2733);
    let mut curve = OpensslCurve::new();
    let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
    let key = PublicKey::from_bytes(&public_key).unwrap();

    assert_eq!(
        key.verify(&message, &signature[..130]),
        Err(VerificationError::WrongSignatureLength { length: 130 })
    );
    let mut reserved = signature;
    reserved[0] |= 0x10;
    assert_eq!(
        key.verify(&message, &reserved),
        Err(VerificationError::SignatureReservedBitsSet {
            first_byte: reserved[0]
        })
    );

    // x(R) = 2^521 - 1 = p: bit 0 of the first byte and all 65 following bytes set.
    let mut nonce_at_prime = with_reserved_bits_cleared(signature);
    nonce_at_prime[0] |= 0x01;
    nonce_at_prime[1..66].fill(0xff);
    assert_eq!(
        key.verify(&message, &nonce_at_prime),
        Err(VerificationError::NonceCoordinateNotBelowPrime)
    );

    // s = n exactly: bit 1 of the first byte holds the response's bit 520.
    let order = common::bytes_from_hex(ORDER_HEX);
    let mut response_at_order = signature;
    response_at_order[0] |= 0x02;
    response_at_order[66..].copy_from_slice(&order[1..]);
    assert_eq!(
        key.verify(&message, &response_at_order),
        Err(VerificationError::ResponseNotBelowOrder)
    );

    let mut nonce_off_curve = signature;
    let off_curve_x = first_x_off_the_curve();
    nonce_off_curve[0] = (signature[0] & 0x02) | off_curve_x[0];
    nonce_off_curve[1..66].copy_from_slice(&off_curve_x[1..]);
    assert_eq!(
        key.verify(&message, &nonce_off_curve),
        Err(VerificationError::NonceNotOnCurve)
    );

    let mut other_message = message.clone();
    other_message.push(0);
    assert_eq!(
        key.verify(&other_message, &signature),
        Err(VerificationError::EquationFails)
    );
}

/// The documentation gives the order of the refusals: the two numbers, then the point. An s of n beside an x that no
/// point has is refused for its s.
#[test]
fn breaking_the_number_of_a_signature_is_refused_before_its_point() {
    let mut generator = SeededGenerator::new(0x2737);
    let mut curve = OpensslCurve::new();
    let (public_key, message, _) = reference_signature(&mut generator, &mut curve);
    let key = PublicKey::from_bytes(&public_key).unwrap();
    let mut signature = [0; SIGNATURE_BYTES];
    signature[..66].copy_from_slice(&first_x_off_the_curve());
    assert_eq!(
        key.verify(&message, &signature),
        Err(VerificationError::NonceNotOnCurve)
    );
    signature[0] |= 0x02;
    signature[66..].copy_from_slice(&common::bytes_from_hex(ORDER_HEX)[1..]);
    assert_eq!(
        key.verify(&message, &signature),
        Err(VerificationError::ResponseNotBelowOrder)
    );
}

/// Every refusal of 66 bytes that are not a key.
#[test]
fn breaking_each_malformed_public_key_has_its_exact_error() {
    let mut generator = SeededGenerator::new(0x2736);
    let mut curve = OpensslCurve::new();
    let (public_key, _, _) = reference_signature(&mut generator, &mut curve);
    for reserved_bit in [0x02, 0x04, 0x08, 0x10, 0x20, 0x40] {
        let mut reserved = public_key;
        reserved[0] |= reserved_bit;
        assert_eq!(
            PublicKey::from_bytes(&reserved),
            Err(PublicKeyError::ReservedBitsSet {
                first_byte: reserved[0]
            })
        );
    }
    // x = 2^521 - 1 = p.
    let mut coordinate_at_prime = [0xff; 66];
    coordinate_at_prime[0] = 0x01;
    assert_eq!(
        PublicKey::from_bytes(&coordinate_at_prime),
        Err(PublicKeyError::CoordinateNotBelowPrime)
    );
    assert_eq!(
        PublicKey::from_bytes(&first_x_off_the_curve()),
        Err(PublicKeyError::NotOnCurve)
    );
}

/// A good signature or a good key followed by one more byte, which would be a second form of it.
#[test]
fn breaking_one_byte_too_many_is_refused() {
    let mut generator = SeededGenerator::new(0x2734);
    let mut curve = OpensslCurve::new();
    let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
    let key = PublicKey::from_bytes(&public_key).unwrap();
    let longer_signature = [&signature[..], &[0]].concat();
    assert_eq!(
        key.verify(&message, &longer_signature),
        Err(VerificationError::WrongSignatureLength { length: 132 })
    );
    let longer_key = [&public_key[..], &[0]].concat();
    assert_eq!(
        PublicKey::from_bytes(&longer_key),
        Err(PublicKeyError::WrongLength { length: 67 })
    );
}

/// A signer writes -R in the place of R, and answers for it: the equation gives a point that has the x of
/// the signature and not its y.
#[test]
fn breaking_the_opposite_of_the_nonce_point_fails_the_equation() {
    let mut generator = SeededGenerator::new(0x2735);
    let mut draw_scalar = || {
        let mut bytes = [0; SCALAR_BYTES];
        generator.fill(&mut bytes);
        Scalar::from_bytes_reduced(&bytes)
    };
    let (secret, nonce) = (draw_scalar(), draw_scalar());
    let secret_key = SecretKey::from_bytes(&secret.to_bytes()).unwrap();
    let public_key = secret_key.public_key();
    let mut nonce_point = encode_point(&multiply_generator_secret(&nonce).unwrap());
    nonce_point[0] ^= 0x80;
    let challenge_bytes = challenge(&nonce_point, &public_key.to_bytes(), b"message");
    let product = Scalar::from_bytes_reduced(&challenge_bytes).mul(&secret);
    let signature = SignatureParts {
        nonce_point,
        response: nonce.add(&product).to_bytes(),
    };
    assert_eq!(
        public_key.verify(b"message", &signature.join()),
        Err(VerificationError::EquationFails)
    );
}

/// The smallest x that is not the x coordinate of a curve point, encoded.
fn first_x_off_the_curve() -> [u8; 66] {
    for candidate in 1..1_000 {
        let x_coordinate = FieldElement::from_small(candidate);
        let encoding = x_coordinate.to_bytes();
        if bitcoin2050_p521_schnorr::hazmat::decode_point(&encoding).is_err() {
            return encoding;
        }
    }
    panic!("half of all x are off the curve")
}

#[test]
fn breaking_a_signature_under_another_key_fails_the_equation() {
    let mut generator = SeededGenerator::new(0x2734);
    let mut curve = OpensslCurve::new();
    let (_, message, signature) = reference_signature(&mut generator, &mut curve);
    let (other_key, _, _) = reference_signature(&mut generator, &mut curve);
    let key = PublicKey::from_bytes(&other_key).unwrap();
    assert_eq!(
        key.verify(&message, &signature),
        Err(VerificationError::EquationFails)
    );
}

/// The draft asks only s < n: s = 0 is not refused for its value, the equation decides, as in the C.
#[test]
fn neutral_a_response_of_zero_goes_to_the_equation() {
    let mut generator = SeededGenerator::new(0x2737);
    let mut curve = OpensslCurve::new();
    let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
    let key = PublicKey::from_bytes(&public_key).unwrap();
    // Bit 1 of the first byte is bit 520 of the response; its 65 lower bytes follow the nonce point.
    let mut zero_response = signature;
    zero_response[0] &= !0x02;
    zero_response[66..].fill(0);
    assert_eq!(
        key.verify(&message, &zero_response),
        Err(VerificationError::EquationFails)
    );
}

#[test]
fn neutral_verifying_again_gives_the_same_verdict() {
    let mut generator = SeededGenerator::new(0x2735);
    let mut curve = OpensslCurve::new();
    for _ in 0..100 {
        let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
        let key = PublicKey::from_bytes(&public_key).unwrap();
        let first = key.verify(&message, &signature);
        assert_eq!(key.verify(&message, &signature), first);
        assert_eq!(first, Ok(()));
    }
}

#[test]
fn inverse_the_split_signature_rejoins_to_the_same_bytes() {
    let mut generator = SeededGenerator::new(0x2736);
    let mut curve = OpensslCurve::new();
    for _ in 0..100 {
        let (_, _, signature) = reference_signature(&mut generator, &mut curve);
        let rejoined = SignatureParts::split(&signature).join();
        assert_eq!(rejoined, signature);
    }
}

#[test]
fn derived_a_response_with_bit_520_set_round_trips_through_the_wire() {
    // About half of all responses have bit 520 set: both must verify.
    let mut generator = SeededGenerator::new(0x2737);
    let mut curve = OpensslCurve::new();
    let mut high_bit_seen = [false, false];
    for _ in 0..200 {
        let (public_key, message, signature) = reference_signature(&mut generator, &mut curve);
        high_bit_seen[usize::from((signature[0] >> 1) & 1)] = true;
        let key = PublicKey::from_bytes(&public_key).unwrap();
        assert_eq!(key.verify(&message, &signature), Ok(()));
    }
    assert_eq!(high_bit_seen, [true, true]);
}
