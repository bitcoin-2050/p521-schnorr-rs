// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The joint signatures (`docs/musig2.md`), against the reference written in Python and against
//! themselves.

#![cfg(feature = "musig2")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, ORDER_BYTES, PublicSum, Scalar, SignatureParts, hash_fields,
    multiply_generator_secret, scalar_from_draw,
};
use bitcoin2050_p521_schnorr::musig2::{
    CombineError, Group, GroupError, NonceError, NoncePurpose, PublicNonce, PublicNonceError,
    SecretNonce, Session, SessionError, ShareError, SignatureShare, sort_keys,
};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, VerificationError};
use common::SeededGenerator;

const LARGEST_GROUP: usize = 12;
/// In the first byte of a point: the parity of y.
const PARITY_BIT: u8 = 0x80;
const MESSAGE: &[u8] = b"a message that everybody signs";

fn draw_scalar(generator: &mut SeededGenerator) -> (Scalar, [u8; 66]) {
    let mut bytes = [0; 66];
    generator.fill(&mut bytes);
    let scalar = scalar_from_draw(&mut bytes);
    let canonical = scalar.to_bytes();
    (scalar, canonical)
}

fn draw_keys(seed: u64, count: usize) -> Vec<SecretKey> {
    let mut generator = SeededGenerator::new(seed);
    (0..count)
        .map(|_| SecretKey::from_bytes(&draw_scalar(&mut generator).1).unwrap())
        .collect()
}

fn public_keys(secret_keys: &[SecretKey]) -> Vec<PublicKey> {
    secret_keys.iter().map(|key| *key.public_key()).collect()
}

fn small_number(value: u8) -> [u8; 66] {
    let mut bytes = [0; 66];
    bytes[65] = value;
    bytes
}

/// A nonce for each member, all of them knowing the message.
fn draw_nonces(secret_keys: &[SecretKey], group: &Group<'_>, message: &[u8]) -> Vec<SecretNonce> {
    let mut fresh_byte = 0;
    secret_keys
        .iter()
        .map(|secret_key| {
            fresh_byte += 1;
            let purpose = NoncePurpose::Message { group, message };
            SecretNonce::generate(secret_key, purpose, &mut [fresh_byte; 32]).unwrap()
        })
        .collect()
}

fn publish(secret_nonces: &[SecretNonce]) -> Vec<PublicNonce> {
    secret_nonces
        .iter()
        .map(SecretNonce::public_nonce)
        .collect()
}

fn sign_all(
    session: &Session<'_>,
    secret_nonces: &mut [SecretNonce],
    secret_keys: &[SecretKey],
) -> Vec<SignatureShare> {
    secret_nonces
        .iter_mut()
        .zip(secret_keys)
        .map(|(secret_nonce, secret_key)| session.sign_share(secret_nonce, secret_key).unwrap())
        .collect()
}

/// A line of `joint_signatures.txt`.
struct Vector {
    name: String,
    modes: Vec<u8>,
    secret_keys: Vec<SecretKey>,
    fresh: Vec<[u8; 32]>,
    tweaks: Vec<[u8; 66]>,
    message: Vec<u8>,
    joint_key: Vec<u8>,
    public_nonces: Vec<PublicNonce>,
    shares: Vec<SignatureShare>,
    signature: Vec<u8>,
}

/// The values of a field that holds several of the same length.
fn split<const LENGTH: usize>(bytes: &[u8]) -> Vec<[u8; LENGTH]> {
    let (values, rest) = bytes.as_chunks();
    assert_eq!(rest, []);
    values.to_vec()
}

/// The sessions of the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    include_str!("data/joint_signatures.txt")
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
                modes: bytes(),
                secret_keys: split::<66>(&bytes())
                    .iter()
                    .map(|secret| SecretKey::from_bytes(secret).unwrap())
                    .collect(),
                fresh: split(&bytes()),
                tweaks: split(&bytes()),
                message: bytes(),
                joint_key: bytes(),
                public_nonces: split(&bytes())
                    .into_iter()
                    .map(PublicNonce::from_bytes)
                    .collect(),
                shares: split(&bytes())
                    .into_iter()
                    .map(SignatureShare::from_bytes)
                    .collect(),
                signature: bytes(),
            }
        })
        .collect()
}

#[test]
fn passing_every_session_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 16);
    for vector in vectors {
        let name = &vector.name;
        let keys = public_keys(&vector.secret_keys);
        let mut group = Group::from_keys(&keys).unwrap();
        for tweak in &vector.tweaks {
            group = group.add_raw_tweak(tweak).unwrap();
        }
        assert_eq!(
            group.public_key().to_bytes().to_vec(),
            vector.joint_key,
            "{name}"
        );
        let mut secret_nonces = Vec::new();
        for (place, mode) in vector.modes.iter().enumerate() {
            let purpose = match mode {
                b'm' => NoncePurpose::Message {
                    group: &group,
                    message: &vector.message,
                },
                b'g' => NoncePurpose::Group(&group),
                _ => NoncePurpose::AnyGroup,
            };
            let mut fresh = vector.fresh[place];
            let secret_key = &vector.secret_keys[place];
            secret_nonces.push(SecretNonce::generate(secret_key, purpose, &mut fresh).unwrap());
        }
        let public_nonces = publish(&secret_nonces);
        assert_eq!(public_nonces, vector.public_nonces, "{name}");
        let session = Session::start(&group, &public_nonces, &vector.message).unwrap();
        let shares = sign_all(&session, &mut secret_nonces, &vector.secret_keys);
        assert_eq!(shares, vector.shares, "{name}");
        for (place, share) in shares.iter().enumerate() {
            assert_eq!(session.verify_share(place, share), Ok(()), "{name}");
        }
        assert_eq!(
            session.combine(&shares).unwrap().to_vec(),
            vector.signature,
            "{name}"
        );
    }
}

#[test]
fn passing_every_size_of_group_makes_an_ordinary_signature() {
    for member_count in 2..=LARGEST_GROUP {
        let secret_keys = draw_keys(800 + u64::try_from(member_count).unwrap(), member_count);
        let keys = public_keys(&secret_keys);
        let group = Group::from_keys(&keys).unwrap();
        assert_eq!(group.members(), keys);
        let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
        let public_nonces = publish(&secret_nonces);
        let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
        let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
        let signature = session.combine(&shares).unwrap();
        assert_eq!(group.public_key().verify(MESSAGE, &signature), Ok(()));
    }
}

#[test]
fn breaking_each_refusal_of_a_group_has_its_error() {
    let mut keys = public_keys(&draw_keys(820, 4));
    for member_count in 0..2 {
        assert_eq!(
            Group::from_keys(&keys[..member_count]).unwrap_err(),
            GroupError::TooFewMembers
        );
    }
    keys[2] = keys[0];
    assert_eq!(
        Group::from_keys(&keys).unwrap_err(),
        GroupError::DuplicateKey { index: 2 }
    );
}

/// `a_1 d_1 + d_2 + a_3 d_3 + ...`, computed apart from the module: only a test knows it.
fn joint_secret(secrets: &[[u8; 66]], keys: &[PublicKey]) -> Scalar {
    let list: Vec<u8> = keys.iter().flat_map(PublicKey::to_bytes).collect();
    let list_hash: [u8; 64] = hash_fields(b"musig/list", &[&list]);
    let mut total = Scalar::ZERO;
    for (place, (secret, key)) in secrets.iter().zip(keys).enumerate() {
        let mut draw = hash_fields(b"musig/weight", &[&list_hash, &key.to_bytes()]);
        let weight = if place == 1 {
            Scalar::ONE
        } else {
            scalar_from_draw(&mut draw)
        };
        total = total.add(&weight.mul(&Scalar::from_bytes(secret).unwrap()));
    }
    total
}

fn draw_secrets(seed: u64, count: usize) -> Vec<[u8; 66]> {
    let mut generator = SeededGenerator::new(seed);
    (0..count).map(|_| draw_scalar(&mut generator).1).collect()
}

#[test]
fn breaking_each_refusal_of_a_tweak_has_its_error() {
    let secrets = draw_secrets(821, 3);
    let keys = public_keys(&draw_keys(821, 3));
    let group = Group::from_keys(&keys).unwrap();
    assert_eq!(
        group.add_raw_tweak(&ORDER_BYTES).unwrap_err(),
        GroupError::TweakNotBelowOrder
    );
    let opposite = joint_secret(&secrets, &keys).negate().to_bytes();
    assert_eq!(
        group.add_raw_tweak(&opposite).unwrap_err(),
        GroupError::TweakCancelsTheKey
    );
}

#[test]
fn breaking_random_bytes_make_one_nonce() {
    let secret_keys = draw_keys(830, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let purposes = [
        NoncePurpose::Message {
            group: &group,
            message: MESSAGE,
        },
        NoncePurpose::Group(&group),
        NoncePurpose::AnyGroup,
    ];
    for purpose in purposes {
        let mut fresh = [7; 32];
        let mut place = None;
        SecretNonce::generate_into(&mut place, &secret_keys[0], purpose, &mut fresh).unwrap();
        assert_eq!(fresh, [0; 32]);
        assert_eq!(
            SecretNonce::generate_into(&mut place, &secret_keys[0], purpose, &mut fresh),
            Err(NonceError::FreshBytesAreZero)
        );
        assert!(place.is_none());
    }
}

#[test]
fn breaking_a_stranger_draws_and_signs_nothing() {
    let secret_keys = draw_keys(831, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys[..2]).unwrap();
    let stranger = &secret_keys[2];
    let purposes = [
        NoncePurpose::Message {
            group: &group,
            message: MESSAGE,
        },
        NoncePurpose::Group(&group),
    ];
    for purpose in purposes {
        let mut fresh = [9; 32];
        assert_eq!(
            SecretNonce::generate(stranger, purpose, &mut fresh).unwrap_err(),
            NonceError::NotAMember
        );
        // The bytes were read: they are not given back.
        assert_eq!(fresh, [0; 32]);
    }
    let public_nonces = publish(&draw_nonces(&secret_keys[..2], &group, MESSAGE));
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let mut nonce = SecretNonce::generate(stranger, NoncePurpose::AnyGroup, &mut [9; 32]).unwrap();
    assert_eq!(
        session.sign_share(&mut nonce, stranger),
        Err(ShareError::NotAMember)
    );
    assert!(nonce.is_used());
}

/// The bytes of an x coordinate that no point has, found by trying the first numbers.
fn coordinate_without_a_point() -> [u8; 66] {
    (1..=u8::MAX)
        .map(small_number)
        .find(|bytes| PublicKey::from_bytes(bytes).is_err())
        .unwrap()
}

#[test]
fn breaking_each_refusal_of_a_session_names_the_member() {
    let secret_keys = draw_keys(840, 4);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let public_nonces = publish(&draw_nonces(&secret_keys, &group, MESSAGE));
    let refusal = |nonces: &[PublicNonce]| Session::start(&group, nonces, MESSAGE).unwrap_err();

    assert_eq!(
        refusal(&public_nonces[..3]),
        SessionError::WrongCount { count: 3 }
    );
    let mut five_nonces = public_nonces.clone();
    five_nonces.push(public_nonces[0]);
    assert_eq!(refusal(&five_nonces), SessionError::WrongCount { count: 5 });
    let mut changed = public_nonces.clone();
    changed[2] = changed[1];
    assert_eq!(
        refusal(&changed),
        SessionError::DuplicatePublicNonce { index: 2 }
    );

    // Each half of the nonce is read.
    for start in [0, 66] {
        let original = public_nonces[2].to_bytes();
        let mut with_a_reserved_bit = original;
        with_a_reserved_bit[start] |= 0x40;
        let mut with_the_prime = original;
        with_the_prime[start..start + 66].fill(0xff);
        with_the_prime[start] = 0x01;
        let mut off_the_curve = original;
        off_the_curve[start..start + 66].copy_from_slice(&coordinate_without_a_point());
        let cases = [
            (
                with_a_reserved_bit,
                PublicNonceError::ReservedBitsSet {
                    first_byte: with_a_reserved_bit[start],
                },
            ),
            (with_the_prime, PublicNonceError::CoordinateNotBelowPrime),
            (off_the_curve, PublicNonceError::NotOnCurve),
        ];
        for (bytes, error) in cases {
            changed[2] = PublicNonce::from_bytes(bytes);
            assert_eq!(
                refusal(&changed),
                SessionError::BadPublicNonce { index: 2, error }
            );
        }
    }
}

/// The last to speak may choose a nonce that cancels the others.
#[test]
fn breaking_nonces_that_cancel_are_refused() {
    let secret_keys = draw_keys(841, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let public_nonces = publish(&draw_nonces(&secret_keys, &group, MESSAGE));
    for start in [0, 66] {
        let mut last = public_nonces[1].to_bytes();
        last[start..start + 66].copy_from_slice(&public_nonces[0].to_bytes()[start..start + 66]);
        last[start] ^= 0x80;
        let nonces = [public_nonces[0], PublicNonce::from_bytes(last)];
        assert_eq!(
            Session::start(&group, &nonces, MESSAGE).unwrap_err(),
            SessionError::NoncesCancel
        );
    }
}

#[test]
fn breaking_a_nonce_signs_once() {
    let secret_keys = draw_keys(850, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    assert!(!secret_nonces[0].is_used());
    session
        .sign_share(&mut secret_nonces[0], &secret_keys[0])
        .unwrap();
    assert!(secret_nonces[0].is_used());
    assert_eq!(
        session.sign_share(&mut secret_nonces[0], &secret_keys[0]),
        Err(ShareError::NonceAlreadyUsed)
    );
}

#[test]
fn breaking_a_refused_share_costs_its_nonce() {
    let secret_keys = draw_keys(851, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();

    // The key of another member.
    assert_eq!(
        session.sign_share(&mut secret_nonces[1], &secret_keys[2]),
        Err(ShareError::NonceOfAnotherKey)
    );
    assert_eq!(
        session.sign_share(&mut secret_nonces[1], &secret_keys[1]),
        Err(ShareError::NonceAlreadyUsed)
    );

    // Another public nonce at the place of the signer.
    let mut changed = public_nonces[2].to_bytes();
    changed[..66].copy_from_slice(&public_nonces[0].to_bytes()[..66]);
    let other_nonces = [
        public_nonces[0],
        public_nonces[1],
        PublicNonce::from_bytes(changed),
    ];
    let other_session = Session::start(&group, &other_nonces, MESSAGE).unwrap();
    assert_eq!(
        other_session.sign_share(&mut secret_nonces[2], &secret_keys[2]),
        Err(ShareError::NonceNotInTheSession)
    );
    assert!(secret_nonces[2].is_used());
}

/// The second point of a public nonce changed in the list alone: the session does not have the nonce of the signer.
#[test]
fn breaking_a_nonce_whose_second_point_differs_is_not_in_the_session() {
    let secret_keys = draw_keys(859, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let mut public_nonces = publish(&secret_nonces);
    let mut changed = public_nonces[0].to_bytes();
    changed[66] ^= PARITY_BIT;
    public_nonces[0] = PublicNonce::from_bytes(changed);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    assert_eq!(
        session.sign_share(&mut secret_nonces[0], &secret_keys[0]),
        Err(ShareError::NonceNotInTheSession)
    );
    assert!(secret_nonces[0].is_used());
}

#[test]
fn breaking_a_nonce_keeps_to_its_group_and_message() {
    let secret_keys = draw_keys(852, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let tweaked = group.add_raw_tweak(&small_number(1)).unwrap();
    let smaller = Group::from_keys(&keys[..2]).unwrap();
    let purposes = [
        NoncePurpose::Message {
            group: &group,
            message: MESSAGE,
        },
        NoncePurpose::Group(&group),
    ];
    for purpose in purposes {
        for other_group in [&tweaked, &smaller] {
            let members = other_group.members().len();
            let mut nonce = SecretNonce::generate(&secret_keys[0], purpose, &mut [5; 32]).unwrap();
            let mut nonces = publish(&draw_nonces(&secret_keys[..members], other_group, MESSAGE));
            nonces[0] = nonce.public_nonce();
            let session = Session::start(other_group, &nonces, MESSAGE).unwrap();
            assert_eq!(
                session.sign_share(&mut nonce, &secret_keys[0]),
                Err(ShareError::NonceOfAnotherGroup)
            );
            assert!(nonce.is_used());
        }
    }
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, b"another message").unwrap();
    assert_eq!(
        session.sign_share(&mut secret_nonces[0], &secret_keys[0]),
        Err(ShareError::NonceOfAnotherMessage)
    );
}

#[test]
fn breaking_a_failing_memory_gives_no_share() {
    let mut secret_keys = draw_keys(856, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    secret_keys[0].damage();
    assert_eq!(
        session.sign_share(&mut secret_nonces[0], &secret_keys[0]),
        Err(ShareError::SelfVerificationFailed)
    );
    assert!(secret_nonces[0].is_used());
}

#[test]
fn breaking_a_bad_share_names_its_member() {
    let secret_keys = draw_keys(860, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);

    let mut with_a_bit_changed = shares[1].to_bytes();
    with_a_bit_changed[40] ^= 1;
    let invalid = CombineError::ShareInvalid { index: 1 };
    let cases = [
        (with_a_bit_changed, invalid),
        ([0; 66], invalid),
        (shares[2].to_bytes(), invalid),
        (ORDER_BYTES, CombineError::ShareNotBelowOrder { index: 1 }),
    ];
    for (bytes, error) in cases {
        let mut changed = shares.clone();
        changed[1] = SignatureShare::from_bytes(bytes);
        assert_eq!(session.verify_share(1, &changed[1]), Err(error));
        assert_eq!(session.combine(&changed), Err(error));
    }
    assert_eq!(
        session.verify_share(3, &shares[0]),
        Err(CombineError::NoSuchMember { index: 3 })
    );
    assert_eq!(
        session.combine(&shares[..2]),
        Err(CombineError::WrongCount { count: 2 })
    );
    assert!(session.combine(&shares).is_ok());
}

/// One more in a share and one less in another: the signature would be good, the shares are not.
#[test]
fn breaking_two_errors_that_cancel_are_seen() {
    let secret_keys = draw_keys(861, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
    let moved = |share: &SignatureShare, step: &Scalar| {
        let scalar = Scalar::from_bytes(&share.to_bytes()).unwrap();
        SignatureShare::from_bytes(scalar.add(step).to_bytes())
    };
    let changed = [
        moved(&shares[0], &Scalar::ONE),
        moved(&shares[1], &Scalar::ONE.negate()),
    ];
    assert_eq!(
        session.combine(&changed),
        Err(CombineError::ShareInvalid { index: 0 })
    );
}

#[test]
fn breaking_the_joint_signature_is_of_its_message_and_group_only() {
    let secret_keys = draw_keys(862, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
    let signature = session.combine(&shares).unwrap();
    let equation_fails = Err(VerificationError::EquationFails);
    assert_eq!(
        group.public_key().verify(b"another", &signature),
        equation_fails
    );
    assert_eq!(keys[0].verify(MESSAGE, &signature), equation_fails);
}

#[test]
fn neutral_a_member_signs_whatever_the_others_knew() {
    let secret_keys = draw_keys(870, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let purposes = [
        NoncePurpose::Message {
            group: &group,
            message: b"",
        },
        NoncePurpose::Group(&group),
        NoncePurpose::AnyGroup,
    ];
    let mut secret_nonces = Vec::new();
    for (secret_key, purpose) in secret_keys.iter().zip(purposes) {
        secret_nonces.push(SecretNonce::generate(secret_key, purpose, &mut [1; 32]).unwrap());
    }
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, b"").unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
    let signature = session.combine(&shares).unwrap();
    assert_eq!(group.public_key().verify(b"", &signature), Ok(()));
}

#[test]
fn neutral_a_tweak_of_zero_and_the_way_of_drawing_change_nothing() {
    let secret_keys = draw_keys(871, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let same_group = group.add_raw_tweak(&[0; 66]).unwrap();
    assert_eq!(group.public_key(), same_group.public_key());

    let purpose = NoncePurpose::Group(&group);
    let by_value = SecretNonce::generate(&secret_keys[0], purpose, &mut [4; 32]).unwrap();
    let mut place = None;
    SecretNonce::generate_into(&mut place, &secret_keys[0], purpose, &mut [4; 32]).unwrap();
    assert_eq!(by_value.public_nonce(), place.unwrap().public_nonce());
}

#[test]
fn inverse_sorting_undoes_any_order() {
    let keys = public_keys(&draw_keys(880, 5));
    let mut sorted = keys.clone();
    sort_keys(&mut sorted);
    assert!(sorted.is_sorted_by_key(PublicKey::to_bytes));
    let sorted_key = *Group::from_keys(&sorted).unwrap().public_key();
    // The keys were drawn out of order, and the order changes the joint key.
    assert_ne!(*Group::from_keys(&keys).unwrap().public_key(), sorted_key);
    for shift in 1..5 {
        let mut turned = keys.clone();
        turned.rotate_left(shift);
        sort_keys(&mut turned);
        assert_eq!(*Group::from_keys(&turned).unwrap().public_key(), sorted_key);
    }
}

#[test]
fn inverse_a_tweak_and_its_opposite_give_the_joint_key_back() {
    let keys = public_keys(&draw_keys(881, 2));
    let group = Group::from_keys(&keys).unwrap();
    let (tweak, tweak_bytes) = draw_scalar(&mut SeededGenerator::new(882));
    let tweaked = group.add_raw_tweak(&tweak_bytes).unwrap();
    assert_ne!(tweaked.public_key(), group.public_key());
    let back = tweaked.add_raw_tweak(&tweak.negate().to_bytes()).unwrap();
    assert_eq!(back.public_key(), group.public_key());
}

/// The number of the signature, less the share of a member, is the share of the other.
#[test]
fn inverse_a_signature_of_two_gives_a_share_back() {
    let secret_keys = draw_keys(883, 2);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
    let parts = SignatureParts::split(&session.combine(&shares).unwrap());
    let response = Scalar::from_bytes(&parts.response).unwrap();
    let first_share = Scalar::from_bytes(&shares[0].to_bytes()).unwrap();
    assert_eq!(
        response.add(&first_share.negate()).to_bytes(),
        shares[1].to_bytes()
    );
}

#[test]
fn derived_the_joint_key_is_the_one_of_the_joint_secret() {
    let secrets = draw_secrets(890, 6);
    let keys = public_keys(&draw_keys(890, 6));
    let group = Group::from_keys(&keys).unwrap();
    let tweak = small_number(123);
    let tweaked = group.add_raw_tweak(&tweak).unwrap();
    let secret = joint_secret(&secrets, &keys);
    let joint_key = SecretKey::from_bytes(&secret.to_bytes()).unwrap();
    assert_eq!(joint_key.public_key(), group.public_key());
    let tweaked_secret = secret.add(&Scalar::from_bytes(&tweak).unwrap());
    let tweaked_key = SecretKey::from_bytes(&tweaked_secret.to_bytes()).unwrap();
    assert_eq!(tweaked_key.public_key(), tweaked.public_key());
}

/// A nonce depends on everything it is drawn from, and the three kinds never meet.
#[test]
fn derived_every_input_changes_the_nonce() {
    let secret_keys = draw_keys(891, 3);
    let keys = public_keys(&secret_keys);
    let group = Group::from_keys(&keys).unwrap();
    let tweaked = group.add_raw_tweak(&small_number(1)).unwrap();
    let smaller = Group::from_keys(&keys[..2]).unwrap();
    let for_message = |signers, message| NoncePurpose::Message {
        group: signers,
        message,
    };
    let requests = [
        (0, for_message(&group, MESSAGE), 1),
        (1, for_message(&group, MESSAGE), 1),
        (0, for_message(&group, MESSAGE), 2),
        (0, for_message(&group, b"another"), 1),
        (0, for_message(&tweaked, MESSAGE), 1),
        (0, for_message(&smaller, MESSAGE), 1),
        (0, NoncePurpose::Group(&group), 1),
        (0, NoncePurpose::Group(&tweaked), 1),
        (0, NoncePurpose::AnyGroup, 1),
    ];
    let mut halves = Vec::new();
    for (place, purpose, fresh_byte) in requests {
        let nonce =
            SecretNonce::generate(&secret_keys[place], purpose, &mut [fresh_byte; 32]).unwrap();
        halves.extend(split::<66>(&nonce.public_nonce().to_bytes()));
    }
    for (place, half) in halves.iter().enumerate() {
        assert!(!halves[..place].contains(half), "half {place}");
    }
}

/// The sum of the module against one multiplication, with terms that meet and cancel.
#[test]
fn derived_a_public_sum_is_the_multiple_of_its_total() {
    let generator_point = multiply_generator_secret(&Scalar::ONE).unwrap();
    let mut generator = SeededGenerator::new(892);
    for term_count in 0..=9 {
        let mut sum = PublicSum::EMPTY;
        let mut total = Scalar::ZERO;
        for place in 0..term_count {
            let (scalar, _) = draw_scalar(&mut generator);
            let (logarithm, _) = draw_scalar(&mut generator);
            // Now and then the generator itself, by small numbers: the terms meet on the way.
            let (scalar, logarithm) = match place {
                1 => (Scalar::ONE, Scalar::ONE),
                4 | 7 => (Scalar::ZERO, Scalar::ONE),
                _ => (scalar, logarithm),
            };
            sum.add_product(&scalar, &multiply_generator_secret(&logarithm).unwrap());
            total = total.add(&scalar.mul(&logarithm));
        }
        let result = sum.finish();
        match multiply_generator_secret(&total) {
            Some(expected) if !total.is_zero() => assert!(result.equals_affine(&expected)),
            _ => assert!(result.is_infinity()),
        }
    }
    let opposite: AffinePoint = generator_point.negate();
    let mut in_one_run = PublicSum::EMPTY;
    in_one_run.add_product(&Scalar::ONE, &generator_point);
    in_one_run.add_product(&Scalar::ONE, &opposite);
    assert!(in_one_run.finish().is_infinity());
    let mut with_a_point = PublicSum::EMPTY;
    with_a_point.add_point(&generator_point);
    with_a_point.add_product(&Scalar::ONE, &opposite);
    assert!(with_a_point.finish().is_infinity());
}

#[test]
fn derived_each_error_says_what_is_wrong() {
    let bad_nonce = SessionError::BadPublicNonce {
        index: 3,
        error: PublicNonceError::ReservedBitsSet { first_byte: 0x42 },
    };
    let messages = [
        GroupError::DuplicateKey { index: 2 }.to_string(),
        NonceError::NotAMember.to_string(),
        bad_nonce.to_string(),
        ShareError::NonceAlreadyUsed.to_string(),
        CombineError::ShareInvalid { index: 1 }.to_string(),
    ];
    assert_eq!(
        messages,
        [
            "key 2 is in the group twice",
            "the key of the signer is not in the group",
            "the public nonce of member 3, counted from 0: a reserved bit is set in the first byte of a point, 0x42",
            "the nonce was used already",
            "the share of member 1, counted from 0, is not good",
        ]
    );
    assert!(std::error::Error::source(&bad_nonce).is_some());
}

#[test]
fn derived_printing_a_secret_nonce_shows_its_public_part_only() {
    let secret_key = &draw_keys(893, 1)[0];
    let nonce = SecretNonce::generate(secret_key, NoncePurpose::AnyGroup, &mut [8; 32]).unwrap();
    let text = format!("{nonce:?}");
    assert_eq!(
        text,
        format!(
            "SecretNonce {{ public_nonce: {:?}, .. }}",
            nonce.public_nonce()
        )
    );
}

/// The public nonce of a signer, and the number added to the key of a group: a log shows their bytes.
#[test]
fn derived_what_is_public_in_a_group_is_printed_whole() {
    let secret_keys = draw_keys(909, 2);
    let members = public_keys(&secret_keys);
    let group = Group::from_keys(&members).unwrap();
    let no_tweak = "00".repeat(66);
    let shown = format!("{group:?}");
    assert!(
        shown.contains(&format!("total_tweak: {no_tweak}")),
        "{shown}"
    );

    let nonce = &publish(&draw_nonces(&secret_keys, &group, MESSAGE))[0];
    let nonce_hex = common::hex_from_bytes(&nonce.to_bytes());
    assert_eq!(format!("{nonce:?}"), format!("PublicNonce({nonce_hex})"));
}

/// A session shows the joint key and the point of the signature, and a share its bytes: all of it is public.
#[test]
fn derived_a_session_and_a_share_are_printed_with_what_is_public() {
    let secret_keys = draw_keys(907, 2);
    let members = public_keys(&secret_keys);
    let group = Group::from_keys(&members).unwrap();
    let mut secret_nonces = draw_nonces(&secret_keys, &group, MESSAGE);
    let public_nonces = publish(&secret_nonces);
    let session = Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let shares = sign_all(&session, &mut secret_nonces, &secret_keys);
    let share_hex = common::hex_from_bytes(&shares[0].to_bytes());
    assert_eq!(
        format!("{:?}", shares[0]),
        format!("SignatureShare({share_hex})")
    );

    let signature = session.combine(&shares).unwrap();
    let mut nonce_point = signature[..66].to_vec();
    // The first byte of a signature holds a bit of its number too.
    nonce_point[0] &= 0x01;
    assert_eq!(
        format!("{session:?}"),
        format!(
            "Session {{ public_key: {:?}, nonce_point: {nonce_point:?}, .. }}",
            group.public_key()
        )
    );
}
