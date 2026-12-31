// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The threshold signatures (`docs/frost.md`), against the reference written in Python and against
//! themselves.

#![cfg(feature = "frost")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::frost::{
    AcceptError, CombineError, DealError, Group, KeyShare, NonceError, PublicNonce,
    PublicNonceError, SecretNonce, Session, SessionError, ShareError, SignatureShare, Signer,
    ThresholdError, deal_share,
};
use bitcoin2050_p521_schnorr::hazmat::{ORDER_BYTES, Scalar, scalar_from_draw};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey};
use common::SeededGenerator;

const LARGEST_GROUP: usize = 8;
const MESSAGE: &[u8] = b"a message that enough members sign";

fn draw_secret(generator: &mut SeededGenerator) -> [u8; 66] {
    let mut bytes = [0; 66];
    generator.fill(&mut bytes);
    scalar_from_draw(&mut bytes).to_bytes()
}

fn identifier(number: u16) -> NonZeroU16 {
    NonZeroU16::new(number).unwrap()
}

/// The secret keys of a dealer, and their public keys.
struct Dealer {
    keys: Vec<SecretKey>,
    commitment: Vec<PublicKey>,
}

impl Dealer {
    fn from_secrets(secrets: &[[u8; 66]]) -> Self {
        let keys: Vec<SecretKey> = secrets
            .iter()
            .map(|secret| SecretKey::from_bytes(secret).unwrap())
            .collect();
        let commitment = keys.iter().map(|key| *key.public_key()).collect();
        Self { keys, commitment }
    }

    fn draw(seed: u64, threshold: usize) -> Self {
        let mut generator = SeededGenerator::new(seed);
        let secrets: Vec<[u8; 66]> = (0..threshold)
            .map(|_| draw_secret(&mut generator))
            .collect();
        Self::from_secrets(&secrets)
    }

    fn group(&self) -> Group<'_> {
        Group::from_commitment(&self.commitment).unwrap()
    }

    fn deal(&self, number: u16) -> [u8; 66] {
        let mut secret_share = [0; 66];
        deal_share(&mut secret_share, &self.keys, identifier(number)).unwrap();
        secret_share
    }

    fn accepted(&self, number: u16) -> KeyShare {
        KeyShare::accept(&self.group(), identifier(number), &self.deal(number)).unwrap()
    }
}

/// Some of the members, ready to sign.
struct Signers {
    key_shares: Vec<KeyShare>,
    secret_nonces: Vec<SecretNonce>,
    list: Vec<Signer>,
}

/// 64 bytes that differ from one member to the next.
fn fresh_bytes(number: u16) -> [u8; 64] {
    let mut fresh = [0; 64];
    SeededGenerator::new(0x5eed + u64::from(number)).fill(&mut fresh);
    fresh
}

impl Signers {
    fn new(dealer: &Dealer, numbers: &[u16]) -> Self {
        let mut signers = Self {
            key_shares: Vec::new(),
            secret_nonces: Vec::new(),
            list: Vec::new(),
        };
        for number in numbers {
            let key_share = dealer.accepted(*number);
            let secret_nonce =
                SecretNonce::generate(&key_share, &mut fresh_bytes(*number)).unwrap();
            signers.list.push(Signer {
                identifier: key_share.identifier(),
                public_nonce: secret_nonce.public_nonce(),
            });
            signers.key_shares.push(key_share);
            signers.secret_nonces.push(secret_nonce);
        }
        signers
    }

    fn sign_all(&mut self, session: &Session<'_>) -> Vec<SignatureShare> {
        self.secret_nonces
            .iter_mut()
            .zip(&self.key_shares)
            .map(|(secret_nonce, key_share)| session.sign_share(secret_nonce, key_share).unwrap())
            .collect()
    }
}

/// A line of `threshold_signatures.txt`.
struct Vector {
    name: String,
    dealer: Dealer,
    identifiers: Vec<u16>,
    fresh: Vec<[u8; 64]>,
    message: Vec<u8>,
    group_hash: Vec<u8>,
    secret_shares: Vec<[u8; 66]>,
    public_nonces: Vec<[u8; 132]>,
    shares: Vec<[u8; 66]>,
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
    include_str!("data/threshold_signatures.txt")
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
                dealer: Dealer::from_secrets(&split(&bytes())),
                identifiers: split(&bytes())
                    .into_iter()
                    .map(u16::from_be_bytes)
                    .collect(),
                fresh: split(&bytes()),
                message: bytes(),
                group_hash: bytes(),
                secret_shares: split(&bytes()),
                public_nonces: split(&bytes()),
                shares: split(&bytes()),
                signature: bytes(),
            }
        })
        .collect()
}

#[test]
fn passing_every_session_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 12);
    for vector in vectors {
        let name = &vector.name;
        let group = vector.dealer.group();
        assert_eq!(group.hash().to_vec(), vector.group_hash, "{name}");
        let mut signers = Signers::new(&vector.dealer, &vector.identifiers);
        for (place, number) in vector.identifiers.iter().enumerate() {
            let secret_share = vector.dealer.deal(*number);
            assert_eq!(secret_share, vector.secret_shares[place], "{name}");
            let mut fresh = vector.fresh[place];
            let nonce = SecretNonce::generate(&signers.key_shares[place], &mut fresh).unwrap();
            assert_eq!(nonce.public_nonce().to_bytes(), vector.public_nonces[place]);
            signers.list[place].public_nonce = nonce.public_nonce();
            signers.secret_nonces[place] = nonce;
        }
        let list = signers.list.clone();
        let session = Session::start(&group, &list, &vector.message).unwrap();
        let shares = signers.sign_all(&session);
        for (place, share) in shares.iter().enumerate() {
            assert_eq!(share.to_bytes(), vector.shares[place], "{name}");
            assert_eq!(session.verify_share(place, share), Ok(()), "{name}");
        }
        let signature = session.combine(&shares).unwrap();
        assert_eq!(signature.to_vec(), vector.signature, "{name}");
    }
}

#[test]
fn passing_every_threshold_makes_an_ordinary_signature() {
    for threshold in 2..=6 {
        let dealer = Dealer::draw(1000 + u64::try_from(threshold).unwrap(), threshold);
        let group = dealer.group();
        assert_eq!(group.threshold(), threshold);
        for signer_count in (threshold..=LARGEST_GROUP).step_by(2) {
            let numbers: Vec<u16> = (0..u16::try_from(signer_count).unwrap())
                .map(|place| 1 + 3 * place)
                .collect();
            let mut signers = Signers::new(&dealer, &numbers);
            let list = signers.list.clone();
            let session = Session::start(&group, &list, MESSAGE).unwrap();
            let shares = signers.sign_all(&session);
            let signature = session.combine(&shares).unwrap();
            assert_eq!(group.public_key().verify(MESSAGE, &signature), Ok(()));
        }
    }
}

#[test]
fn breaking_a_threshold_is_from_2_to_65535() {
    let dealer = Dealer::draw(1100, 1);
    for threshold in [0, 1, 65_536] {
        let error = ThresholdError { threshold };
        let commitment = vec![dealer.commitment[0]; threshold];
        assert_eq!(Group::from_commitment(&commitment).unwrap_err(), error);
    }
    let mut secret_share = [0xa5; 66];
    assert_eq!(
        deal_share(&mut secret_share, &dealer.keys, identifier(1)),
        Err(DealError::Threshold(ThresholdError { threshold: 1 }))
    );
    assert_eq!(secret_share, [0; 66]);
}

/// `a - a x` is zero for the member 1. Its public key is infinity: nobody can hold this share.
#[test]
fn breaking_a_share_of_zero_is_neither_dealt_nor_accepted() {
    let secret = draw_secret(&mut SeededGenerator::new(1101));
    let opposite = Scalar::from_bytes(&secret).unwrap().negate().to_bytes();
    let dealer = Dealer::from_secrets(&[secret, opposite]);
    let mut secret_share = [0xa5; 66];
    assert_eq!(
        deal_share(&mut secret_share, &dealer.keys, identifier(1)),
        Err(DealError::ShareIsZero)
    );
    assert_eq!(secret_share, [0; 66]);
    let group = dealer.group();
    assert_eq!(group.public_share(identifier(1)), None);
    assert_eq!(
        KeyShare::accept(&group, identifier(1), &[0; 66]).unwrap_err(),
        AcceptError::ShareIsZero
    );
    assert!(group.public_share(identifier(2)).is_some());
}

#[test]
fn breaking_a_share_that_does_not_match_is_not_accepted() {
    let dealer = Dealer::draw(1102, 3);
    let group = dealer.group();
    let good_share = dealer.deal(7);
    let mut changed_share = good_share;
    changed_share[60] ^= 1;
    let cases = [
        (7, changed_share, AcceptError::DoesNotMatch),
        (8, good_share, AcceptError::DoesNotMatch),
        (7, [0; 66], AcceptError::DoesNotMatch),
        (7, ORDER_BYTES, AcceptError::NotBelowOrder),
    ];
    for (number, secret_share, error) in cases {
        let mut place = Some(dealer.accepted(7));
        let answer = KeyShare::accept_into(&mut place, &group, identifier(number), &secret_share);
        assert_eq!(answer, Err(error));
        assert!(place.is_none());
    }
    assert_eq!(dealer.accepted(7).identifier(), identifier(7));
}

#[test]
fn breaking_random_bytes_make_one_nonce() {
    let key_share = Dealer::draw(1110, 2).accepted(1);
    let mut fresh = fresh_bytes(1);
    let mut place = None;
    SecretNonce::generate_into(&mut place, &key_share, &mut fresh).unwrap();
    assert_eq!(fresh, [0; 64]);
    // The same buffer again, then one half of zeroes, then the other, then the same half twice.
    let mut half_of_zeroes = [7; 64];
    half_of_zeroes[..32].fill(0);
    let mut other_half_of_zeroes = [7; 64];
    other_half_of_zeroes[32..].fill(0);
    for mut bad in [fresh, half_of_zeroes, other_half_of_zeroes, [7; 64]] {
        assert_eq!(
            SecretNonce::generate_into(&mut place, &key_share, &mut bad),
            Err(NonceError::FreshBytesAreBad)
        );
        assert!(place.is_none());
        assert_eq!(bad, [0; 64]);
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
fn breaking_each_refusal_of_a_session_names_the_signer() {
    let dealer = Dealer::draw(1111, 3);
    let group = dealer.group();
    let list = Signers::new(&dealer, &[1, 4, 7, 10]).list;
    let refusal = |signers: &[Signer]| Session::start(&group, signers, MESSAGE).unwrap_err();
    assert_eq!(
        refusal(&list[..2]),
        SessionError::NotEnoughSigners { count: 2 }
    );
    for number in [4, 1] {
        let mut changed = list.clone();
        changed[2].identifier = identifier(number);
        assert_eq!(refusal(&changed), SessionError::OutOfOrder { index: 2 });
    }
    // Each half of the nonce is read.
    for start in [0, 66] {
        let original = list[2].public_nonce.to_bytes();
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
            let mut changed = list.clone();
            changed[2].public_nonce = PublicNonce::from_bytes(bytes);
            assert_eq!(
                refusal(&changed),
                SessionError::BadPublicNonce { index: 2, error }
            );
        }
    }
}

#[test]
fn breaking_a_nonce_signs_once() {
    let dealer = Dealer::draw(1120, 2);
    let group = dealer.group();
    let mut signers = Signers::new(&dealer, &[1, 2]);
    let list = signers.list.clone();
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    assert!(!signers.secret_nonces[0].is_used());
    session
        .sign_share(&mut signers.secret_nonces[0], &signers.key_shares[0])
        .unwrap();
    assert!(signers.secret_nonces[0].is_used());
    assert_eq!(
        session.sign_share(&mut signers.secret_nonces[0], &signers.key_shares[0]),
        Err(ShareError::NonceAlreadyUsed)
    );
}

#[test]
fn breaking_a_refused_share_costs_its_nonce() {
    let dealer = Dealer::draw(1121, 2);
    let group = dealer.group();
    let mut signers = Signers::new(&dealer, &[1, 2, 3]);
    let list = signers.list.clone();
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    // The nonce of one member with the share of another.
    assert_eq!(
        session.sign_share(&mut signers.secret_nonces[0], &signers.key_shares[1]),
        Err(ShareError::NonceOfAnotherShare)
    );
    assert!(signers.secret_nonces[0].is_used());

    // Another public nonce at the place of the signer.
    let mut other_list = list.clone();
    other_list[1].public_nonce = Signers::new(&dealer, &[9]).list[0].public_nonce;
    let other_session = Session::start(&group, &other_list, MESSAGE).unwrap();
    assert_eq!(
        other_session.sign_share(&mut signers.secret_nonces[1], &signers.key_shares[1]),
        Err(ShareError::NonceNotInTheSession)
    );
    assert!(signers.secret_nonces[1].is_used());

    // A member who is not in the list.
    let smaller_session = Session::start(&group, &list[..2], MESSAGE).unwrap();
    assert_eq!(
        smaller_session.sign_share(&mut signers.secret_nonces[2], &signers.key_shares[2]),
        Err(ShareError::NotASigner)
    );
    assert!(signers.secret_nonces[2].is_used());
}

/// The second point of a public nonce changed in the list alone: the session does not have the nonce of the signer.
#[test]
fn breaking_a_nonce_whose_second_point_differs_is_not_in_the_session() {
    /// In the first byte of a point: the parity of y.
    const PARITY_BIT: u8 = 0x80;
    let dealer = Dealer::draw(1129, 2);
    let group = dealer.group();
    let mut signers = Signers::new(&dealer, &[1, 4]);
    let mut list = signers.list.clone();
    let mut changed = list[0].public_nonce.to_bytes();
    changed[66] ^= PARITY_BIT;
    list[0].public_nonce = PublicNonce::from_bytes(changed);
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    assert_eq!(
        session.sign_share(&mut signers.secret_nonces[0], &signers.key_shares[0]),
        Err(ShareError::NonceNotInTheSession)
    );
    assert!(signers.secret_nonces[0].is_used());
}

/// The key of a group shared again with other keys: the old shares do not go with the new ones.
#[test]
fn breaking_a_share_keeps_to_its_group() {
    let mut generator = SeededGenerator::new(1122);
    let group_secret = draw_secret(&mut generator);
    let dealer = Dealer::from_secrets(&[group_secret, draw_secret(&mut generator)]);
    let again = Dealer::from_secrets(&[group_secret, draw_secret(&mut generator)]);
    let group = dealer.group();
    assert_eq!(group.public_key(), again.group().public_key());
    assert_ne!(group.hash(), again.group().hash());
    let mut signers = Signers::new(&again, &[1, 2]);
    let list = signers.list.clone();
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    assert_eq!(
        session.sign_share(&mut signers.secret_nonces[0], &signers.key_shares[0]),
        Err(ShareError::ShareOfAnotherGroup)
    );
}

#[test]
fn breaking_a_failing_memory_gives_no_share() {
    let dealer = Dealer::draw(1124, 2);
    let group = dealer.group();
    let mut signers = Signers::new(&dealer, &[1, 2]);
    let list = signers.list.clone();
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    signers.key_shares[0].damage();
    assert_eq!(
        session.sign_share(&mut signers.secret_nonces[0], &signers.key_shares[0]),
        Err(ShareError::SelfVerificationFailed)
    );
    assert!(signers.secret_nonces[0].is_used());
}

#[test]
fn breaking_a_bad_share_names_its_signer() {
    let dealer = Dealer::draw(1125, 3);
    let group = dealer.group();
    let mut signers = Signers::new(&dealer, &[1, 4, 7, 10]);
    let list = signers.list.clone();
    let session = Session::start(&group, &list, MESSAGE).unwrap();
    let shares = signers.sign_all(&session);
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
        session.verify_share(4, &shares[0]),
        Err(CombineError::NoSuchSigner { index: 4 })
    );
    assert_eq!(
        session.combine(&shares[..3]),
        Err(CombineError::WrongCount { count: 3 })
    );
    assert!(session.combine(&shares).is_ok());
}

/// Two members of a key shared by three, who take a part of its commitment for a group of two.
#[test]
fn breaking_one_signer_too_few_signs_nothing() {
    let dealer = Dealer::draw(1127, 3);
    let smaller_group = Group::from_commitment(&dealer.commitment[..2]).unwrap();
    assert_eq!(smaller_group.public_key(), dealer.group().public_key());
    let mut signers = Signers::new(&dealer, &[1, 2]);
    let list = signers.list.clone();
    let session = Session::start(&smaller_group, &list, MESSAGE).unwrap();
    for place in 0..2 {
        assert_eq!(
            session.sign_share(
                &mut signers.secret_nonces[place],
                &signers.key_shares[place]
            ),
            Err(ShareError::ShareOfAnotherGroup)
        );
    }
}

#[test]
fn neutral_who_signs_changes_neither_the_key_nor_the_verification() {
    let dealer = Dealer::draw(1130, 2);
    let group = dealer.group();
    for numbers in [[1, 2], [2, 9], [1, 9]] {
        let mut signers = Signers::new(&dealer, &numbers);
        let list = signers.list.clone();
        let session = Session::start(&group, &list, b"").unwrap();
        let shares = signers.sign_all(&session);
        let signature = session.combine(&shares).unwrap();
        assert_eq!(dealer.commitment[0].verify(b"", &signature), Ok(()));
    }
}

/// The bytes written are those the dealer dealt, and the share still signs after it was written.
#[test]
fn neutral_writing_a_share_changes_nothing() {
    let dealer = Dealer::draw(0x27c1, 3);
    for number in [1, 2, 65_535] {
        let key_share = dealer.accepted(number);
        let mut written = [0xff; 66];
        key_share.write_secret(&mut written).unwrap();
        let mut written_again = [0; 66];
        key_share.write_secret(&mut written_again).unwrap();

        assert_eq!(written, dealer.deal(number), "{number}");
        assert_eq!(written_again, written, "{number}");
        assert_eq!(key_share.identifier(), identifier(number));
    }
}

#[test]
fn neutral_by_value_and_in_place_give_the_same_nonce() {
    let key_share = Dealer::draw(1131, 2).accepted(3);
    let by_value = SecretNonce::generate(&key_share, &mut fresh_bytes(3)).unwrap();
    let mut place = None;
    SecretNonce::generate_into(&mut place, &key_share, &mut fresh_bytes(3)).unwrap();
    assert_eq!(by_value.public_nonce(), place.unwrap().public_nonce());
}

/// Lagrange with small numbers, written apart from the module: three shares give the key back.
#[test]
fn inverse_enough_shares_give_the_key_back() {
    let mut generator = SeededGenerator::new(1140);
    let secrets = [(); 3].map(|()| draw_secret(&mut generator));
    let dealer = Dealer::from_secrets(&secrets);
    // For the members 1, 2 and 3, the factors are 3, -3 and 1.
    let share = |number| Scalar::from_bytes(&dealer.deal(number)).unwrap();
    let three = Scalar::from_bytes_reduced(&[3]);
    let key = share(1)
        .mul(&three)
        .add(&share(2).mul(&three).negate())
        .add(&share(3));
    assert_eq!(key.to_bytes(), secrets[0]);
}

#[test]
fn derived_the_commitment_gives_the_public_key_of_every_share() {
    let dealer = Dealer::draw(1150, 5);
    let group = dealer.group();
    for number in [1, 2, 300, 65_535] {
        let secret_key = SecretKey::from_bytes(&dealer.deal(number)).unwrap();
        assert_eq!(
            group.public_share(identifier(number)).as_ref(),
            Some(secret_key.public_key())
        );
    }
}

#[test]
fn derived_each_error_says_what_is_wrong() {
    let deal_error = DealError::Threshold(ThresholdError { threshold: 1 });
    let bad_nonce = SessionError::BadPublicNonce {
        index: 3,
        error: PublicNonceError::NotOnCurve,
    };
    let messages = [
        deal_error.to_string(),
        AcceptError::DoesNotMatch.to_string(),
        NonceError::FreshBytesAreBad.to_string(),
        bad_nonce.to_string(),
        ShareError::NotASigner.to_string(),
        CombineError::ShareInvalid { index: 1 }.to_string(),
    ];
    assert_eq!(
        messages,
        [
            "a threshold is from 2 to 65535, not 1",
            "the secret share does not match the commitment",
            "the bytes given as random are not",
            "the public nonce of signer 3, counted from 0: a point is not on the curve",
            "the member is not in the list of the signers",
            "the share of signer 1, counted from 0, is not good",
        ]
    );
    assert!(std::error::Error::source(&deal_error).is_some());
    assert!(std::error::Error::source(&bad_nonce).is_some());
}

#[test]
fn derived_printing_a_secret_shows_its_public_part_only() {
    let dealer = Dealer::draw(1151, 2);
    let key_share = dealer.accepted(5);
    let nonce = SecretNonce::generate(&key_share, &mut fresh_bytes(5)).unwrap();
    let public_share = dealer.group().public_share(identifier(5)).unwrap();
    assert_eq!(
        format!("{key_share:?}"),
        format!("KeyShare {{ identifier: 5, public_share: {public_share:?}, .. }}")
    );
    assert_eq!(
        format!("{nonce:?}"),
        format!(
            "SecretNonce {{ public_nonce: {:?}, .. }}",
            nonce.public_nonce()
        )
    );
}
