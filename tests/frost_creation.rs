// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The key that the members create together (`docs/frost.md`), against the reference written in Python and
//! against itself.

#![cfg(feature = "frost")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::frost::{
    AcceptError, Contribution, Creation, CreationError, CreationTerms, FinishError, Group,
    KeyShare, PossessionError, SecretNonce, Session, Signer, TermsError, ThresholdError,
    deal_share,
};
use bitcoin2050_p521_schnorr::hazmat::{ORDER_BYTES, Scalar, scalar_from_draw};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, VerificationError};
use common::SeededGenerator;

const MESSAGE: &[u8] = b"a message that enough members sign";

fn identifier(number: usize) -> NonZeroU16 {
    NonZeroU16::new(u16::try_from(number).unwrap()).unwrap()
}

fn draw_secret(generator: &mut SeededGenerator) -> [u8; 66] {
    let mut bytes = [0; 66];
    generator.fill(&mut bytes);
    scalar_from_draw(&mut bytes).to_bytes()
}

/// One member of a creation: its keys, their public keys and its proof.
struct Member {
    keys: Vec<SecretKey>,
    commitment: Vec<PublicKey>,
    possession_proof: [u8; 131],
}

impl Member {
    fn new(
        terms: &CreationTerms,
        number: usize,
        secrets: &[[u8; 66]],
        auxiliary: &[u8; 32],
    ) -> Self {
        let keys: Vec<SecretKey> = secrets
            .iter()
            .map(|secret| SecretKey::from_bytes(secret).unwrap())
            .collect();
        let possession_proof = terms
            .prove_possession(identifier(number), &keys, auxiliary)
            .unwrap();
        Self {
            commitment: keys.iter().map(|key| *key.public_key()).collect(),
            keys,
            possession_proof,
        }
    }

    fn contribution(&self) -> Contribution<'_> {
        Contribution {
            commitment: &self.commitment,
            possession_proof: self.possession_proof,
        }
    }
}

fn draw_terms(seed: u64, threshold: usize, member_count: usize) -> CreationTerms {
    let mut context = [0; 32];
    SeededGenerator::new(seed).fill(&mut context);
    CreationTerms {
        context,
        threshold,
        member_count,
    }
}

fn draw_members(terms: &CreationTerms, seed: u64) -> Vec<Member> {
    let mut generator = SeededGenerator::new(seed);
    (1..=terms.member_count)
        .map(|number| {
            let secrets: Vec<[u8; 66]> = (0..terms.threshold)
                .map(|_| draw_secret(&mut generator))
                .collect();
            Member::new(terms, number, &secrets, &[7; 32])
        })
        .collect()
}

fn contributions(members: &[Member]) -> Vec<Contribution<'_>> {
    members.iter().map(Member::contribution).collect()
}

/// Room for the commitment of the group: any keys, written over.
fn room(members: &[Member]) -> Vec<PublicKey> {
    members[0].commitment.clone()
}

/// What each member deals to one of them.
fn dealt_shares(members: &[Member], receiver: usize) -> Vec<[u8; 66]> {
    members
        .iter()
        .map(|member| {
            let mut share = [0; 66];
            deal_share(&mut share, &member.keys, identifier(receiver)).unwrap();
            share
        })
        .collect()
}

fn finish(creation: &Creation<'_>, members: &[Member], receiver: usize) -> KeyShare {
    let transcripts = vec![creation.transcript(); members.len()];
    let mut place = None;
    creation
        .finish_into(
            &mut place,
            identifier(receiver),
            &dealt_shares(members, receiver),
            &transcripts,
        )
        .unwrap();
    place.unwrap()
}

/// The refusal of a creation.
fn refusal(terms: &CreationTerms, members: &[Member]) -> CreationError {
    let mut group_commitment = room(members);
    Creation::start(terms, &contributions(members), &mut group_commitment).unwrap_err()
}

/// A line of `key_creations.txt`.
struct Vector {
    name: String,
    terms: CreationTerms,
    member_keys: Vec<[u8; 66]>,
    auxiliaries: Vec<[u8; 32]>,
    proofs: Vec<[u8; 131]>,
    group_commitment: Vec<[u8; 66]>,
    transcript: Vec<u8>,
    secret_shares: Vec<[u8; 66]>,
}

/// The values of a field that holds several of the same length.
fn split<const LENGTH: usize>(bytes: &[u8]) -> Vec<[u8; LENGTH]> {
    let (values, rest) = bytes.as_chunks();
    assert_eq!(rest, []);
    values.to_vec()
}

/// The creations of the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    include_str!("data/key_creations.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split(' ');
            let name = fields.next().unwrap().to_owned();
            let mut bytes = || common::bytes_from_hex(fields.next().unwrap());
            let context = bytes().try_into().unwrap();
            let threshold = usize::from(bytes()[0]);
            let member_keys = split(&bytes());
            let auxiliaries: Vec<[u8; 32]> = split(&bytes());
            Vector {
                name,
                terms: CreationTerms {
                    context,
                    threshold,
                    member_count: auxiliaries.len(),
                },
                member_keys,
                auxiliaries,
                proofs: split(&bytes()),
                group_commitment: split(&bytes()),
                transcript: bytes(),
                secret_shares: split(&bytes()),
            }
        })
        .collect()
}

#[test]
fn passing_every_creation_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 6);
    for vector in vectors {
        let name = &vector.name;
        let terms = &vector.terms;
        let members: Vec<Member> = vector
            .member_keys
            .chunks(terms.threshold)
            .zip(&vector.auxiliaries)
            .enumerate()
            .map(|(place, (secrets, auxiliary))| Member::new(terms, place + 1, secrets, auxiliary))
            .collect();
        for (member, proof) in members.iter().zip(&vector.proofs) {
            assert_eq!(member.possession_proof, *proof, "{name}");
        }
        let published = contributions(&members);
        let mut group_commitment = room(&members);
        let creation = Creation::start(terms, &published, &mut group_commitment).unwrap();
        assert_eq!(creation.transcript().to_vec(), vector.transcript, "{name}");
        let group_key = creation.group().public_key();
        assert_eq!(group_key.to_bytes(), vector.group_commitment[0], "{name}");
        for (place, expected) in vector.secret_shares.iter().enumerate() {
            let key_share = finish(&creation, &members, place + 1);
            // The secret of a share cannot be read: its public key says which one it is.
            let expected_key = SecretKey::from_bytes(expected).unwrap();
            let public_share = creation.group().public_share(key_share.identifier());
            assert_eq!(public_share.as_ref(), Some(expected_key.public_key()));
        }
        let commitment: Vec<[u8; 66]> = group_commitment.iter().map(PublicKey::to_bytes).collect();
        assert_eq!(commitment, vector.group_commitment, "{name}");
    }
}

#[test]
fn passing_a_key_created_together_signs() {
    let terms = draw_terms(1200, 3, 5);
    let members = draw_members(&terms, 1201);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let key_shares = [1, 3, 5].map(|number| finish(&creation, &members, number));
    let mut fresh_byte = 0;
    let mut secret_nonces = key_shares.each_ref().map(|key_share| {
        fresh_byte += 2;
        let mut fresh = [fresh_byte; 64];
        fresh[0] += 1;
        SecretNonce::generate(key_share, &mut fresh).unwrap()
    });
    let signers = [0, 1, 2].map(|place: usize| Signer {
        identifier: key_shares[place].identifier(),
        public_nonce: secret_nonces[place].public_nonce(),
    });
    let session = Session::start(creation.group(), &signers, MESSAGE).unwrap();
    let shares = [0, 1, 2].map(|place: usize| {
        session
            .sign_share(&mut secret_nonces[place], &key_shares[place])
            .unwrap()
    });
    let signature = session.combine(&shares).unwrap();
    let group_key = creation.group().public_key();
    assert_eq!(group_key.verify(MESSAGE, &signature), Ok(()));
}

/// The number of members is written in two bytes: 65535 of them is the most, and it is allowed.
#[test]
fn passing_a_creation_may_have_65535_members() {
    let small_terms = draw_terms(1220, 3, 4);
    let terms = CreationTerms {
        member_count: 65_535,
        ..small_terms
    };
    let keys = &draw_members(&small_terms, 1221)[0].keys;
    let proof = terms.prove_possession(identifier(65_535), keys, &[0; 32]);
    assert!(proof.is_ok(), "{proof:?}");
}

#[test]
fn breaking_the_terms_of_a_creation_are_checked() {
    let good_terms = draw_terms(1210, 3, 4);
    let members = draw_members(&good_terms, 1211);
    let threshold = |threshold| TermsError::Threshold(ThresholdError { threshold });
    let member_count = |count| TermsError::MemberCount { count };
    let cases = [
        (1, 4, threshold(1)),
        (3, 2, member_count(2)),
        (3, 65_536, member_count(65_536)),
        (65_536, 65_536, threshold(65_536)),
    ];
    for (bad_threshold, bad_count, error) in cases {
        let terms = CreationTerms {
            threshold: bad_threshold,
            member_count: bad_count,
            ..good_terms
        };
        assert_eq!(refusal(&terms, &members), CreationError::Terms(error));
        assert_eq!(
            terms.prove_possession(identifier(1), &members[0].keys, &[0; 32]),
            Err(PossessionError::Terms(error))
        );
    }
    let prove = |number, keys: &[SecretKey]| {
        good_terms.prove_possession(identifier(number), keys, &[0; 32])
    };
    assert_eq!(
        prove(5, &members[0].keys),
        Err(PossessionError::NoSuchMember)
    );
    assert_eq!(
        prove(1, &members[0].keys[..2]),
        Err(PossessionError::WrongKeyCount { count: 2 })
    );
}

#[test]
fn breaking_each_length_of_a_creation_is_checked() {
    let terms = draw_terms(1212, 2, 3);
    let mut members = draw_members(&terms, 1213);
    assert_eq!(
        refusal(&terms, &members[..2]),
        CreationError::WrongCount { count: 2 }
    );
    let mut long_room = vec![members[0].commitment[0]; 3];
    assert_eq!(
        Creation::start(&terms, &contributions(&members), &mut long_room).unwrap_err(),
        CreationError::WrongGroupCommitmentLength { length: 3 }
    );
    members[1].commitment.truncate(1);
    assert_eq!(
        refusal(&terms, &members),
        CreationError::WrongCommitmentLength { index: 1 }
    );
}

/// A longer commitment is a polynomial of a higher degree: its shares ask for more signers than the terms say.
#[test]
fn breaking_a_commitment_longer_than_the_threshold_is_neither_proved_nor_accepted() {
    let terms = draw_terms(1218, 2, 2);
    let longer_terms = CreationTerms {
        threshold: 3,
        member_count: 3,
        ..terms
    };
    let longer = draw_members(&longer_terms, 1219);
    assert_eq!(
        terms.prove_possession(identifier(1), &longer[0].keys, &[6; 32]),
        Err(PossessionError::WrongKeyCount { count: 3 })
    );
    let mut members = draw_members(&terms, 1220);
    members[0].commitment.push(longer[0].commitment[2]);
    let mut group_room = vec![longer[0].commitment[0]; 2];
    assert_eq!(
        Creation::start(&terms, &contributions(&members), &mut group_room).unwrap_err(),
        CreationError::WrongCommitmentLength { index: 0 }
    );
}

/// A member who shows other contributions to one of the others is found by the transcripts of all, the first member's
/// included: without it, they would hold shares of different keys.
#[test]
fn breaking_the_transcript_of_every_member_is_compared() {
    let terms = draw_terms(1221, 2, 3);
    let members = draw_members(&terms, 1222);
    let contributions = contributions(&members);
    let mut group_room = room(&members);
    let creation = Creation::start(&terms, &contributions, &mut group_room).unwrap();
    let shares = dealt_shares(&members, 2);
    for liar in 0..3 {
        let mut transcripts = vec![creation.transcript(); 3];
        transcripts[liar][5] ^= 1;
        let mut place = None;
        assert_eq!(
            creation.finish_into(&mut place, identifier(2), &shares, &transcripts),
            Err(FinishError::TranscriptsDiffer { index: liar })
        );
        assert!(place.is_none());
    }
}

fn not_proved(index: usize) -> CreationError {
    CreationError::PossessionNotProved {
        index,
        error: VerificationError::EquationFails,
    }
}

/// A proof is good for one member, one creation and one commitment.
#[test]
fn breaking_a_proof_of_possession_serves_once() {
    let terms = draw_terms(1214, 2, 3);
    let mut members = draw_members(&terms, 1215);
    let kept_proof = members[1].possession_proof;
    let kept_commitment = members[1].commitment.clone();
    members[1].possession_proof[80] ^= 1;
    assert_eq!(refusal(&terms, &members), not_proved(1));
    members[1].possession_proof[0] |= 0x04;
    assert_eq!(
        refusal(&terms, &members),
        CreationError::PossessionNotProved {
            index: 1,
            error: VerificationError::SignatureReservedBitsSet {
                first_byte: members[1].possession_proof[0],
            },
        }
    );
    // The whole contribution of the first member, given again by the second one.
    members[1].possession_proof = members[0].possession_proof;
    members[1].commitment = members[0].commitment.clone();
    assert_eq!(refusal(&terms, &members), not_proved(1));
    members[1].possession_proof = kept_proof;
    members[1].commitment = kept_commitment;

    // Another creation, one member less: the first proof does not hold.
    let mut other_terms = terms;
    other_terms.context[0] ^= 1;
    assert_eq!(refusal(&other_terms, &members), not_proved(0));
    other_terms = terms;
    other_terms.member_count = 2;
    assert_eq!(refusal(&other_terms, &members[..2]), not_proved(0));
    // Another second point: the proof is of the whole commitment.
    members[2].commitment[1] = members[0].commitment[1];
    assert_eq!(refusal(&terms, &members), not_proved(2));
}

/// The last to speak chooses a key that takes the others away and leaves one it has: it cannot prove it.
#[test]
fn breaking_the_last_member_cannot_take_the_key() {
    let terms = draw_terms(1216, 2, 2);
    let mut members = draw_members(&terms, 1217);
    let wanted = members[1].commitment[0];
    let mut generator = SeededGenerator::new(1217);
    let first_secret = Scalar::from_bytes(&draw_secret(&mut generator)).unwrap();
    // Only this test knows the secret of the first member; a cheater would subtract the points.
    draw_secret(&mut generator);
    let own_secret = Scalar::from_bytes(&draw_secret(&mut generator)).unwrap();
    let chosen = own_secret.add(&first_secret.negate()).to_bytes();
    let chosen_key = SecretKey::from_bytes(&chosen).unwrap();
    members[1].commitment[0] = *chosen_key.public_key();
    // The best it can do is to sign with the key it has.
    assert_ne!(members[1].commitment[0], wanted);
    assert_eq!(refusal(&terms, &members), not_proved(1));
}

#[test]
fn breaking_contributions_that_cancel_are_refused() {
    let terms = draw_terms(1218, 2, 2);
    let mut generator = SeededGenerator::new(1219);
    let secrets = [(); 3].map(|()| draw_secret(&mut generator));
    let opposite = |secret: &[u8; 66]| Scalar::from_bytes(secret).unwrap().negate().to_bytes();
    for index in 0..2 {
        let first = [secrets[0], secrets[1]];
        let mut second = [secrets[2], secrets[2]];
        second[index] = opposite(&first[index]);
        let members = [
            Member::new(&terms, 1, &first, &[1; 32]),
            Member::new(&terms, 2, &second, &[2; 32]),
        ];
        assert_eq!(
            refusal(&terms, &members),
            CreationError::ContributionsCancel { index }
        );
    }
}

#[test]
fn breaking_a_member_who_cheats_at_the_end_is_named() {
    let terms = draw_terms(1220, 2, 3);
    let members = draw_members(&terms, 1221);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let good_shares = dealt_shares(&members, 1);
    let good_transcripts = vec![creation.transcript(); 3];
    let mut changed_share = good_shares.clone();
    changed_share[2][50] ^= 1;
    let mut large_share = good_shares.clone();
    large_share[2] = ORDER_BYTES;
    let mut changed_transcript = good_transcripts.clone();
    changed_transcript[1][5] ^= 1;
    let does_not_match = |index| FinishError::DealtShareDoesNotMatch { index };
    let cases = [
        (1, changed_share, &good_transcripts, does_not_match(2)),
        (1, large_share, &good_transcripts, does_not_match(2)),
        (
            1,
            dealt_shares(&members, 2),
            &good_transcripts,
            does_not_match(0),
        ),
        (
            1,
            good_shares.clone(),
            &changed_transcript,
            FinishError::TranscriptsDiffer { index: 1 },
        ),
        (
            4,
            good_shares.clone(),
            &good_transcripts,
            FinishError::NoSuchMember,
        ),
        (
            1,
            good_shares[..2].to_vec(),
            &good_transcripts,
            FinishError::WrongCount { count: 2 },
        ),
    ];
    for (number, shares, transcripts, error) in cases {
        let mut place = Some(finish(&creation, &members, 1));
        let answer = creation.finish_into(&mut place, identifier(number), &shares, transcripts);
        assert_eq!(answer, Err(error));
        assert!(place.is_none());
    }
    let mut place = None;
    assert_eq!(
        creation.finish_into(
            &mut place,
            identifier(1),
            &good_shares,
            &good_transcripts[..1]
        ),
        Err(FinishError::WrongCount { count: 1 })
    );
}

/// A dealer who has the sum of the keys of all makes the same group, and the same shares.
#[test]
fn neutral_a_dealer_with_the_sum_makes_the_same_group() {
    let terms = draw_terms(1222, 2, 3);
    let members = draw_members(&terms, 1223);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let mut generator = SeededGenerator::new(1223);
    let mut sums = [Scalar::ZERO, Scalar::ZERO];
    for _ in 0..3 {
        for sum in &mut sums {
            let secret = Scalar::from_bytes(&draw_secret(&mut generator)).unwrap();
            *sum = sum.add(&secret);
        }
    }
    let dealer_keys = sums.map(|sum| SecretKey::from_bytes(&sum.to_bytes()).unwrap());
    assert_eq!(creation.group().public_key(), dealer_keys[0].public_key());
    let mut dealt_share = [0; 66];
    deal_share(&mut dealt_share, &dealer_keys, identifier(3)).unwrap();
    assert!(KeyShare::accept(creation.group(), identifier(3), &dealt_share).is_ok());
}

/// A key is created one day, and signs another: each member keeps its share, and nothing of what it received.
#[test]
fn inverse_a_share_kept_as_bytes_signs_another_day() {
    let terms = draw_terms(1230, 2, 3);
    let members = draw_members(&terms, 1231);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let kept = [1, 3].map(|number| {
        let mut secret_share = [0; 66];
        finish(&creation, &members, number)
            .write_secret(&mut secret_share)
            .unwrap();
        secret_share
    });
    let commitment = group_commitment.clone();

    let group = Group::from_commitment(&commitment).unwrap();
    let key_shares = [(1, &kept[0]), (3, &kept[1])]
        .map(|(number, bytes)| KeyShare::accept(&group, identifier(number), bytes).unwrap());
    let mut secret_nonces = key_shares.each_ref().map(|key_share| {
        let mut fresh = [7; 64];
        fresh[0] = 1;
        SecretNonce::generate(key_share, &mut fresh).unwrap()
    });
    let signers = [0, 1].map(|place: usize| Signer {
        identifier: key_shares[place].identifier(),
        public_nonce: secret_nonces[place].public_nonce(),
    });
    let session = Session::start(&group, &signers, MESSAGE).unwrap();
    let shares = [0, 1].map(|place: usize| {
        session
            .sign_share(&mut secret_nonces[place], &key_shares[place])
            .unwrap()
    });
    let signature = session.combine(&shares).unwrap();

    assert_eq!(group.public_key().verify(MESSAGE, &signature), Ok(()));
}

/// The bytes kept are those of this member in this group, and of no other.
#[test]
fn breaking_a_share_kept_is_refused_for_another_member_or_another_group() {
    let terms = draw_terms(1232, 2, 3);
    let members = draw_members(&terms, 1233);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let mut kept = [0; 66];
    finish(&creation, &members, 2)
        .write_secret(&mut kept)
        .unwrap();
    let other_members = draw_members(&terms, 1234);
    let other_group = Group::from_commitment(&other_members[0].commitment).unwrap();

    let for_another_member = KeyShare::accept(creation.group(), identifier(1), &kept).err();
    let for_another_group = KeyShare::accept(&other_group, identifier(2), &kept).err();
    let for_its_member = KeyShare::accept(creation.group(), identifier(2), &kept);

    assert_eq!(for_another_member, Some(AcceptError::DoesNotMatch));
    assert_eq!(for_another_group, Some(AcceptError::DoesNotMatch));
    assert!(for_its_member.is_ok());
}

/// The sum of what all dealt to a member is the share the group expects from it.
#[test]
fn inverse_the_dealt_shares_add_up_to_the_share() {
    let terms = draw_terms(1224, 2, 4);
    let members = draw_members(&terms, 1225);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    for number in 1..=4 {
        let total = dealt_shares(&members, number)
            .iter()
            .map(|share| Scalar::from_bytes(share).unwrap())
            .fold(Scalar::ZERO, |sum, share| sum.add(&share));
        let expected = SecretKey::from_bytes(&total.to_bytes()).unwrap();
        let key_share = finish(&creation, &members, number);
        assert_eq!(key_share.identifier(), identifier(number));
        assert_eq!(
            creation.group().public_share(identifier(number)).as_ref(),
            Some(expected.public_key())
        );
    }
}

#[test]
fn derived_the_transcript_depends_on_everything_published() {
    let terms = draw_terms(1226, 2, 2);
    let transcript_of = |own_terms: &CreationTerms, seed: u64, auxiliary: [u8; 32]| {
        let mut generator = SeededGenerator::new(seed);
        let members = [1, 2].map(|number| {
            let secrets = [(); 2].map(|()| draw_secret(&mut generator));
            Member::new(own_terms, number, &secrets, &auxiliary)
        });
        let mut group_commitment = room(&members);
        let published = contributions(&members);
        let creation = Creation::start(own_terms, &published, &mut group_commitment).unwrap();
        creation.transcript()
    };
    let mut other_terms = terms;
    other_terms.context[31] ^= 1;
    let transcripts = [
        transcript_of(&terms, 1, [0; 32]),
        transcript_of(&other_terms, 1, [0; 32]),
        transcript_of(&terms, 2, [0; 32]),
        // The same keys, and other proofs that they are there.
        transcript_of(&terms, 1, [1; 32]),
    ];
    for (place, transcript) in transcripts.iter().enumerate() {
        assert!(!transcripts[..place].contains(transcript), "{place}");
    }
}

#[test]
fn derived_each_error_of_a_creation_says_what_is_wrong() {
    let messages = [
        TermsError::MemberCount { count: 1 }.to_string(),
        PossessionError::NoSuchMember.to_string(),
        not_proved(2).to_string(),
        CreationError::WrongCount { count: 4 }.to_string(),
        FinishError::TranscriptsDiffer { index: 1 }.to_string(),
        FinishError::DealtShareDoesNotMatch { index: 0 }.to_string(),
    ];
    assert_eq!(
        messages,
        [
            "1 members, fewer than the threshold or more than 65535",
            "the creation has no such member",
            "the proof of member 3: this is not a signature of this message by this key",
            "4 contributions, not one for each member",
            "member 2 did not see the same contributions",
            "the share that member 1 dealt does not match its contribution",
        ]
    );
    assert!(std::error::Error::source(&not_proved(0)).is_some());
}

/// The terms, the key of the group and the point of the signature: all of it is public.
#[test]
fn derived_a_creation_and_its_session_are_printed_with_what_is_public() {
    let terms = draw_terms(1222, 2, 2);
    let members = draw_members(&terms, 1223);
    let published = contributions(&members);
    let mut group_commitment = room(&members);
    let creation = Creation::start(&terms, &published, &mut group_commitment).unwrap();
    let group_key = creation.group().public_key();
    assert_eq!(
        format!("{creation:?}"),
        format!("Creation {{ terms: {terms:?}, public_key: {group_key:?}, .. }}")
    );

    let key_shares = [1, 2].map(|receiver| finish(&creation, &members, receiver));
    let mut secret_nonces = [0, 1].map(|place: usize| {
        let mut fresh = [0x17; 64];
        fresh[0] = u8::try_from(place).unwrap(); // the two halves differ
        SecretNonce::generate(&key_shares[place], &mut fresh).unwrap()
    });
    let signers = [0, 1].map(|place: usize| Signer {
        identifier: key_shares[place].identifier(),
        public_nonce: secret_nonces[place].public_nonce(),
    });
    let session = Session::start(creation.group(), &signers, MESSAGE).unwrap();
    let shares = [0, 1].map(|place: usize| {
        session
            .sign_share(&mut secret_nonces[place], &key_shares[place])
            .unwrap()
    });
    let mut nonce_point = session.combine(&shares).unwrap()[..66].to_vec();
    // The first byte of a signature holds a bit of its number too.
    nonce_point[0] &= !0x02;
    assert_eq!(
        format!("{session:?}"),
        format!("Session {{ public_key: {group_key:?}, nonce_point: {nonce_point:?}, .. }}")
    );
}
