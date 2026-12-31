// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The tests of a machine that fails: a multiplication that gives no point, and a memory that loses a bit of what a key or
//! a session keeps. They are here for what no program can reach from outside.
//!
//! What is given out must be right, or be an error that says what happened: not that a key is zero, nor that somebody
//! cheats.

extern crate std;

use core::cell::Cell;
use core::num::NonZeroU16;
use std::vec::Vec;

use crate::adaptor::{ExtractionError, PreSignature};
use crate::derivation::{
    ChildIndex, DerivationError, EXTENDED_KEY_BYTES, ExtendedSecretKey, PlaceTwice,
};
use crate::field::FieldElement;
use crate::generator_multiply::ProjectivePoint;
use crate::point::{AffinePoint, JacobianPoint};
use crate::sign::SecretKey;
use crate::tweak::TweakError;
use crate::verify::PublicKey;
use crate::{ComputationFault, SecretKeyError, SignError, frost, musig2};

const MESSAGE: &[u8] = b"a payment";
const FIVE: [u8; 66] = {
    let mut bytes = [0; 66];
    bytes[65] = 5;
    bytes
};

const NORMAL_CHILD: ChildIndex = ChildIndex::from_raw(3);
const HARDENED_CHILD: ChildIndex = ChildIndex::from_raw((1 << 31) + 3);
/// Nine limbs of 64 bits.
const SECRET_BIT_COUNT: usize = 576;

std::thread_local! {
    /// How many multiplications still succeed before one fails, or nothing when none does.
    static PRODUCTS_BEFORE_THE_FAULT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Asked by `multiply_generator_secret`, in the tests alone.
pub(crate) fn does_this_product_fail() -> bool {
    PRODUCTS_BEFORE_THE_FAULT.with(|products_left| match products_left.get() {
        None => false,
        Some(0) => true,
        Some(count) => {
            products_left.set(Some(count - 1));
            false
        }
    })
}

/// What a work answers when the multiplication that comes after so many others fails.
fn with_a_fault_after<Answer>(product_count: usize, work: impl FnOnce() -> Answer) -> Answer {
    PRODUCTS_BEFORE_THE_FAULT.set(Some(product_count));
    let answer = work();
    PRODUCTS_BEFORE_THE_FAULT.set(None);
    answer
}

fn drawn_key(first: u8) -> SecretKey {
    let mut bytes = [first; 66];
    bytes[0] = 0;
    SecretKey::from_bytes(&bytes).unwrap_or_else(|_| unreachable!())
}

fn extended_bytes_of(
    key: &ExtendedSecretKey,
) -> Result<[u8; EXTENDED_KEY_BYTES], ComputationFault> {
    let mut bytes = [0; EXTENDED_KEY_BYTES];
    key.write(&mut bytes)?;
    Ok(bytes)
}

fn identifier(number: u16) -> NonZeroU16 {
    NonZeroU16::new(number).unwrap_or_else(|| unreachable!())
}

fn fresh_bytes<const COUNT: usize>() -> [u8; COUNT] {
    core::array::from_fn(|place| u8::try_from(place + 1).unwrap_or(u8::MAX))
}

fn public_keys_of(keys: &[SecretKey]) -> Vec<PublicKey> {
    keys.iter().map(|key| *key.public_key()).collect()
}

/// A processor that failed during `k G` gives a point off the curve, or infinity: neither is given.
#[test]
fn breaking_a_product_that_is_off_the_curve_is_not_given() {
    let generator = AffinePoint::GENERATOR;
    let mut sum = ProjectivePoint {
        x_numerator: generator.x_coordinate,
        y_numerator: generator.y_coordinate,
        z_denominator: FieldElement::ONE,
    };
    assert!(sum.to_affine().is_some());
    sum.y_numerator = sum.y_numerator.add(&FieldElement::ONE);
    assert!(sum.to_affine().is_none());
    sum.z_denominator = FieldElement::ZERO;
    assert!(sum.to_affine().is_none());
}

/// A sum that the fast additions spoiled may hold only zeroes: it equals no point.
#[test]
fn breaking_a_spoiled_sum_equals_no_point() {
    let spoiled = JacobianPoint {
        x_numerator: FieldElement::ZERO,
        y_numerator: FieldElement::ZERO,
        z_denominator: FieldElement::ZERO,
    };
    assert!(!spoiled.equals_affine(&AffinePoint::GENERATOR));
}

#[test]
fn breaking_a_product_that_failed_gives_no_key_and_no_signature() {
    let key = drawn_key(7);
    assert_eq!(
        with_a_fault_after(0, || SecretKey::from_bytes(&FIVE).err()),
        Some(SecretKeyError::ComputationFault)
    );
    assert_eq!(
        with_a_fault_after(0, || key.sign(MESSAGE, &[3; 32])),
        Err(SignError::ComputationFault)
    );
}

#[test]
fn breaking_a_product_that_failed_gives_no_tweaked_key_and_no_child() -> Result<(), DerivationError>
{
    let key = drawn_key(7);
    let public_key = key.public_key();
    let fault = TweakError::ComputationFault;
    assert_eq!(
        [
            with_a_fault_after(0, || public_key.commit(MESSAGE).err()),
            with_a_fault_after(0, || public_key.add_raw_tweak(&FIVE).err()),
            with_a_fault_after(0, || key.commit(MESSAGE).err()),
            with_a_fault_after(0, || key.add_raw_tweak(&FIVE).err()),
        ],
        [Some(fault); 4]
    );
    // The key is checked with a first product; the second one makes the new key.
    assert_eq!(
        [
            with_a_fault_after(1, || key.commit(MESSAGE).err()),
            with_a_fault_after(1, || key.add_raw_tweak(&FIVE).err()),
        ],
        [Some(fault); 2]
    );

    let root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let path = [ChildIndex::from_raw(3)];
    assert_eq!(
        [
            with_a_fault_after(0, || ExtendedSecretKey::from_seed(&[1; 32]).err()),
            with_a_fault_after(0, || root.derive(&path).err()),
            with_a_fault_after(1, || root.derive(&path).err()),
            with_a_fault_after(0, || root.to_public().derive(&path).err()),
        ],
        [Some(DerivationError::ComputationFault); 4]
    );
    Ok(())
}

/// The bytes of a key that cannot be checked are not given: the place where they go is zeroed.
#[test]
fn breaking_a_product_that_failed_writes_no_secret() -> Result<(), AnyError> {
    let key = drawn_key(7);
    let mut bytes = [0xa5; 66];
    assert_eq!(
        with_a_fault_after(0, || key.write_to(&mut bytes)),
        Err(ComputationFault)
    );
    assert_eq!(bytes, [0; 66]);

    let root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let mut extended_bytes = [0xa5; EXTENDED_KEY_BYTES];
    assert_eq!(
        with_a_fault_after(0, || root.write(&mut extended_bytes)),
        Err(ComputationFault)
    );
    assert_eq!(extended_bytes, [0; EXTENDED_KEY_BYTES]);
    Ok(())
}

/// What is made of a secret that lost a bit is a good key, but another one: nothing in it would say so. Every bit of the
/// secret is lost in turn, those that a limb does not use included.
#[test]
fn breaking_any_bit_lost_in_a_secret_makes_no_other_key() -> Result<(), AnyError> {
    let root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let extended_bytes = extended_bytes_of(&root)?;
    let paths = [&[][..], &[NORMAL_CHILD][..], &[HARDENED_CHILD][..]];
    for bit in 0..SECRET_BIT_COUNT {
        let mut damaged = ExtendedSecretKey::from_bytes(&extended_bytes)?;
        damaged.secret_key.secret.lose_a_bit(bit);
        for path in paths {
            let answer = damaged.derive(path).err();
            assert_eq!(answer, Some(DerivationError::ComputationFault), "bit {bit}");
        }
        let key = &damaged.secret_key;
        let answers = [key.commit(MESSAGE).err(), key.add_raw_tweak(&FIVE).err()];
        assert_eq!(
            answers,
            [Some(TweakError::ComputationFault); 2],
            "bit {bit}"
        );
    }
    Ok(())
}

/// Bytes are kept to be read on another day: those of a secret that lost a bit would be found out then, when the key is
/// gone.
#[test]
fn breaking_any_bit_lost_in_a_secret_is_not_written() -> Result<(), AnyError> {
    let root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let root_bytes = extended_bytes_of(&root)?;
    let mut share = shared_inputs()?.key_share;
    for bit in 0..SECRET_BIT_COUNT {
        let mut damaged = ExtendedSecretKey::from_bytes(&root_bytes)?;
        damaged.secret_key.secret.lose_a_bit(bit);
        let mut extended_bytes = [0xa5; EXTENDED_KEY_BYTES];
        assert_eq!(damaged.write(&mut extended_bytes), Err(ComputationFault));
        assert_eq!(extended_bytes, [0; EXTENDED_KEY_BYTES], "bit {bit}");

        let mut bytes = [0xa5; 66];
        assert_eq!(
            damaged.secret_key.write_to(&mut bytes),
            Err(ComputationFault)
        );
        assert_eq!(bytes, [0; 66], "bit {bit}");

        share.secret_share.secret.lose_a_bit(bit);
        let mut share_bytes = [0xa5; frost::SECRET_SHARE_BYTES];
        assert_eq!(share.write_secret(&mut share_bytes), Err(ComputationFault));
        assert_eq!(share_bytes, [0; frost::SECRET_SHARE_BYTES], "bit {bit}");
        share.secret_share.secret.lose_a_bit(bit);
    }
    Ok(())
}

/// A chain code goes with every good key: with a bit of it lost, the children are those of another tree, on both sides.
#[test]
fn breaking_any_bit_lost_in_a_place_gives_nothing() -> Result<(), AnyError> {
    let mut root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let mut watcher = root.to_public();
    let fault = Some(DerivationError::ComputationFault);
    for bit in 0..PlaceTwice::BIT_COUNT {
        root.place.lose_a_bit(bit);
        watcher.place.lose_a_bit(bit);
        for path in [&[][..], &[NORMAL_CHILD][..]] {
            assert_eq!(root.derive(path).err(), fault, "bit {bit}");
            assert_eq!(watcher.derive(path).err(), fault, "bit {bit}");
        }
        assert_eq!(extended_bytes_of(&root), Err(ComputationFault), "bit {bit}");
        assert_eq!(watcher.to_bytes(), Err(ComputationFault), "bit {bit}");
        assert_eq!(root.to_public().to_bytes(), Err(ComputationFault));
        root.place.lose_a_bit(bit);
        watcher.place.lose_a_bit(bit);
    }
    Ok(())
}

/// The bit is put back: the key was refused, and nothing in it was spoiled.
#[test]
fn inverse_a_key_whose_bit_is_put_back_derives_again() -> Result<(), AnyError> {
    let mut root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let expected = extended_bytes_of(&root.derive(&[HARDENED_CHILD])?)?;
    for _ in 0..2 {
        root.secret_key.secret.lose_a_bit(77);
        root.place.lose_a_bit(78);
    }
    assert_eq!(
        extended_bytes_of(&root.derive(&[HARDENED_CHILD])?)?,
        expected
    );
    Ok(())
}

#[test]
fn breaking_a_product_that_failed_gives_no_presignature_and_no_secret() -> Result<(), SignError> {
    let (signer, lock) = (drawn_key(7), drawn_key(8));
    let presign = || signer.presign(MESSAGE, lock.public_key(), &[4; 32]);
    let presignature: PreSignature = presign()?;
    assert_eq!(
        with_a_fault_after(0, presign).err(),
        Some(SignError::ComputationFault)
    );
    let signature = presignature
        .complete(signer.public_key(), MESSAGE, &lock)
        .map_err(|_| SignError::SelfVerificationFailed)?;
    assert_eq!(
        with_a_fault_after(0, || {
            presignature.extract(lock.public_key(), &signature).err()
        }),
        Some(ExtractionError::ComputationFault)
    );
    Ok(())
}

/// Two members, their nonces and what they sign.
struct JointInputs {
    keys: [SecretKey; 2],
    public_keys: Vec<PublicKey>,
    nonces: [musig2::SecretNonce; 2],
    public_nonces: [musig2::PublicNonce; 2],
}

/// A nonce drawn before its group is not compared with it: what the session does of a group that changed is seen.
fn draw_joint_nonce(key: &SecretKey) -> Result<musig2::SecretNonce, musig2::NonceError> {
    musig2::SecretNonce::generate(key, musig2::NoncePurpose::AnyGroup, &mut fresh_bytes())
}

fn joint_inputs() -> Result<JointInputs, musig2::NonceError> {
    let keys = [drawn_key(3), drawn_key(4)];
    let nonces = [draw_joint_nonce(&keys[0])?, draw_joint_nonce(&keys[1])?];
    Ok(JointInputs {
        public_keys: public_keys_of(&keys),
        public_nonces: nonces.each_ref().map(musig2::SecretNonce::public_nonce),
        keys,
        nonces,
    })
}

type AnyError = std::boxed::Box<dyn std::error::Error>;

#[test]
fn breaking_a_product_that_failed_accuses_no_member_of_a_joint_signature() -> Result<(), AnyError> {
    let mut inputs = joint_inputs()?;
    let group = musig2::Group::from_keys(&inputs.public_keys)?;
    assert_eq!(
        with_a_fault_after(0, || group.add_raw_tweak(&FIVE).err()),
        Some(musig2::GroupError::ComputationFault)
    );
    // A nonce takes two products: each of them fails in turn.
    for product_count in 0..2 {
        assert_eq!(
            with_a_fault_after(product_count, || draw_joint_nonce(&inputs.keys[0]).err()),
            Some(musig2::NonceError::ComputationFault)
        );
    }
    let session = musig2::Session::start(&group, &inputs.public_nonces, MESSAGE)?;
    let share = session.sign_share(&mut inputs.nonces[0], &inputs.keys[0])?;
    assert_eq!(
        with_a_fault_after(0, || session.verify_share(0, &share)),
        Err(musig2::CombineError::ComputationFault)
    );
    assert_eq!(session.verify_share(0, &share), Ok(()));
    Ok(())
}

/// A share is made of what the session keeps and checked with it: a bit lost there gives a wrong share that this check
/// alone would accept.
#[test]
fn breaking_a_bit_lost_in_a_joint_session_gives_no_share() -> Result<(), AnyError> {
    let changes: [fn(&mut musig2::Session<'_>); 4] = [
        |session| session.nonce_point[40] ^= 1,
        |session| session.binding = session.binding.add(&crate::scalar::Scalar::ONE),
        |session| session.challenge = session.challenge.add(&crate::scalar::Scalar::ONE),
        |session| {
            let mut sums = session.nonce_sums.to_bytes();
            sums[100] ^= 1;
            session.nonce_sums = musig2::PublicNonce::from_bytes(sums);
        },
    ];
    for change in changes {
        let mut inputs = joint_inputs()?;
        let group = musig2::Group::from_keys(&inputs.public_keys)?;
        let mut session = musig2::Session::start(&group, &inputs.public_nonces, MESSAGE)?;
        change(&mut session);
        assert_eq!(
            session.sign_share(&mut inputs.nonces[0], &inputs.keys[0]),
            Err(musig2::ShareError::SelfVerificationFailed)
        );
    }
    Ok(())
}

#[test]
fn breaking_a_bit_lost_in_a_joint_group_gives_no_session_and_no_share() -> Result<(), AnyError> {
    let mut inputs = joint_inputs()?;
    let mut group = musig2::Group::from_keys(&inputs.public_keys)?;
    group.public_key.encoding[40] ^= 1;
    assert_eq!(
        group.add_raw_tweak(&FIVE).err(),
        Some(musig2::GroupError::ComputationFault)
    );
    assert_eq!(
        musig2::Session::start(&group, &inputs.public_nonces, MESSAGE).err(),
        Some(musig2::SessionError::ComputationFault)
    );

    // L is lost once the group is made: the session starts, and its member signs with other weights.
    let mut other_group = musig2::Group::from_keys(&inputs.public_keys)?;
    other_group.list_hash[5] ^= 1;
    let session = musig2::Session::start(&other_group, &inputs.public_nonces, MESSAGE)?;
    assert_eq!(
        session.sign_share(&mut inputs.nonces[0], &inputs.keys[0]),
        Err(musig2::ShareError::SelfVerificationFailed)
    );

    inputs.public_keys[1].encoding[40] ^= 1;
    assert_eq!(
        musig2::Group::from_keys(&inputs.public_keys).err(),
        Some(musig2::GroupError::ComputationFault)
    );
    Ok(())
}

/// Two members of a shared key, their nonces and what they sign.
struct SharedInputs {
    commitment: Vec<PublicKey>,
    key_share: frost::KeyShare,
    nonce: frost::SecretNonce,
    signers: [frost::Signer; 2],
}

fn dealt_share(number: u16) -> Result<[u8; frost::SECRET_SHARE_BYTES], frost::DealError> {
    let mut share = [0; frost::SECRET_SHARE_BYTES];
    frost::deal_share(
        &mut share,
        &[drawn_key(3), drawn_key(4)],
        identifier(number),
    )?;
    Ok(share)
}

fn shared_inputs() -> Result<SharedInputs, AnyError> {
    let commitment = public_keys_of(&[drawn_key(3), drawn_key(4)]);
    let group = frost::Group::from_commitment(&commitment)?;
    let draw = |number: u16| -> Result<(frost::KeyShare, frost::SecretNonce), AnyError> {
        let key_share = frost::KeyShare::accept(&group, identifier(number), &dealt_share(number)?)?;
        let nonce = frost::SecretNonce::generate(&key_share, &mut fresh_bytes())?;
        Ok((key_share, nonce))
    };
    let (key_share, nonce) = draw(1)?;
    let (_, other_nonce) = draw(2)?;
    let signers = [(1, &nonce), (2, &other_nonce)].map(|(number, nonce)| frost::Signer {
        identifier: identifier(number),
        public_nonce: nonce.public_nonce(),
    });
    Ok(SharedInputs {
        commitment,
        key_share,
        nonce,
        signers,
    })
}

#[test]
fn breaking_a_product_that_failed_accuses_no_member_of_a_shared_key() -> Result<(), AnyError> {
    let mut inputs = shared_inputs()?;
    let group = frost::Group::from_commitment(&inputs.commitment)?;
    let share_bytes = dealt_share(1)?;
    assert_eq!(
        with_a_fault_after(0, || {
            frost::KeyShare::accept(&group, identifier(1), &share_bytes).err()
        }),
        Some(frost::AcceptError::ComputationFault)
    );
    for product_count in 0..2 {
        assert_eq!(
            with_a_fault_after(product_count, || {
                frost::SecretNonce::generate(&inputs.key_share, &mut fresh_bytes()).err()
            }),
            Some(frost::NonceError::ComputationFault)
        );
    }
    let session = frost::Session::start(&group, &inputs.signers, MESSAGE)?;
    let share = session.sign_share(&mut inputs.nonce, &inputs.key_share)?;
    assert_eq!(
        with_a_fault_after(0, || session.verify_share(0, &share)),
        Err(frost::CombineError::ComputationFault)
    );
    assert_eq!(session.verify_share(0, &share), Ok(()));
    Ok(())
}

/// A share made from a key that lost a bit is refused by its member, who then blames the dealer. The dealer knows first.
#[test]
fn breaking_any_bit_lost_in_a_key_of_the_dealer_deals_no_share() {
    let mut keys = [drawn_key(3), drawn_key(4)];
    let deal = |dealer_keys: &[SecretKey]| {
        let mut share = [0xa5; frost::SECRET_SHARE_BYTES];
        let answer = frost::deal_share(&mut share, dealer_keys, identifier(1));
        (answer, share)
    };
    let refused = (Err(frost::DealError::ComputationFault), [0; 66]);
    for place in 0..keys.len() {
        for bit in 0..SECRET_BIT_COUNT {
            keys[place].secret.lose_a_bit(bit);
            assert_eq!(deal(&keys), refused, "key {place}, bit {bit}");
            keys[place].secret.lose_a_bit(bit);
        }
        assert_eq!(with_a_fault_after(place, || deal(&keys)), refused);
    }
    assert_eq!(deal(&keys).0, Ok(()));
}

/// The members deal good shares, and the processor of the one who checks them fails.
#[test]
fn breaking_a_product_that_failed_accuses_nobody_at_the_end_of_a_creation() -> Result<(), AnyError>
{
    let terms = frost::CreationTerms {
        context: [9; frost::CONTEXT_BYTES],
        threshold: 2,
        member_count: 2,
    };
    let keys = [[drawn_key(3), drawn_key(4)], [drawn_key(5), drawn_key(6)]];
    let commitments = keys.each_ref().map(|own_keys| public_keys_of(own_keys));
    let contribution = |member: usize, number: u16| -> Result<_, AnyError> {
        Ok(frost::Contribution {
            commitment: &commitments[member],
            possession_proof: terms.prove_possession(
                identifier(number),
                &keys[member],
                &[6; 32],
            )?,
        })
    };
    let contributions = [contribution(0, 1)?, contribution(1, 2)?];
    let mut group_commitment = [*keys[0][0].public_key(); 2];
    let creation = frost::Creation::start(&terms, &contributions, &mut group_commitment)?;
    let mut dealt = [[0; frost::SECRET_SHARE_BYTES]; 2];
    for (share, own_keys) in dealt.iter_mut().zip(&keys) {
        frost::deal_share(share, own_keys, identifier(1))?;
    }
    let transcripts = [creation.transcript(); 2];
    let mut place = None;
    let answer = with_a_fault_after(1, || {
        creation.finish_into(&mut place, identifier(1), &dealt, &transcripts)
    });
    let fault = frost::FinishError::Share(frost::AcceptError::ComputationFault);
    assert_eq!(answer, Err(fault));
    assert!(place.is_none());
    Ok(())
}

#[test]
fn breaking_a_bit_lost_in_a_shared_session_gives_no_share() -> Result<(), AnyError> {
    let changes: [fn(&mut frost::Session<'_>); 4] = [
        |session| session.message_hash[5] ^= 1,
        |session| session.signers_hash[5] ^= 1,
        |session| session.nonce_point[40] ^= 1,
        |session| session.challenge = session.challenge.add(&crate::scalar::Scalar::ONE),
    ];
    for change in changes {
        let mut inputs = shared_inputs()?;
        let group = frost::Group::from_commitment(&inputs.commitment)?;
        let mut session = frost::Session::start(&group, &inputs.signers, MESSAGE)?;
        change(&mut session);
        assert_eq!(
            session.sign_share(&mut inputs.nonce, &inputs.key_share),
            Err(frost::ShareError::SelfVerificationFailed)
        );
    }
    Ok(())
}

/// The hash of the group is that of its points, so that the members find the same one, and no session starts with a key
/// whose bytes changed.
#[test]
fn breaking_a_bit_lost_in_the_bytes_of_a_commitment_gives_no_session() -> Result<(), AnyError> {
    let mut inputs = shared_inputs()?;
    let hash = frost::Group::from_commitment(&inputs.commitment)?.hash();
    inputs.commitment[0].encoding[40] ^= 1;
    let group = frost::Group::from_commitment(&inputs.commitment)?;
    assert_eq!(group.hash(), hash);
    assert_eq!(
        frost::Session::start(&group, &inputs.signers, MESSAGE).err(),
        Some(frost::SessionError::ComputationFault)
    );
    Ok(())
}

#[test]
fn breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_child_and_no_proof() -> Result<(), AnyError> {
    let mut root = ExtendedSecretKey::from_seed(&[1; 32])?;
    let public_side = root.to_public();
    root.secret_key.public_key.encoding[40] ^= 1;
    for path in [&[][..], &[ChildIndex::from_raw(3)][..]] {
        assert_eq!(
            root.derive(path).err(),
            Some(DerivationError::ComputationFault)
        );
    }
    // What cannot fail is computed again from the point.
    assert_eq!(root.to_public(), public_side);

    let terms = frost::CreationTerms {
        context: [9; frost::CONTEXT_BYTES],
        threshold: 2,
        member_count: 2,
    };
    for position in 0..2 {
        let mut own_keys = [drawn_key(3), drawn_key(4)];
        own_keys[position].public_key.encoding[40] ^= 1;
        let answer = terms.prove_possession(identifier(1), &own_keys, &[6; 32]);
        let fault = frost::PossessionError::Sign(SignError::ComputationFault);
        assert_eq!(answer, Err(fault));
    }
    Ok(())
}
