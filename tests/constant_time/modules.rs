// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The steps of the modules that touch a secret: a tweaked key, a derived one, a pre-signature, and what a
//! member of a joint or of a threshold signature does. The verification of a result is left out: it reads
//! public values only.

use std::hint::black_box;
use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::derivation::{ChildIndex, ExtendedSecretKey};
use bitcoin2050_p521_schnorr::{SecretKey, frost, musig2};

use super::dudect::{Expected, Randomness, Secrets, holds};
use super::{AUXILIARY, MESSAGE, of_521_bits};

/// Where the key of an extended key is in its bytes, and what comes before it: a root with a chain code.
const EXTENDED_KEY_BYTES: usize = 146;
const KEY_AT: usize = 80;

fn secret_key(bytes: [u8; 66]) -> SecretKey {
    SecretKey::from_bytes(&of_521_bits(bytes)).unwrap()
}

/// Times one step on secret keys.
fn step_holds(name: &str, randomness: &mut Randomness, step: impl FnMut(&SecretKey)) -> bool {
    let keys = Secrets::draw(randomness, secret_key);
    holds(name, Expected::NoLeak, &keys, randomness, step)
}

fn tweak_holds(randomness: &mut Randomness) -> bool {
    let tweak = of_521_bits(randomness.bytes());
    step_holds("tweak: a secret key plus a number", randomness, |key| {
        let mut place = None;
        black_box(key.add_raw_tweak_into(&mut place, &tweak)).unwrap();
        black_box(&place);
    })
}

fn derivation_holds(randomness: &mut Randomness) -> bool {
    let mut root = [0; EXTENDED_KEY_BYTES];
    ExtendedSecretKey::from_seed(&[7; 64])
        .unwrap()
        .write(&mut root)
        .unwrap();
    let keys = Secrets::draw(randomness, |bytes| {
        let mut extended_bytes = root;
        extended_bytes[KEY_AT..].copy_from_slice(&of_521_bits(bytes));
        ExtendedSecretKey::from_bytes(&extended_bytes).unwrap()
    });
    let path = [ChildIndex::hardened(0).unwrap()];
    let name = "derivation: a hardened child";
    holds(name, Expected::NoLeak, &keys, randomness, |key| {
        let mut place = None;
        black_box(key.derive_into(&mut place, &path)).unwrap();
        black_box(&place);
    })
}

fn adaptor_holds(randomness: &mut Randomness) -> bool {
    let adaptor_point = *secret_key(randomness.bytes()).public_key();
    step_holds(
        "adaptor: a pre-signature, without its verification",
        randomness,
        |key| {
            black_box(key.presign_not_verified(MESSAGE, &adaptor_point, &AUXILIARY)).unwrap();
        },
    )
}

/// The nonce and the share of the first of two members who sign together.
fn joint_signature_holds(randomness: &mut Randomness) -> bool {
    let is_nonce_fine = step_holds("musig2: the nonce of a member", randomness, |key| {
        let mut place = None;
        let purpose = musig2::NoncePurpose::AnyGroup;
        let mut fresh = [1; 32];
        black_box(musig2::SecretNonce::generate_into(
            &mut place, key, purpose, &mut fresh,
        ))
        .unwrap();
        black_box(&place);
    });
    let members = [(); 2].map(|()| secret_key(randomness.bytes()));
    let public_keys = members.each_ref().map(|key| *key.public_key());
    let group = musig2::Group::from_keys(&public_keys).unwrap();
    let nonces = members.each_ref().map(|key| {
        let purpose = musig2::NoncePurpose::AnyGroup;
        musig2::SecretNonce::generate(key, purpose, &mut [1; 32]).unwrap()
    });
    let public_nonces = nonces.each_ref().map(musig2::SecretNonce::public_nonce);
    let session = musig2::Session::start(&group, &public_nonces, MESSAGE).unwrap();
    let is_share_fine = step_holds(
        "musig2: the share of a member, without its verification",
        randomness,
        |key| {
            black_box(session.number_not_verified(0, &nonces[0], key));
        },
    );
    is_nonce_fine && is_share_fine
}

/// The share a dealer gives, the nonce and the share of the first of two members of a shared key.
fn threshold_signature_holds(randomness: &mut Randomness) -> bool {
    let identifiers = [1, 2].map(|number| NonZeroU16::new(number).unwrap());
    let pairs = Secrets::draw(randomness, |bytes: [u8; 132]| {
        let (keys, _) = bytes.as_chunks::<66>();
        [secret_key(keys[0]), secret_key(keys[1])]
    });
    let name = "frost: the share a dealer gives";
    let is_dealing_fine = holds(name, Expected::NoLeak, &pairs, randomness, |dealer_keys| {
        let mut share = [0; 66];
        black_box(frost::deal_share(&mut share, dealer_keys, identifiers[0])).unwrap();
        black_box(&share);
    });

    let dealer_keys = [(); 2].map(|()| secret_key(randomness.bytes()));
    let commitment = dealer_keys.each_ref().map(|key| *key.public_key());
    let group = frost::Group::from_commitment(&commitment).unwrap();
    let nonces = identifiers.map(|identifier| {
        let mut share = [0; 66];
        frost::deal_share(&mut share, &dealer_keys, identifier).unwrap();
        let key_share = frost::KeyShare::accept(&group, identifier, &share).unwrap();
        frost::SecretNonce::generate(&key_share, &mut fresh_bytes()).unwrap()
    });
    let signers = [0, 1].map(|place: usize| frost::Signer {
        identifier: identifiers[place],
        public_nonce: nonces[place].public_nonce(),
    });
    let session = frost::Session::start(&group, &signers, MESSAGE).unwrap();
    let is_share_fine = step_holds(
        "frost: the share of a member, without its verification",
        randomness,
        |key| {
            black_box(session.number_not_verified(0, &nonces[0], key));
        },
    );
    is_dealing_fine && shared_nonce_holds(randomness, identifiers[0]) && is_share_fine
}

/// The nonce of a member, for a share that is the constant term of its own key.
fn shared_nonce_holds(randomness: &mut Randomness, identifier: NonZeroU16) -> bool {
    let shares = Secrets::draw(randomness, |bytes: [u8; 132]| {
        let (keys, _) = bytes.as_chunks::<66>();
        let dealer_keys = [secret_key(keys[0]), secret_key(keys[1])];
        let commitment = dealer_keys.each_ref().map(|key| *key.public_key());
        let group = frost::Group::from_commitment(&commitment).unwrap();
        let mut share = [0; 66];
        frost::deal_share(&mut share, &dealer_keys, identifier).unwrap();
        frost::KeyShare::accept(&group, identifier, &share).unwrap()
    });
    let name = "frost: the nonce of a member";
    holds(name, Expected::NoLeak, &shares, randomness, |key_share| {
        let mut place = None;
        let mut fresh = fresh_bytes();
        black_box(frost::SecretNonce::generate_into(
            &mut place, key_share, &mut fresh,
        ))
        .unwrap();
        black_box(&place);
    })
}

/// 64 bytes whose halves differ, as the module asks.
fn fresh_bytes() -> [u8; 64] {
    let mut next_byte = 1..;
    std::array::from_fn(|_| next_byte.next().unwrap())
}

/// Every step, whatever the verdict of the one before: a run shows them all.
pub(crate) fn modules_hold(randomness: &mut Randomness) -> bool {
    let verdicts = [
        tweak_holds(randomness),
        derivation_holds(randomness),
        adaptor_holds(randomness),
        joint_signature_holds(randomness),
        threshold_signature_holds(randomness),
    ];
    verdicts.iter().all(|is_fine| *is_fine)
}
