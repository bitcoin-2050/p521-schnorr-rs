// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Functions written again so that the tools of the proofs can read them, against the form they had: the same
//! outputs on inputs drawn from a fixed seed.

use bitcoin2050_p521_schnorr::PUBLIC_KEY_BYTES;
use bitcoin2050_p521_schnorr::hazmat::{challenge, hash_fields};

/// The tag of the challenge in the draft.
const CHALLENGE_TAG: &[u8] = b"schnorr/challenge";
/// The length of the challenge in the draft, in bytes.
const CHALLENGE_BYTES: usize = 32;
/// The length of an encoded point, R or the key, in bytes.
const POINT_BYTES: usize = PUBLIC_KEY_BYTES;
/// Drawn inputs for each comparison.
const DRAWS: usize = 200;

/// A small generator of bytes, so that the draws are the same on every run.
struct Draws(u64);

impl Draws {
    fn next_byte(&mut self) -> u8 {
        // The constants of Knuth's MMIX generator.
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0.to_be_bytes()[0]
    }

    fn bytes<const LENGTH: usize>(&mut self) -> [u8; LENGTH] {
        core::array::from_fn(|_| self.next_byte())
    }

    fn message(&mut self) -> Vec<u8> {
        let length = usize::from(self.next_byte()) + usize::from(self.next_byte());
        (0..length).map(|_| self.next_byte()).collect()
    }
}

/// The challenge as it was written: through the list of fields.
fn earlier_challenge(
    nonce_point: &[u8; POINT_BYTES],
    public_key: &[u8; POINT_BYTES],
    message: &[u8],
) -> [u8; CHALLENGE_BYTES] {
    hash_fields(CHALLENGE_TAG, &[nonce_point, public_key, message])
}

#[test]
fn passing_the_challenge_is_its_earlier_form_on_drawn_inputs() {
    let mut draws = Draws(0x5eed);
    for _ in 0..DRAWS {
        let nonce_point = draws.bytes::<POINT_BYTES>();
        let public_key = draws.bytes::<POINT_BYTES>();
        let message = draws.message();
        assert_eq!(
            challenge(&nonce_point, &public_key, &message),
            earlier_challenge(&nonce_point, &public_key, &message)
        );
    }
}

#[test]
fn neutral_an_empty_message_and_messages_across_a_block_give_the_earlier_challenge() {
    let mut draws = Draws(0xb10c);
    let nonce_point = draws.bytes::<POINT_BYTES>();
    let public_key = draws.bytes::<POINT_BYTES>();
    // 136 bytes are a block of SHAKE256: lengths around one and two blocks.
    for length in [0, 1, 135, 136, 137, 271, 272, 273] {
        let message = vec![0xa5; length];
        assert_eq!(
            challenge(&nonce_point, &public_key, &message),
            earlier_challenge(&nonce_point, &public_key, &message)
        );
    }
}

#[test]
fn derived_the_challenge_is_the_same_on_every_call() {
    let mut draws = Draws(0xf1e1d);
    let nonce_point = draws.bytes::<POINT_BYTES>();
    let public_key = draws.bytes::<POINT_BYTES>();
    let message = draws.message();
    let first = challenge(&nonce_point, &public_key, &message);
    assert_eq!(challenge(&nonce_point, &public_key, &message), first);
    assert_eq!(
        earlier_challenge(&nonce_point, &public_key, &message),
        first
    );
}

#[test]
fn breaking_a_change_in_any_field_gives_another_challenge() {
    let mut draws = Draws(0xbad);
    let nonce_point = draws.bytes::<POINT_BYTES>();
    let public_key = draws.bytes::<POINT_BYTES>();
    let message = draws.message();
    let original = challenge(&nonce_point, &public_key, &message);

    let mut changed_nonce_point = nonce_point;
    changed_nonce_point[0] ^= 1;
    let mut changed_public_key = public_key;
    changed_public_key[POINT_BYTES - 1] ^= 1;
    let mut longer_message = message.clone();
    longer_message.push(0);
    assert_ne!(
        challenge(&changed_nonce_point, &public_key, &message),
        original
    );
    assert_ne!(
        challenge(&nonce_point, &changed_public_key, &message),
        original
    );
    assert_ne!(
        challenge(&nonce_point, &public_key, &longer_message),
        original
    );
}

#[test]
fn inverse_the_fields_are_read_in_their_order() {
    let mut draws = Draws(0x0de7);
    let nonce_point = draws.bytes::<POINT_BYTES>();
    let public_key = draws.bytes::<POINT_BYTES>();
    let message = draws.message();
    let swapped = challenge(&public_key, &nonce_point, &message);
    assert_ne!(swapped, challenge(&nonce_point, &public_key, &message));
    assert_eq!(
        swapped,
        earlier_challenge(&public_key, &nonce_point, &message)
    );
}
