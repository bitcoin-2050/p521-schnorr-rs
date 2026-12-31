// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The key derivation (`docs/derivation.md`), against the reference written in Python and against itself.

#![cfg(feature = "derivation")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::derivation::{
    ChildIndex, DerivationError, EXTENDED_KEY_BYTES, ExtendedKeyError, ExtendedPublicKey,
    ExtendedSecretKey, key_identifier,
};
use bitcoin2050_p521_schnorr::hazmat::{Scalar, hash_fields, scalar_from_draw};
use bitcoin2050_p521_schnorr::{PublicKeyError, SecretKeyError};
use common::SeededGenerator;

const ROUNDS: usize = 16;
const HARDENED: u32 = 1 << 31;

fn path(raw_indexes: &[u32]) -> Vec<ChildIndex> {
    raw_indexes
        .iter()
        .map(|raw| ChildIndex::from_raw(*raw))
        .collect()
}

fn draw_root(seed: u64) -> ExtendedSecretKey {
    let mut bytes = [0; 64];
    SeededGenerator::new(seed).fill(&mut bytes);
    ExtendedSecretKey::from_seed(&bytes).unwrap()
}

fn draw_index(generator: &mut SeededGenerator) -> u32 {
    let mut bytes = [0; 4];
    generator.fill(&mut bytes);
    u32::from_be_bytes(bytes)
}

fn secret_bytes(key: &ExtendedSecretKey) -> [u8; EXTENDED_KEY_BYTES] {
    let mut bytes = [0; EXTENDED_KEY_BYTES];
    key.write(&mut bytes).unwrap();
    bytes
}

/// A line of `derivations.txt`.
struct Vector {
    name: String,
    seed: Vec<u8>,
    path: Vec<ChildIndex>,
    extended_secret_key: Vec<u8>,
    extended_public_key: Vec<u8>,
}

/// The paths followed by the reference written in Python (`tests/data/README.md`).
fn vectors() -> Vec<Vector> {
    let bytes = |field: &str| match field {
        "-" => Vec::new(),
        hex => common::bytes_from_hex(hex),
    };
    include_str!("data/derivations.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            Vector {
                name: fields[0].to_owned(),
                seed: bytes(fields[1]),
                path: bytes(fields[2])
                    .as_chunks()
                    .0
                    .iter()
                    .map(|index| ChildIndex::from_raw(u32::from_be_bytes(*index)))
                    .collect(),
                extended_secret_key: bytes(fields[3]),
                extended_public_key: bytes(fields[4]),
            }
        })
        .collect()
}

#[test]
fn passing_every_path_of_the_python_reference_is_reproduced() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 36);
    for vector in vectors {
        let root = ExtendedSecretKey::from_seed(&vector.seed).unwrap();
        let secret_side = root.derive(&vector.path).unwrap();
        assert_eq!(
            secret_bytes(&secret_side).to_vec(),
            vector.extended_secret_key,
            "{}",
            vector.name
        );
        assert_eq!(
            secret_side.to_public().to_bytes().unwrap().to_vec(),
            vector.extended_public_key,
            "{}",
            vector.name
        );
        if vector.path.iter().all(|index| !index.is_hardened()) {
            let public_side = root.to_public().derive(&vector.path).unwrap();
            assert_eq!(
                public_side.to_bytes().unwrap().to_vec(),
                vector.extended_public_key,
                "{}",
                vector.name
            );
        }
    }
}

#[test]
fn passing_a_derived_key_signs_like_any_other() {
    let root = draw_root(0x2900);
    let indexes = path(&[3, 5]);
    let secret_side = root.derive(&indexes).unwrap();
    let public_side = root.to_public().derive(&indexes).unwrap();
    let signature = secret_side.secret_key().sign(b"message", &[9; 32]).unwrap();
    assert_eq!(
        public_side.public_key().verify(b"message", &signature),
        Ok(())
    );
}

#[test]
fn breaking_a_seed_of_another_length_is_refused() {
    for length in [0, 31, 65, 1000] {
        let seed = vec![1; length];
        assert_eq!(
            ExtendedSecretKey::from_seed(&seed).err(),
            Some(DerivationError::SeedWrongLength { length })
        );
        let mut place = Some(draw_root(0x2901));
        assert_eq!(
            ExtendedSecretKey::from_seed_into(&mut place, &seed),
            Err(DerivationError::SeedWrongLength { length })
        );
        assert!(place.is_none());
    }
}

#[test]
fn breaking_a_public_key_has_no_hardened_child() {
    let public_root = draw_root(0x2902).to_public();
    for refused in [HARDENED, HARDENED + 1, u32::MAX] {
        assert_eq!(
            public_root.derive(&path(&[0, HARDENED - 1, refused, 0])),
            Err(DerivationError::HardenedFromAPublicKey { position: 2 })
        );
    }
}

#[test]
fn breaking_a_tree_has_255_levels() {
    let root = draw_root(0x2903);
    let deepest = root.derive(&path(&[0; 255])).unwrap();
    assert_eq!(secret_bytes(&deepest)[7], 255);
    assert_eq!(
        deepest.derive(&path(&[0])).err(),
        Some(DerivationError::TooDeep { position: 0 })
    );
    assert_eq!(
        root.derive(&path(&[0; 256])).err(),
        Some(DerivationError::TooDeep { position: 255 })
    );
    let mut place = Some(draw_root(0x2904));
    assert_eq!(
        root.derive_into(&mut place, &path(&[0; 256])),
        Err(DerivationError::TooDeep { position: 255 })
    );
    assert!(place.is_none());
    assert_eq!(
        root.to_public().derive(&path(&[0; 256])),
        Err(DerivationError::TooDeep { position: 255 })
    );
}

#[test]
fn breaking_each_refusal_of_an_extended_key_has_its_error() {
    let root = draw_root(0x2905);
    let bytes = secret_bytes(&root);
    let mut longer = bytes.to_vec();
    longer.push(0);
    for wrong_length in [&bytes[..0], &bytes[..145], &longer] {
        assert_eq!(
            ExtendedSecretKey::from_bytes(wrong_length).err(),
            Some(ExtendedKeyError::WrongLength {
                length: wrong_length.len()
            })
        );
    }
    let changes = [
        (0, b'Q', ExtendedKeyError::UnknownFormat),
        (4, 5, ExtendedKeyError::UnknownFormat),
        (5, 2, ExtendedKeyError::UnknownFormat),
        (6, 1, ExtendedKeyError::WrongKind { kind: 1 }),
        (6, 2, ExtendedKeyError::WrongKind { kind: 2 }),
        (11, 1, ExtendedKeyError::RootWithAParent),
        (15, 1, ExtendedKeyError::RootWithAParent),
        (
            80,
            2,
            ExtendedKeyError::SecretKey(SecretKeyError::NotBelowOrder),
        ),
    ];
    for (offset, value, error) in changes {
        let mut altered_bytes = bytes;
        altered_bytes[offset] = value;
        assert_eq!(
            ExtendedSecretKey::from_bytes(&altered_bytes).err(),
            Some(error)
        );
    }
    let mut without_key = bytes;
    without_key[80..].fill(0);
    assert_eq!(
        ExtendedSecretKey::from_bytes(&without_key).err(),
        Some(ExtendedKeyError::SecretKey(SecretKeyError::Zero))
    );
    let mut public_bytes = root.to_public().to_bytes().unwrap();
    assert_eq!(
        ExtendedSecretKey::from_bytes(&public_bytes).err(),
        Some(ExtendedKeyError::WrongKind { kind: 1 })
    );
    assert_eq!(
        ExtendedPublicKey::from_bytes(&bytes),
        Err(ExtendedKeyError::WrongKind { kind: 0 })
    );
    public_bytes[80] |= 0x02;
    let first_byte = public_bytes[80];
    assert_eq!(
        ExtendedPublicKey::from_bytes(&public_bytes),
        Err(ExtendedKeyError::PublicKey(
            PublicKeyError::ReservedBitsSet { first_byte }
        ))
    );
}

#[test]
fn breaking_an_index_of_31_bits_has_no_more() {
    assert_eq!(ChildIndex::normal(HARDENED), None);
    assert_eq!(ChildIndex::hardened(HARDENED), None);
    assert_eq!(ChildIndex::hardened(u32::MAX), None);
}

#[test]
fn neutral_no_index_gives_the_key_itself_and_the_start_stays() {
    let root = draw_root(0x2906);
    let before = secret_bytes(&root);
    assert_eq!(secret_bytes(&root.derive(&[]).unwrap()), before);
    assert_eq!(root.to_public().derive(&[]), Ok(root.to_public()));
    assert!(root.derive(&path(&[HARDENED])).is_ok());
    assert_eq!(secret_bytes(&root), before);
}

#[test]
fn neutral_a_path_at_once_equals_its_steps() {
    let root = draw_root(0x2907);
    let indexes = path(&[HARDENED + 44, 1, HARDENED - 1, u32::MAX, 0]);
    let mut by_steps = root.derive(&[]).unwrap();
    for index in &indexes {
        by_steps = by_steps.derive(&[*index]).unwrap();
    }
    assert_eq!(
        secret_bytes(&by_steps),
        secret_bytes(&root.derive(&indexes).unwrap())
    );
}

#[test]
fn inverse_an_extended_key_is_read_back() {
    let mut generator = SeededGenerator::new(0x2908);
    let mut key = draw_root(0x2909);
    for _ in 0..ROUNDS {
        let bytes = secret_bytes(&key);
        let read_key = ExtendedSecretKey::from_bytes(&bytes).unwrap();
        assert_eq!(secret_bytes(&read_key), bytes);
        let public_key = read_key.to_public();
        assert_eq!(
            ExtendedPublicKey::from_bytes(&public_key.to_bytes().unwrap()),
            Ok(public_key)
        );
        key = read_key
            .derive(&path(&[draw_index(&mut generator)]))
            .unwrap();
    }
}

#[test]
fn inverse_an_index_is_read_back() {
    for number in [0, 1, HARDENED - 1] {
        let normal = ChildIndex::normal(number).unwrap();
        let hardened = ChildIndex::hardened(number).unwrap();
        assert!(!normal.is_hardened() && hardened.is_hardened());
        assert_eq!(normal.to_raw(), number);
        assert_eq!(hardened.to_raw(), number + HARDENED);
        assert_eq!(ChildIndex::from_raw(hardened.to_raw()), hardened);
    }
}

/// The danger the page warns of: an extended public key and the secret of a normal child give the parent.
#[test]
fn inverse_a_normal_child_gives_its_parent_away() {
    let parent = draw_root(0x290a);
    let child = parent.derive(&path(&[12])).unwrap();
    let watcher = parent.to_public().to_bytes().unwrap();
    let mut draw = [0; 66];
    let stream: [u8; 130] = hash_fields(
        b"hd/normal",
        &[&watcher[16..80], &watcher[80..], &[0, 0, 0, 12]],
    );
    draw.copy_from_slice(&stream[..66]);
    let tweak = scalar_from_draw(&mut draw);
    let child_secret: [u8; 66] = secret_bytes(&child)[80..].try_into().unwrap();
    let found_secret = Scalar::from_bytes(&child_secret)
        .unwrap()
        .add(&tweak.negate());
    assert_eq!(found_secret.to_bytes(), secret_bytes(&parent)[80..]);
}

#[test]
fn derived_both_sides_reach_the_same_child() {
    let mut generator = SeededGenerator::new(0x290b);
    for round in 0..ROUNDS {
        let root = draw_root(0x2a00 + round as u64);
        let indexes: Vec<ChildIndex> = (0..3)
            .map(|_| ChildIndex::from_raw(draw_index(&mut generator) % HARDENED))
            .collect();
        assert_eq!(
            root.to_public().derive(&indexes),
            Ok(root.derive(&indexes).unwrap().to_public())
        );
    }
}

#[test]
fn derived_the_children_of_a_key_carry_its_fingerprint() {
    let parent = draw_root(0x290c);
    let identifier = key_identifier(parent.secret_key().public_key());
    for raw in [0x0102_0304, 0x8102_0304_u32] {
        let bytes = secret_bytes(&parent.derive(&path(&[raw])).unwrap());
        assert_eq!(bytes[7], 1);
        assert_eq!(bytes[8..12], identifier[..4]);
        assert_eq!(bytes[12..16], raw.to_be_bytes());
    }
}

#[test]
fn derived_no_text_shows_a_secret() {
    let key = draw_root(0x290d);
    let text = format!("{key:?}");
    let public_text = format!("{:?}", key.secret_key().public_key());
    assert!(text.contains(&public_text));
    let secret_hex = common::hex_from_bytes(&secret_bytes(&key)[80..]);
    assert!(!text.contains(&secret_hex));
    let child = key.derive(&path(&[7])).unwrap().to_public();
    assert_eq!(
        format!("{child:?}"),
        format!(
            "ExtendedPublicKey {{ public_key: {:?}, depth: 1, child_index: 7, .. }}",
            child.public_key()
        )
    );
    for error in [
        DerivationError::SeedWrongLength { length: 3 }.to_string(),
        DerivationError::HardenedFromAPublicKey { position: 3 }.to_string(),
        DerivationError::TooDeep { position: 3 }.to_string(),
        DerivationError::KeyIsZero { position: 3 }.to_string(),
        ExtendedKeyError::WrongLength { length: 3 }.to_string(),
        ExtendedKeyError::WrongKind { kind: 3 }.to_string(),
    ] {
        assert!(error.contains('3'), "{error}");
    }
}
