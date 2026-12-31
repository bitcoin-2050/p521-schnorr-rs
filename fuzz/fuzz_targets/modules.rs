// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Any bytes where the modules read what comes from someone else. The run stops on a panic, or when a rule
//! does not hold: what is read is written back as the same bytes, a secret that is found is the one of its
//! point, and a signature that comes out is accepted.
//!
//! An input: one byte that chooses the reader, then the fields that this reader takes, then a message. The C
//! library of the same name reads the same inputs, and writes the first ones (`fuzz/make_seeds.py`).

#![no_main]
#![allow(
    missing_docs,
    reason = "the macro of libFuzzer declares a function of its own"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a rule that does not hold must stop the run"
)]

use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::adaptor::{CompletionError, PreSignature};
use bitcoin2050_p521_schnorr::derivation::{ChildIndex, ExtendedPublicKey, ExtendedSecretKey};
use bitcoin2050_p521_schnorr::frost::{self, Contribution, Creation, CreationTerms, KeyShare};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, musig2};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((reader, rest)) = input.split_first() else {
        return;
    };
    // An input too short for its reader, or a key that is refused, is left out.
    let _: Option<()> = match reader % 5 {
        0 => read_extended_keys(rest),
        1 => read_adaptor_signature(rest),
        2 => read_joint_signature(rest),
        3 => read_threshold_signature(rest),
        _ => read_key_creation(rest),
    };
});

/// The next bytes of an input.
fn take<const LENGTH: usize>(input: &mut &[u8]) -> Option<[u8; LENGTH]> {
    let (taken, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*taken)
}

/// Two fields of the same length.
fn take_two<const LENGTH: usize>(input: &mut &[u8]) -> Option<[[u8; LENGTH]; 2]> {
    Some([take(input)?, take(input)?])
}

fn read_keys(encodings: [[u8; 66]; 2]) -> Option<[PublicKey; 2]> {
    let [first, second] = encodings.map(|encoding| PublicKey::from_bytes(&encoding).ok());
    Some([first?, second?])
}

fn read_extended_keys(envelope: &[u8]) -> Option<()> {
    let child = ChildIndex::normal(5).unwrap();
    if let Ok(key) = ExtendedPublicKey::from_bytes(envelope) {
        assert_eq!(key.to_bytes().unwrap(), envelope);
        let _descendant = key.derive(&[child]);
    }
    let key = ExtendedSecretKey::from_bytes(envelope).ok()?;
    let mut written = [0; 146];
    key.write(&mut written).unwrap();
    assert_eq!(written, envelope);
    // Both sides reach the same child, or neither does.
    let secret_side = key
        .derive(&[child])
        .map(|descendant| descendant.to_public());
    let public_side = key.to_public().derive(&[child]);
    assert_eq!(
        secret_side
            .map(|descendant| descendant.to_bytes().unwrap())
            .ok(),
        public_side
            .map(|descendant| descendant.to_bytes().unwrap())
            .ok()
    );
    Some(())
}

fn read_adaptor_signature(mut input: &[u8]) -> Option<()> {
    let [public_key, adaptor_point] = read_keys(take_two(&mut input)?)?;
    let pre_signature: [u8; 132] = take(&mut input)?;
    let signature: [u8; 131] = take(&mut input)?;
    let message = input;
    let pre_signature = PreSignature::from_bytes(&pre_signature).ok()?;
    let verdict = pre_signature.verify(&public_key, message, &adaptor_point);
    let secret = pre_signature.extract(&adaptor_point, &signature).ok()?;
    assert_eq!(*secret.public_key(), adaptor_point);
    // The secret that was found completes a good pre-signature, and no other.
    match pre_signature.complete(&public_key, message, &secret) {
        Ok(completed) => {
            assert!(verdict.is_ok());
            assert_eq!(completed, signature);
            assert_eq!(public_key.verify(message, &completed), Ok(()));
        }
        Err(error) => assert_eq!(error, CompletionError::PreSignature(verdict.unwrap_err())),
    }
    Some(())
}

fn read_joint_signature(mut input: &[u8]) -> Option<()> {
    let keys = read_keys(take_two(&mut input)?)?;
    let public_nonces = take_two(&mut input)?.map(musig2::PublicNonce::from_bytes);
    let shares = take_two(&mut input)?.map(musig2::SignatureShare::from_bytes);
    let message = input;
    let group = musig2::Group::from_keys(&keys).ok()?;
    let session = musig2::Session::start(&group, &public_nonces, message).ok()?;
    let are_good = shares
        .iter()
        .enumerate()
        .all(|(place, share)| session.verify_share(place, share).is_ok());
    let combined = session.combine(&shares);
    assert_eq!(combined.is_ok(), are_good);
    let signature = combined.ok()?;
    assert_eq!(group.public_key().verify(message, &signature), Ok(()));
    Some(())
}

/// A share is accepted when its public key is the one of the commitment, and only then.
fn read_secret_share(group: &frost::Group<'_>, identifier: NonZeroU16, secret_share: &[u8; 66]) {
    let expected = group.public_share(identifier);
    let own_key = SecretKey::from_bytes(secret_share)
        .ok()
        .map(|key| *key.public_key());
    let is_the_share = own_key.is_some() && own_key == expected;
    let accepted = KeyShare::accept(group, identifier, secret_share);
    assert_eq!(accepted.is_ok(), is_the_share);
}

fn read_threshold_signature(mut input: &[u8]) -> Option<()> {
    let commitment = read_keys(take_two(&mut input)?)?;
    let secret_share = take(&mut input)?;
    let identifiers: [u8; 2] = take(&mut input)?;
    let public_nonces = take_two(&mut input)?.map(frost::PublicNonce::from_bytes);
    let shares = take_two(&mut input)?.map(frost::SignatureShare::from_bytes);
    let message = input;
    let group = frost::Group::from_commitment(&commitment).unwrap();
    let [first, second] = identifiers.map(|number| NonZeroU16::new(u16::from(number)));
    read_secret_share(&group, first?, &secret_share);
    let signers = [
        frost::Signer {
            identifier: first?,
            public_nonce: public_nonces[0],
        },
        frost::Signer {
            identifier: second?,
            public_nonce: public_nonces[1],
        },
    ];
    let session = frost::Session::start(&group, &signers, message).ok()?;
    let are_good = shares
        .iter()
        .enumerate()
        .all(|(place, share)| session.verify_share(place, share).is_ok());
    match session.combine(&shares) {
        Ok(signature) => assert_eq!(group.public_key().verify(message, &signature), Ok(())),
        Err(_) => assert!(!are_good),
    }
    Some(())
}

fn read_key_creation(mut input: &[u8]) -> Option<()> {
    let terms = CreationTerms {
        context: take(&mut input)?,
        threshold: 2,
        member_count: 2,
    };
    let encodings = [take_two(&mut input)?, take_two(&mut input)?];
    let proofs = take_two(&mut input)?;
    let dealt_shares = take_two(&mut input)?;
    let [first, second] = encodings.map(read_keys);
    let commitments = [first?, second?];
    let contributions = [
        Contribution {
            commitment: &commitments[0],
            possession_proof: proofs[0],
        },
        Contribution {
            commitment: &commitments[1],
            possession_proof: proofs[1],
        },
    ];
    let mut group_commitment = commitments[0];
    let creation = Creation::start(&terms, &contributions, &mut group_commitment).ok()?;
    let transcripts = [creation.transcript(); 2];
    let mut place = None;
    let end = creation.finish_into(&mut place, NonZeroU16::MIN, &dealt_shares, &transcripts);
    assert_eq!(end.is_ok(), place.is_some());
    Some(())
}
