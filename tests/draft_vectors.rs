// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The vectors published with draft 6 of libp521, which are not in this repository
//! (`tests/draft_vectors/README.md`):
//!
//! ```sh
//! tests/draft_vectors/fetch.sh /tmp/draft-vectors
//! P521_DRAFT_VECTORS=/tmp/draft-vectors cargo test --test draft_vectors -- --ignored
//! ```

#![allow(
    clippy::unwrap_used,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{
    Shake256, SignatureParts, decode_point, hash_fields, scalar_from_draw,
};
#[cfg(feature = "musig2")]
use bitcoin2050_p521_schnorr::musig2::{Group, NoncePurpose, SecretNonce, Session};
use bitcoin2050_p521_schnorr::{PublicKey, PublicKeyError, SecretKey, VerificationError};
use common::integer_message;

/// The variable that says where `tests/draft_vectors/fetch.sh` put the files.
const FOLDER_VARIABLE: &str = "P521_DRAFT_VECTORS";
/// The files the tests read.
const COMPACT_SHAKE: &str = "masked521/compact131/shake256.txt";
const COMPACT_SESSION: &str = "masked521/compact131/session.txt";
const COMPACT_PREPROCESS: &str = "masked521/compact131/preprocess.txt";
const COMPACT_TWEAKED: &str = "masked521/compact131/tweaked.txt";
const COMPACT_ADAPTOR: &str = "masked521/compact131/adaptor.txt";
const EXPANDED_SHAKE: &str = "masked521/shake256.txt";
const EXPANDED_SESSION: &str = "masked521/session.txt";
const EXPANDED_PREPROCESS: &str = "masked521/preprocess.txt";
const EXPANDED_TWEAKED: &str = "masked521/tweaked.txt";
const EXPANDED_ADAPTOR: &str = "masked521/adaptor.txt";
const HD_TRANSCRIPT: &str = "masked521/hd.txt";

/// The lines of a file: label, bytes.
fn vector_lines(file: &str) -> Vec<(String, Vec<u8>)> {
    let folder = std::env::var(FOLDER_VARIABLE).unwrap();
    common::vector_lines(&std::fs::read_to_string(format!("{folder}/{file}")).unwrap())
}

/// The value of one label of a file.
fn vector_value(file: &str, wanted_label: &str) -> Vec<u8> {
    let mut lines = vector_lines(file).into_iter();
    lines.find(|(label, _)| label == wanted_label).unwrap().1
}

/// A node of the tree of the draft. Two of them have the same label.
struct DraftNode {
    label: &'static str,
    /// Its place among the nodes of its label.
    place: usize,
}

/// `m`, `m/7'`, `m/7'/42` and `m/7'/42/17`: a node for each depth.
const DRAFT_NODES: [DraftNode; 4] = [
    DraftNode {
        label: "hd/master",
        place: 0,
    },
    DraftNode {
        label: "hd/hardened",
        place: 0,
    },
    DraftNode {
        label: "hd/normal",
        place: 0,
    },
    DraftNode {
        label: "hd/normal",
        place: 1,
    },
];

impl DraftNode {
    /// One of its values: `input`, `stream`, `scalar`, `id`, `private` or `public`.
    fn value(&self, field: &str) -> Vec<u8> {
        let wanted_label = format!("{}.{field}", self.label);
        let mut values = vector_lines(HD_TRANSCRIPT)
            .into_iter()
            .filter(|(label, _)| *label == wanted_label);
        values.nth(self.place).unwrap().1
    }
}

/// The message of the single-signer and adaptor vectors (`vectors.md`: "ASCII message
/// `libp521`").
const LIBP521_MESSAGE: &[u8] = b"libp521";

/// A final signature of the draft: its file, key label, signature label and message.
struct FinalSignature {
    file: &'static str,
    key_label: &'static str,
    signature_label: &'static str,
    message: Vec<u8>,
}

/// The seven final signatures of `masked521/compact131`.
fn final_signatures() -> Vec<FinalSignature> {
    let mut signatures = vec![
        FinalSignature {
            file: COMPACT_SHAKE,
            key_label: "public",
            signature_label: "signature",
            message: LIBP521_MESSAGE.to_vec(),
        },
        FinalSignature {
            file: COMPACT_SHAKE,
            key_label: "aggregate",
            signature_label: "combined",
            message: LIBP521_MESSAGE.to_vec(),
        },
    ];
    for file in [COMPACT_SESSION, COMPACT_PREPROCESS, COMPACT_TWEAKED] {
        signatures.push(FinalSignature {
            file,
            key_label: "aggregate",
            signature_label: "combined",
            message: integer_message(1),
        });
    }
    for signature_label in ["even.signature", "odd.signature"] {
        signatures.push(FinalSignature {
            file: COMPACT_ADAPTOR,
            key_label: "public",
            signature_label,
            message: LIBP521_MESSAGE.to_vec(),
        });
    }
    signatures
}

/// The pairs (compact file, expanded file, signature label).
fn compact_and_expanded_pairs() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (COMPACT_SHAKE, EXPANDED_SHAKE, "signature"),
        (COMPACT_SHAKE, EXPANDED_SHAKE, "combined"),
        (COMPACT_SESSION, EXPANDED_SESSION, "combined"),
        (COMPACT_PREPROCESS, EXPANDED_PREPROCESS, "combined"),
        (COMPACT_TWEAKED, EXPANDED_TWEAKED, "combined"),
        (COMPACT_ADAPTOR, EXPANDED_ADAPTOR, "even.signature"),
        (COMPACT_ADAPTOR, EXPANDED_ADAPTOR, "odd.signature"),
    ]
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_every_final_signature_of_draft_6_verifies() {
    let signatures = final_signatures();
    assert_eq!(signatures.len(), 7);
    for case in signatures {
        let key_bytes = vector_value(case.file, case.key_label);
        let signature = vector_value(case.file, case.signature_label);
        let public_key = PublicKey::from_bytes(&key_bytes).unwrap();
        assert_eq!(
            public_key.verify(&case.message, &signature),
            Ok(()),
            "{} / {}",
            case.key_label,
            case.signature_label
        );
    }
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_every_public_point_of_the_vectors_decodes() {
    let mut decoded = 0;
    for file in [
        COMPACT_SHAKE,
        COMPACT_SESSION,
        COMPACT_ADAPTOR,
        COMPACT_TWEAKED,
    ] {
        for (label, value) in vector_lines(file) {
            let is_point = label == "public"
                || label == "aggregate"
                || label == "normalPub"
                || label.ends_with(".adaptor");
            if is_point {
                let encoding: [u8; 66] = value.try_into().unwrap();
                assert!(decode_point(&encoding).is_ok(), "{label}");
                decoded += 1;
            }
        }
    }
    assert!(decoded >= 8);
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_hd_transcripts_frame_hash_and_reduce_like_the_draft() {
    let seed: Vec<u8> = (0_u8..64).collect();
    for (depth, node) in DRAFT_NODES.iter().enumerate() {
        let input = node.value("input");
        let stream = node.value("stream");
        let scalar = node.value("scalar");
        let mut sponge = Shake256::new();
        sponge.absorb(&input);
        let mut output = vec![0; stream.len()];
        sponge.squeeze(&mut output);
        assert_eq!(output, stream, "depth {depth}");
        let mut draw: [u8; 66] = stream[..66].try_into().unwrap();
        let reduced = scalar_from_draw(&mut draw);
        assert_eq!(reduced.to_bytes().to_vec(), scalar, "depth {depth}");
    }
    let master_stream: [u8; 130] = hash_fields(b"hd/master", &[&seed]);
    assert_eq!(master_stream.to_vec(), DRAFT_NODES[0].value("stream"));
}

/// The four nodes, from the secret side and, below `m/7'`, from the public one.
#[cfg(feature = "derivation")]
#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_the_extended_keys_of_the_draft_are_reproduced() {
    use bitcoin2050_p521_schnorr::derivation::{ChildIndex, ExtendedSecretKey, key_identifier};

    let seed: Vec<u8> = (0_u8..64).collect();
    let root = ExtendedSecretKey::from_seed(&seed).unwrap();
    let path = [
        ChildIndex::hardened(7).unwrap(),
        ChildIndex::normal(42).unwrap(),
        ChildIndex::normal(17).unwrap(),
    ];
    for (depth, node) in DRAFT_NODES.iter().enumerate() {
        let secret_side = root.derive(&path[..depth]).unwrap();
        let public_side = secret_side.to_public();
        let mut private_bytes = [0; 146];
        secret_side.write(&mut private_bytes).unwrap();
        assert_eq!(private_bytes.to_vec(), node.value("private"));
        assert_eq!(
            public_side.to_bytes().unwrap().to_vec(),
            node.value("public")
        );
        assert_eq!(
            key_identifier(public_side.public_key()).to_vec(),
            node.value("id")
        );
    }
    let watcher = root.derive(&path[..1]).unwrap().to_public();
    assert_eq!(
        watcher
            .derive(&path[1..])
            .unwrap()
            .to_bytes()
            .unwrap()
            .to_vec(),
        DRAFT_NODES[3].value("public")
    );
}

/// Secret 3, auxiliary 4 in 32 bytes, message `libp521`, locked to the secrets of the file.
#[cfg(feature = "adaptor")]
#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_the_adaptor_signatures_of_the_draft_are_reproduced() {
    let signer = SecretKey::from_bytes(&small_number(3)).unwrap();
    let mut auxiliary = [0; 32];
    auxiliary[31] = 4;
    for name in ["even", "odd"] {
        let expected = |field| vector_value(COMPACT_ADAPTOR, &format!("{name}.{field}"));
        let adaptor_secret = SecretKey::from_bytes(&expected("secret")).unwrap();
        let adaptor_point = adaptor_secret.public_key();
        assert_eq!(adaptor_point.to_bytes().to_vec(), expected("adaptor"));
        let made = signer
            .presign(LIBP521_MESSAGE, adaptor_point, &auxiliary)
            .unwrap();
        assert_eq!(made.to_bytes().to_vec(), expected("presignature"));
        let signature = made
            .complete(signer.public_key(), LIBP521_MESSAGE, &adaptor_secret)
            .unwrap();
        assert_eq!(signature.to_vec(), expected("signature"));
        let found = made.extract(adaptor_point, &signature).unwrap();
        assert_eq!(found.public_key(), adaptor_point);
    }
}

/// The 66 bytes of a small number.
#[cfg(any(feature = "musig2", feature = "adaptor"))]
fn small_number(value: u8) -> [u8; 66] {
    let mut bytes = [0; 66];
    bytes[65] = value;
    bytes
}

/// A session of the draft by two members: its file, what they sign, and what each one drew its nonce from.
#[cfg(feature = "musig2")]
struct DraftSession<'session> {
    file: &'session str,
    group: &'session Group<'session>,
    message: &'session [u8],
    purposes: [NoncePurpose<'session>; 2],
    fresh_numbers: [u8; 2],
}

#[cfg(feature = "musig2")]
impl DraftSession<'_> {
    fn check(&self, secret_keys: &[SecretKey; 2]) {
        let expected = |label| vector_value(self.file, label);
        let joint_key = self.group.public_key();
        assert_eq!(joint_key.to_bytes().to_vec(), expected("aggregate"));
        let mut secret_nonces = [0, 1].map(|place| {
            let mut fresh = [0; 32];
            fresh[31] = self.fresh_numbers[place];
            SecretNonce::generate(&secret_keys[place], self.purposes[place], &mut fresh).unwrap()
        });
        let public_nonces = [0, 1].map(|place: usize| secret_nonces[place].public_nonce());
        assert_eq!(public_nonces[0].to_bytes().to_vec(), expected("nonceA"));
        assert_eq!(public_nonces[1].to_bytes().to_vec(), expected("nonceB"));
        let session = Session::start(self.group, &public_nonces, self.message).unwrap();
        let shares = [0, 1].map(|place: usize| {
            session
                .sign_share(&mut secret_nonces[place], &secret_keys[place])
                .unwrap()
        });
        assert_eq!(shares[0].to_bytes().to_vec(), expected("shareA"));
        assert_eq!(shares[1].to_bytes().to_vec(), expected("shareB"));
        let signature = session.combine(&shares).unwrap();
        assert_eq!(signature.to_vec(), expected("combined"));
    }
}

/// The four sessions of the draft, by the secrets 3 and 5: the message known, or not yet, or nothing but the
/// key; the last one adds 7 and 11 to the joint key.
#[cfg(feature = "musig2")]
#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_the_joint_signatures_of_the_draft_are_reproduced() {
    let secret_keys = [3, 5].map(|secret| SecretKey::from_bytes(&small_number(secret)).unwrap());
    let keys = [*secret_keys[0].public_key(), *secret_keys[1].public_key()];
    let group = &Group::from_keys(&keys).unwrap();
    let tweaked_group = &group
        .add_raw_tweak(&small_number(7))
        .and_then(|tweaked| tweaked.add_raw_tweak(&small_number(11)))
        .unwrap();
    let number_one = &integer_message(1);
    let known = |signers, message| NoncePurpose::Message {
        group: signers,
        message,
    };
    let sessions = [
        DraftSession {
            file: COMPACT_SHAKE,
            group,
            message: LIBP521_MESSAGE,
            purposes: [known(group, LIBP521_MESSAGE); 2],
            fresh_numbers: [6, 7],
        },
        DraftSession {
            file: COMPACT_SESSION,
            group,
            message: number_one,
            purposes: [known(group, number_one); 2],
            fresh_numbers: [8, 9],
        },
        DraftSession {
            file: COMPACT_PREPROCESS,
            group,
            message: number_one,
            purposes: [NoncePurpose::Group(group); 2],
            fresh_numbers: [10, 11],
        },
        DraftSession {
            file: COMPACT_TWEAKED,
            group: tweaked_group,
            message: number_one,
            purposes: [NoncePurpose::AnyGroup, known(tweaked_group, number_one)],
            fresh_numbers: [12, 13],
        },
    ];
    for session in sessions {
        session.check(&secret_keys);
    }
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn breaking_a_signature_under_another_message_fails_the_equation() {
    for case in final_signatures() {
        let public_key = PublicKey::from_bytes(&vector_value(case.file, case.key_label)).unwrap();
        let signature = vector_value(case.file, case.signature_label);
        let mut other_message = case.message.clone();
        other_message[0] ^= 1;
        assert_eq!(
            public_key.verify(&other_message, &signature),
            Err(VerificationError::EquationFails)
        );
    }
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn breaking_the_old_132_byte_form_is_refused_by_length() {
    let public_key = PublicKey::from_bytes(&vector_value(COMPACT_SHAKE, "public")).unwrap();
    let expanded = vector_value(EXPANDED_SHAKE, "signature");
    assert_eq!(expanded.len(), 132);
    assert_eq!(
        public_key.verify(LIBP521_MESSAGE, &expanded),
        Err(VerificationError::WrongSignatureLength { length: 132 })
    );
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn breaking_a_public_key_with_a_reserved_bit_is_refused() {
    let mut key_bytes = vector_value(COMPACT_SHAKE, "public");
    key_bytes[0] |= 0x02;
    let first_byte = key_bytes[0];
    assert_eq!(
        PublicKey::from_bytes(&key_bytes).map(|key| key.to_bytes()),
        Err(PublicKeyError::ReservedBitsSet { first_byte })
    );
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn neutral_the_public_key_keeps_its_exact_bytes() {
    for case in final_signatures() {
        let key_bytes = vector_value(case.file, case.key_label);
        let public_key = PublicKey::from_bytes(&key_bytes).unwrap();
        assert_eq!(public_key.to_bytes().to_vec(), key_bytes);
    }
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn inverse_compact_and_expanded_forms_convert_into_each_other() {
    for (compact_file, expanded_file, label) in compact_and_expanded_pairs() {
        let compact = vector_value(compact_file, label);
        let expanded = vector_value(expanded_file, label);
        let parts = SignatureParts::split(&compact.clone().try_into().unwrap());
        assert_eq!(
            [parts.nonce_point, parts.response].concat(),
            expanded,
            "{label}"
        );
        let (nonce_point, response) = expanded.split_at(66);
        let rebuilt = SignatureParts {
            nonce_point: nonce_point.try_into().unwrap(),
            response: response.try_into().unwrap(),
        };
        assert_eq!(rebuilt.join().to_vec(), compact, "{label}");
    }
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn derived_a_signature_with_a_high_response_bit_splits_as_the_draft_says() {
    // vectors.md, draft 6: "preprocess.txt contains a final signature whose first byte is 0x02. It
    // splits into 0x00 for the packed point and 0x01 for the response."
    let compact = vector_value(COMPACT_PREPROCESS, "combined");
    assert_eq!(compact[0], 0x02);
    let parts = SignatureParts::split(&compact.try_into().unwrap());
    assert_eq!(parts.nonce_point[0], 0x00);
    assert_eq!(parts.response[0], 0x01);
}

#[test]
#[ignore = "reads the files that tests/draft_vectors/fetch.sh downloads"]
fn passing_the_draft_signature_is_reproduced_byte_for_byte() {
    let mut secret = [0; 66];
    secret[65] = 3;
    // vectors.md: "Secret 3, auxiliary integer 4 in 32 bytes, ASCII message libp521".
    let secret_key = SecretKey::from_bytes(&secret).unwrap();
    let mut auxiliary = [0; 32];
    auxiliary[31] = 4;
    let signature = secret_key.sign(b"libp521", &auxiliary).unwrap();
    assert_eq!(
        secret_key.public_key().to_bytes().to_vec(),
        vector_value(COMPACT_SHAKE, "public")
    );
    assert_eq!(signature.to_vec(), vector_value(COMPACT_SHAKE, "signature"));
}
