// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The tables and the constants are what they claim to be, and the crate keeps its promises: no
//! dependency, its license, the draft it names.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

mod common;

use bitcoin2050_p521_schnorr::hazmat::{AffinePoint, FieldElement};
use common::{OpensslCurve, OpensslField, hex_from_bytes};
use openssl::bn::BigNum;

#[path = "../examples/support/generated_tables.rs"]
mod generated_tables;

/// The base point in SEC 1 uncompressed form, as printed in SEC 2 v2.0, section 2.6.1.
const GENERATOR_UNCOMPRESSED_HEX: &str = "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";

/// The draft revision the library follows, as the README must name it.
const PINNED_DRAFT_COMMIT: &str = "88cba2909059b9b554085a8a4d6020663c1f728e";

/// The points of a table file: x then y, 66 bytes each.
fn points_of(file: &[u8]) -> Vec<AffinePoint> {
    file.as_chunks::<132>()
        .0
        .iter()
        .map(|point| {
            let (x_bytes, y_bytes) = point.split_at(66);
            AffinePoint::from_coordinates(
                FieldElement::from_bytes(x_bytes.try_into().unwrap()).unwrap(),
                FieldElement::from_bytes(y_bytes.try_into().unwrap()).unwrap(),
            )
            .unwrap()
        })
        .collect()
}

const VERIFICATION_FILE: &[u8] = include_bytes!("../tables/verification_generator_tables.bin");
const SIGNING_FILE: &[u8] = include_bytes!("../tables/signing_generator_table.bin");

#[test]
fn derived_the_verification_tables_are_what_our_arithmetic_rebuilds() {
    assert!(generated_tables::verification_tables() == VERIFICATION_FILE);
}

#[test]
fn derived_the_signing_table_is_what_our_arithmetic_rebuilds() {
    assert!(generated_tables::signing_table() == SIGNING_FILE);
}

#[test]
fn derived_every_table_entry_is_a_point_of_the_curve() {
    assert_eq!(points_of(VERIFICATION_FILE).len(), 2 * 256 + 8);
    assert_eq!(points_of(SIGNING_FILE).len(), 131 * 8);
}

#[test]
fn derived_the_curve_constants_match_sec2_and_openssl() {
    let mut curve = OpensslCurve::new();
    let generator = curve.multiply_generator(&BigNum::from_u32(1).unwrap());
    let (x_bytes, y_bytes) = curve.coordinates(&generator);
    let ours = AffinePoint::GENERATOR;
    assert_eq!(ours.x_coordinate().to_bytes(), x_bytes);
    assert_eq!(ours.y_coordinate().to_bytes(), y_bytes);
    let mut uncompressed = vec![0x04];
    uncompressed.extend_from_slice(&x_bytes);
    uncompressed.extend_from_slice(&y_bytes);
    assert_eq!(hex_from_bytes(&uncompressed), GENERATOR_UNCOMPRESSED_HEX);
    // b from OpenSSL's group: y^2 - x^3 + 3x at G.
    let mut prime = BigNum::new().unwrap();
    let mut coefficient_a = BigNum::new().unwrap();
    let mut coefficient_b = BigNum::new().unwrap();
    curve
        .group
        .components_gfp(
            &mut prime,
            &mut coefficient_a,
            &mut coefficient_b,
            &mut curve.context,
        )
        .unwrap();
    let b_from_point = ours
        .y_coordinate()
        .square()
        .sub(&ours.x_coordinate().square().mul(ours.x_coordinate()))
        .add(&ours.x_coordinate().mul_small(3));
    assert_eq!(b_from_point.to_bytes(), OpensslField::bytes(&coefficient_b));
    assert_eq!(
        FieldElement::from_small(3).negate().to_bytes(),
        OpensslField::bytes(&coefficient_a)
    );
    assert_eq!(
        OpensslField::bytes(&prime).to_vec(),
        common::bytes_from_hex(common::FIELD_PRIME_HEX)
    );
}

#[test]
fn derived_the_library_has_no_dependency_and_its_own_mit_licence() {
    let manifest = include_str!("../Cargo.toml");
    let dependencies_section = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap();
    let declared: Vec<&str> = dependencies_section
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert!(declared.is_empty(), "{declared:?}");
    assert!(manifest.contains("license = \"MIT\""));
    let licence = include_str!("../LICENSE");
    assert!(licence.starts_with("MIT License"));
    assert!(licence.contains("Copyright (C) 2026 Mounir R'Quiba"));
}

#[test]
fn derived_the_readme_names_the_pinned_draft_and_the_library_doc_follows_it() {
    let readme = include_str!("../README.md");
    let library = include_str!("../src/lib.rs");
    assert!(readme.contains(PINNED_DRAFT_COMMIT));
    assert!(library.contains(PINNED_DRAFT_COMMIT));
    assert!(readme.contains("libp521/v6"));
}
