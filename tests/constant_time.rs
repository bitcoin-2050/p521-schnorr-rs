// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Does the time of the signer follow its secret? The multiplication of the generator by a secret number, the
//! reading of a key from its bytes, the response `k + e d`, signing without its verification, and the steps of the modules are timed, with a control:
//! the multiplication of the verification, which only sees public numbers and is not written to hide them.
//!
//! ```sh
//! cargo test --release --test constant_time -- --ignored --nocapture
//! ```
//!
//! `P521_SCHNORR_TIMING_SEED`, a number, draws other secrets: runs with different seeds are independent.

#[path = "constant_time/dudect.rs"]
mod dudect;
#[path = "constant_time/modules.rs"]
mod modules;

use std::hint::black_box;

use bitcoin2050_p521_schnorr::SecretKey;
use bitcoin2050_p521_schnorr::hazmat::{
    AffinePoint, PublicNumber, SCALAR_BYTES, Scalar, generator_minus_point,
    multiply_generator_secret, sign_parts,
};
use dudect::{Expected, LEAK_THRESHOLD_T, MEASUREMENTS, Randomness, Secrets, count_alarms, holds};

const SEED: u64 = 0x2026_1218_0029_0027;
const SEED_VARIABLE: &str = "P521_SCHNORR_TIMING_SEED";
/// How many times the trial itself is tried, in each direction.
const PASSES_OF_THE_TRIAL: usize = 50;
/// What the comparison of the trial expects.
const EXPECTED_BYTES: [u8; 96] = [0x5a; 96];
const MESSAGE: &[u8] = b"a fixed message of the timing test";
const AUXILIARY: [u8; 32] = [7; 32];

/// A number of 521 bits: only the lowest bit of the first byte counts.
fn of_521_bits(mut bytes: [u8; SCALAR_BYTES]) -> [u8; SCALAR_BYTES] {
    bytes[0] &= 1;
    bytes
}

fn scalar(bytes: [u8; SCALAR_BYTES]) -> Scalar {
    Scalar::from_bytes_reduced(&of_521_bits(bytes))
}

/// The fault planted in the trial: it says by its time how many bytes are right.
fn is_equal_with_an_early_exit(left: &[u8], right: &[u8]) -> bool {
    for (left_byte, right_byte) in left.iter().zip(right) {
        if black_box(left_byte) != black_box(right_byte) {
            return false;
        }
    }
    true
}

/// Two classes with the same values, many times over: no alarm may come. Then a fault that a hurried programmer
/// could write, a comparison that stops at the first byte that differs: the alarm must come each time.
fn trial_sees_the_secret_alone(randomness: &mut Randomness) -> bool {
    let same_values = Secrets::draw_identical(randomness, scalar);
    let (challenge, nonce) = (scalar(randomness.bytes()), scalar(randomness.bytes()));
    // The shortest step: what disturbs a time by little shows most there.
    let false_alarms = count_alarms(PASSES_OF_THE_TRIAL, randomness, &same_values, |secret| {
        black_box(nonce.add(&challenge.mul(secret)));
    });
    println!(
        "two classes with the same values | {false_alarms} alarms in {PASSES_OF_THE_TRIAL} passes, 0 expected"
    );
    let messages = Secrets::draw_beside(randomness, EXPECTED_BYTES, |bytes| bytes);
    let alarms = count_alarms(PASSES_OF_THE_TRIAL, randomness, &messages, |message| {
        black_box(is_equal_with_an_early_exit(message, &EXPECTED_BYTES));
    });
    println!(
        "a comparison that stops early | {alarms} alarms in {PASSES_OF_THE_TRIAL} passes, {PASSES_OF_THE_TRIAL} expected"
    );
    false_alarms == 0 && alarms == PASSES_OF_THE_TRIAL
}

fn key_making_holds(randomness: &mut Randomness) -> bool {
    let key_bytes = Secrets::draw(randomness, of_521_bits);
    holds(
        "making a key from its bytes",
        Expected::NoLeak,
        &key_bytes,
        randomness,
        |bytes| {
            black_box(SecretKey::from_bytes(bytes)).unwrap();
        },
    )
}

fn steps_hold(randomness: &mut Randomness) -> bool {
    let nonces = Secrets::draw(randomness, scalar);
    let is_multiplication_fine = holds(
        "k G for a secret k",
        Expected::NoLeak,
        &nonces,
        randomness,
        |nonce| {
            black_box(multiply_generator_secret(nonce));
        },
    );
    let secrets = Secrets::draw(randomness, scalar);
    let (challenge, nonce) = (scalar(randomness.bytes()), scalar(randomness.bytes()));
    let is_response_fine = holds(
        "k + e d modulo n",
        Expected::NoLeak,
        &secrets,
        randomness,
        |secret| {
            black_box(nonce.add(&challenge.mul(secret)));
        },
    );
    is_multiplication_fine && is_response_fine
}

fn signing_holds(randomness: &mut Randomness) -> bool {
    let keys = Secrets::draw(randomness, |bytes| {
        SecretKey::from_bytes(&of_521_bits(bytes)).unwrap()
    });
    holds(
        "signing, without its verification",
        Expected::NoLeak,
        &keys,
        randomness,
        |key| {
            black_box(sign_parts(key, MESSAGE, &AUXILIARY)).unwrap();
        },
    )
}

fn control_is_caught(randomness: &mut Randomness) -> bool {
    // Its upper half is zero: drawn like the others, the fixed number could take as long as they do on average, by
    // chance, and nothing would be there to catch.
    let mut fixed_number: [u8; SCALAR_BYTES] = randomness.bytes();
    fixed_number[..SCALAR_BYTES / 2].fill(0);
    let numbers = Secrets::draw_beside(randomness, fixed_number, |bytes| {
        PublicNumber::from_bytes(&of_521_bits(bytes))
    });
    let (zero, point) = (PublicNumber::ZERO, AffinePoint::GENERATOR);
    holds(
        "control: the multiplication of verification",
        Expected::Leak,
        &numbers,
        randomness,
        |number| {
            black_box(generator_minus_point(number, &zero, &point));
        },
    )
}

#[test]
#[ignore = "a measurement of some minutes, on a machine that does nothing else"]
fn derived_the_time_of_the_signer_does_not_follow_its_secret() {
    let seed = std::env::var(SEED_VARIABLE).map_or(SEED, |text| text.parse().unwrap());
    let mut randomness = Randomness::new(seed);
    println!(
        "dudect, {MEASUREMENTS} measurements per operation, threshold |t| > {LEAK_THRESHOLD_T}"
    );
    let is_trial_sound = trial_sees_the_secret_alone(&mut randomness);
    println!("operation | |t| all | |t| below p90 | verdict");
    let is_key_making_fine = key_making_holds(&mut randomness);
    let are_steps_fine = steps_hold(&mut randomness);
    let is_signing_fine = signing_holds(&mut randomness);
    let are_modules_fine = modules::modules_hold(&mut randomness);
    let is_control_caught = control_is_caught(&mut randomness);
    let are_all_fine = is_key_making_fine && are_steps_fine && is_signing_fine && are_modules_fine;
    assert!(is_trial_sound && are_all_fine && is_control_caught);
}
