// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Make a key, sign a message, check the signature, then change one bit of it.
//!
//! `cargo run --example sign_and_verify`

use std::error::Error;
use std::io::{self, Read};

use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, VerificationError, wipe};

/// Draws a secret key straight into `place`: no copy of it stays anywhere else. The crate wipes what it
/// computes; the 66 bytes that the key is read from are the key too, and this function wipes them.
pub(crate) fn make_secret_key(
    place: &mut Option<SecretKey>,
    random: &mut impl Read,
) -> Result<(), Box<dyn Error>> {
    let mut secret = [0; 66];
    let verdict = draw_secret_key(place, &mut secret, random);
    // Whatever the answer: a generator that fails half-way has given half a key.
    wipe(&mut secret);
    verdict
}

/// Fills `secret`, and reads the key from it.
pub(crate) fn draw_secret_key(
    place: &mut Option<SecretKey>,
    secret: &mut [u8; 66],
    random: &mut impl Read,
) -> Result<(), Box<dyn Error>> {
    random.read_exact(secret)?;
    // 521 bits: only the lowest bit of the first byte counts. One draw in 2^262 is refused.
    secret[0] &= 1;
    SecretKey::read_into(place, secret)?;
    Ok(())
}

/// The random generator of the operating system, whichever it is.
struct SystemRandom;

impl Read for SystemRandom {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        getrandom::fill(buffer).map_err(io::Error::other)?;
        Ok(buffer.len())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    // The random generator of the system. The crate never draws any byte: secret keys, auxiliary bytes and
    // batch weights must come from a generator like this one, never from a clock.
    let mut random = SystemRandom;
    let mut place = None;
    make_secret_key(&mut place, &mut random)?;
    let secret_key = place.as_ref().ok_or("no key was made")?;

    let mut auxiliary = [0; 32];
    random.read_exact(&mut auxiliary)?;
    let signature = secret_key.sign(b"a message to sign", &auxiliary)?;
    println!("signed: {} bytes", signature.len());

    // What the other side does, with the 66 bytes of the key and the 131 of the signature.
    let public_key = PublicKey::from_bytes(&secret_key.public_key().to_bytes())?;
    public_key.verify(b"a message to sign", &signature)?;
    println!("checked: the signature is valid");

    let mut changed = signature;
    changed[130] ^= 1;
    let refusal = public_key.verify(b"a message to sign", &changed);
    assert_eq!(refusal, Err(VerificationError::EquationFails));
    println!("one bit changed: the signature is refused");
    Ok(())
}
