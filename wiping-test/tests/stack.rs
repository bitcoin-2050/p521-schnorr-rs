// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the crate leaves behind. A function that handles a secret runs in a thread whose stack is memory
//! of ours, and its registers are copied when it returns; once the thread is over, both are searched for the
//! secret and for what is computed from it. The search holds for this compiler, this processor and these
//! options only.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers on fixed test values: a failure is the test failure, with its location"
)]

#[path = "../../tests/common/mod.rs"]
mod common;
/// The example that people copy is held to the rule of the crate.
#[path = "../../examples/sign_and_verify.rs"]
#[allow(dead_code, reason = "its main function runs in the example, not here")]
mod example;
#[cfg(feature = "alloc")]
#[path = "stack/freed_memory.rs"]
mod freed_memory;
#[path = "stack/registers.rs"]
mod registers;

use std::ffi::{c_int, c_void};
use std::hint::black_box;
use std::io::{self, Read};
use std::mem::{MaybeUninit, size_of};
#[cfg(feature = "frost")]
use std::num::NonZeroU16;
use std::ptr;

#[cfg(feature = "alloc")]
use freed_memory::{WATCHED_WORDS, count_in_freed_blocks};
use registers::{
    KEPT_REGISTERS, REGISTERS_BYTES, leave_in_a_register, note_kept_registers,
    registers_a_function_may_change, registers_after,
};

#[cfg(feature = "derivation")]
use bitcoin2050_p521_schnorr::derivation::{ChildIndex, ExtendedSecretKey};
#[cfg(feature = "frost")]
use bitcoin2050_p521_schnorr::frost;
use bitcoin2050_p521_schnorr::hazmat::{
    FieldElement, ORDER_BYTES, Scalar, SignatureParts, challenge, clean_registers, encode_point,
    hash_fields, multiply_generator_secret, scalar_from_draw, sign_parts,
};
#[cfg(feature = "musig2")]
use bitcoin2050_p521_schnorr::{
    PublicKey,
    hazmat::decode_point,
    musig2::{Group, NoncePurpose, PublicNonce, SecretNonce, Session},
};
use bitcoin2050_p521_schnorr::{SecretKey, SignError, wipe};
use common::SeededGenerator;

const STACK_BYTES: usize = 2 * 1024 * 1024;
/// The largest page of the systems this runs on.
const STACK_ALIGNMENT_BYTES: usize = 64 * 1024;
/// What the end of a thread may write over, and far more.
const MARGIN_BYTES: usize = 64 * 1024;
/// What every register holds before the work. No secret of these tests has these bytes.
const REGISTER_MARK: u64 = 0xb7b7_b7b7_b7b7_b7b7;
/// What the stack holds before the thread.
const PAINT: u8 = 0xee;
/// The bytes the crate writes over after a secret: `CLEANED_STACK_WORDS` of `../src/wipe.rs`.
const CLEANED_BYTES: usize = if cfg!(target_arch = "aarch64") {
    120 * 1024
} else {
    64 * 1024
};
/// What must be left between the deepest work and the end of what is written over: another compiler may go deeper.
const SMALLEST_MARGIN_BYTES: usize = 8 * 1024;
/// The level of optimisation of the crate and of this test (`../build.rs`).
const OPTIMISATION_LEVEL: &str = env!("OPTIMISATION_LEVEL");
/// What signing and verifying stay below in a crate compiled with optimisation, on every processor.
const OPTIMISED_LIMIT_BYTES: usize = 32 * 1024;
/// What the public function, and the closure that calls it, may use above that.
const OWN_FRAMES_BYTES: usize = 8 * 1024;
/// Whether the crate was built to clean nothing.
const IS_CONTROL: bool = cfg!(bitcoin2050_p521_schnorr_control_without_cleaning);

// The crate `libc` does not declare it for Apple systems.
unsafe extern "C" {
    fn pthread_attr_setstack(
        attributes: *mut libc::pthread_attr_t,
        lowest_address: *mut c_void,
        size: usize,
    ) -> c_int;
}

/// The memory a thread ran on, once it is over, and the registers as the work left them.
struct UsedStack {
    memory: Vec<u8>,
    start: usize,
    /// Where the stack of the work begins, from `start`. What is above belongs to the system and to this
    /// file: with glibc, the block of the thread, and the registers that the thread got from the one that
    /// made it, where this program may have had a secret in its hands.
    top_of_the_work: usize,
    registers: [u8; REGISTERS_BYTES],
}

/// What the thread runs, and what it writes: the lowest address of its margin, and the registers.
struct ThreadCall<'call> {
    work: &'call mut dyn FnMut(),
    margin_address: usize,
    registers: [u8; REGISTERS_BYTES],
}

/// Runs the work from deep in the stack: the end of a thread writes over the first bytes of its stack,
/// and would hide what the work left there.
#[allow(
    clippy::large_stack_arrays,
    reason = "the margin takes its place on the stack, on purpose"
)]
extern "C" fn thread_main(argument: *mut c_void) {
    let mut margin = [0_u8; MARGIN_BYTES];
    black_box(&mut margin);
    // SAFETY: `run_on_own_stack` gives a pointer to a call that outlives the thread.
    let call = unsafe { &mut *argument.cast::<ThreadCall<'_>>() };
    call.margin_address = margin.as_ptr().addr();
    call.registers = registers_after(run_the_work, argument, REGISTER_MARK);
    // Read after the call, so that the margin cannot be dropped before it.
    black_box(&mut margin);
}

/// What the thread runs first. It is born with the registers of the one that made it, where this test may have a
/// secret: they are saved here, above what is searched, and the rest starts with a mark in each of them.
extern "C" fn thread_entry(argument: *mut c_void) -> *mut c_void {
    registers_after(thread_main, argument, REGISTER_MARK);
    ptr::null_mut()
}

/// The work itself.
extern "C" fn run_the_work(argument: *mut c_void) {
    // SAFETY: `thread_main` gives the pointer it got, and does not touch the call before this returns.
    let call = unsafe { &mut *argument.cast::<ThreadCall<'_>>() };
    (call.work)();
}

/// Runs `work` in a thread on a stack of ours, and gives that stack.
fn run_on_own_stack(mut work: impl FnMut()) -> UsedStack {
    let mut memory = vec![PAINT; STACK_BYTES + STACK_ALIGNMENT_BYTES];
    let start = memory.as_ptr().align_offset(STACK_ALIGNMENT_BYTES);
    let mut call = ThreadCall {
        work: &mut work,
        margin_address: 0,
        registers: [0; REGISTERS_BYTES],
    };
    let mut attributes = MaybeUninit::<libc::pthread_attr_t>::uninit();
    let mut thread = MaybeUninit::<libc::pthread_t>::uninit();
    // SAFETY: the stack is a live buffer of the right size and alignment that nothing else touches until
    // the thread is joined, and `call` lives as long.
    unsafe {
        assert_eq!(libc::pthread_attr_init(attributes.as_mut_ptr()), 0);
        let stack = memory.as_mut_ptr().add(start).cast::<c_void>();
        assert_eq!(
            pthread_attr_setstack(attributes.as_mut_ptr(), stack, STACK_BYTES),
            0
        );
        let created = libc::pthread_create(
            thread.as_mut_ptr(),
            attributes.as_ptr(),
            thread_entry,
            ptr::from_mut(&mut call).cast::<c_void>(),
        );
        assert_eq!(created, 0);
        assert_eq!(libc::pthread_join(thread.assume_init(), ptr::null_mut()), 0);
        assert_eq!(libc::pthread_attr_destroy(attributes.as_mut_ptr()), 0);
    }
    let lowest_address = memory.as_ptr().addr() + start;
    UsedStack {
        top_of_the_work: call.margin_address - lowest_address,
        registers: call.registers,
        memory,
        start,
    }
}

impl UsedStack {
    /// The stack of the work, from the lowest address up.
    fn bytes(&self) -> &[u8] {
        &self.memory[self.start..self.start + self.top_of_the_work]
    }

    /// The bytes that the work wrote, or had written by what it called.
    fn used_length(&self) -> usize {
        let untouched = self
            .bytes()
            .iter()
            .take_while(|byte| **byte == PAINT)
            .count();
        self.top_of_the_work - untouched
    }

    /// None of the needles is left on the stack or in a register.
    ///
    /// In the control build the crate cleans nothing, and what is checked is the depth: the work must fit in what
    /// the crate writes over, with a margin, or a secret could stay below it.
    #[track_caller]
    fn must_hold_none_of(&self, needles: &Needles) {
        if IS_CONTROL {
            let depth = self.used_length();
            assert!(
                depth + SMALLEST_MARGIN_BYTES <= CLEANED_BYTES,
                "{depth} bytes of stack: less than {SMALLEST_MARGIN_BYTES} more are cleaned"
            );
        } else {
            assert_eq!(self.search(needles), Vec::<&str>::new());
        }
    }

    /// The crate wrote over the stack once the work was done, and the work went no deeper.
    #[track_caller]
    fn must_be_written_over(&self) {
        let depth = self.used_length();
        let expected = CLEANED_BYTES..CLEANED_BYTES + OWN_FRAMES_BYTES;
        assert!(
            IS_CONTROL || expected.contains(&depth),
            "{depth} bytes of stack"
        );
    }

    /// The names of the needles found, on the stack and in the registers.
    fn search(&self, needles: &Needles) -> Vec<&'static str> {
        let used = &self.bytes()[self.top_of_the_work - self.used_length()..];
        let on_the_stack = needles.found_in(used);
        let in_the_registers = needles.found_in(&self.registers);
        for name in &in_the_registers {
            println!("in the registers: {name}");
        }
        [on_the_stack, in_the_registers].concat()
    }
}

/// The 64-bit values that must not be found, and what each one is.
#[derive(Default)]
struct Needles {
    words: Vec<(u64, &'static str)>,
}

impl Needles {
    /// The name of a needle for each place of `memory` that holds it.
    fn found_in(&self, memory: &[u8]) -> Vec<&'static str> {
        let mut found = Vec::new();
        for window in memory.windows(size_of::<u64>()) {
            let word = u64::from_ne_bytes(window.try_into().unwrap());
            for (needle, name) in &self.words {
                if *needle == word {
                    found.push(*name);
                }
            }
        }
        found
    }

    /// Adds a word, unless it is one of those that any memory holds.
    fn add_word(&mut self, word: u64, name: &'static str) {
        if word > u64::from(u32::MAX) && word != (1 << 58) - 1 {
            self.words.push((word, name));
        }
    }

    /// Adds a byte string by groups of 8 bytes, as they lie in memory.
    fn add_bytes(&mut self, bytes: &[u8], name: &'static str) {
        for chunk in bytes.as_chunks().0 {
            self.add_word(u64::from_ne_bytes(*chunk), name);
        }
    }

    /// Adds a number in its three forms: bytes, 64-bit words, and limbs of 58 bits.
    fn add_number(&mut self, bytes: &[u8; 66], name: &'static str) {
        self.add_bytes(bytes, name);
        for chunk in bytes.rchunks_exact(size_of::<u64>()) {
            self.add_word(u64::from_be_bytes(chunk.try_into().unwrap()), name);
        }
        for limb in FieldElement::from_bytes(bytes).unwrap().limbs() {
            self.add_word(limb, name);
        }
    }
}

/// A drawn key: its bytes, below n.
fn draw_secret(generator: &mut SeededGenerator) -> [u8; 66] {
    let mut bytes = [0; 66];
    generator.fill(&mut bytes);
    Scalar::from_bytes_reduced(&bytes).to_bytes()
}

/// The secret, the nonce, and what signing computes from them.
fn signing_needles(secret: &[u8; 66], message: &[u8], auxiliary: &[u8; 32]) -> Needles {
    let scalar = Scalar::from_bytes(secret).unwrap();
    let public_key = encode_point(&multiply_generator_secret(&scalar).unwrap());
    let mask: [u8; 66] = hash_fields(b"schnorr/aux", &[auxiliary]);
    let mut masked_secret = *secret;
    for (byte, mask_byte) in masked_secret.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
    let draw: [u8; 66] = hash_fields(b"schnorr/nonce", &[&masked_secret, &public_key, message]);
    let mut kept_draw = draw;
    let nonce = scalar_from_draw(&mut kept_draw);
    let nonce_point = encode_point(&multiply_generator_secret(&nonce).unwrap());
    let challenge_bytes = challenge(&nonce_point, &public_key, message);
    let product = Scalar::from_bytes_reduced(&challenge_bytes).mul(&scalar);

    // These are the values that signing uses: they give its signature. Without this check, a mistake here
    // would look for values that nobody computes, and find none.
    let parts = SignatureParts {
        nonce_point,
        response: nonce.add(&product).to_bytes(),
    };
    let signature = SecretKey::from_bytes(secret)
        .unwrap()
        .sign(message, auxiliary)
        .unwrap();
    assert_eq!(parts.join(), signature);

    let mut needles = Needles::default();
    needles.add_number(secret, "the secret key");
    needles.add_number(&nonce.to_bytes(), "the nonce");
    needles.add_number(&nonce.negate().to_bytes(), "n minus the nonce");
    needles.add_number(&product.to_bytes(), "challenge times secret");
    needles.add_bytes(&mask, "the mask");
    needles.add_bytes(&masked_secret, "the masked secret");
    needles.add_bytes(&draw, "the draw of the nonce");
    needles.add_bytes(&kept_draw, "the draw of the nonce");
    needles
}

#[test]
fn derived_signing_leaves_no_secret_on_its_stack() {
    let mut generator = SeededGenerator::new(0x2781);
    for _ in 0..4 {
        let secret = draw_secret(&mut generator);
        let mut auxiliary = [0; 32];
        generator.fill(&mut auxiliary);
        let secret_key = Box::new(SecretKey::from_bytes(&secret).unwrap());
        let needles = signing_needles(&secret, b"message", &auxiliary);
        assert!(needles.words.len() > 100);
        let mut is_signed = false;
        let stack = run_on_own_stack(|| {
            is_signed = secret_key.sign(b"message", &auxiliary).is_ok();
        });
        assert!(is_signed);
        stack.must_hold_none_of(&needles);
    }
}

/// Writing the key gives its bytes where they are asked for, and nowhere else.
#[test]
fn derived_writing_a_secret_key_leaves_none_of_it_on_the_stack() {
    for seed in 0x2790..0x2794 {
        let secret = Box::new(draw_secret(&mut SeededGenerator::new(seed)));
        let secret_key = Box::new(SecretKey::from_bytes(secret.as_slice()).unwrap());
        let mut needles = Needles::default();
        needles.add_number(&secret, "the secret key");
        let mut written = Box::new([0; 66]);
        let stack = run_on_own_stack(|| secret_key.write_to(&mut written).unwrap());
        assert_eq!(written, secret);
        stack.must_hold_none_of(&needles);
        stack.must_be_written_over();
    }
}

/// A drawn key, and the forms in which it must not be found.
fn drawn_key(seed: u64) -> (Box<[u8; 66]>, Needles, Needles) {
    let secret = Box::new(draw_secret(&mut SeededGenerator::new(seed)));
    let mut own_limbs = Needles::default();
    for limb in FieldElement::from_bytes(&secret).unwrap().limbs() {
        own_limbs.add_word(limb, "the secret key as it is stored");
    }
    let mut other_forms = Needles::default();
    let negated = Scalar::from_bytes(&secret).unwrap().negate().to_bytes();
    other_forms.add_number(&secret, "the secret key in another form");
    other_forms.add_number(&negated, "n minus the secret key");
    other_forms
        .words
        .retain(|(word, _)| !own_limbs.words.iter().any(|(limb, _)| limb == word));
    (secret, own_limbs, other_forms)
}

#[test]
fn derived_reading_a_secret_key_in_place_leaves_none_of_it_on_the_stack() {
    for seed in 0x2782..0x2786 {
        let (secret, own_limbs, other_forms) = drawn_key(seed);
        let mut place = Box::new(None);
        let stack = run_on_own_stack(|| {
            black_box(SecretKey::read_into(&mut place, secret.as_slice()).is_ok());
        });
        assert!(place.is_some());
        stack.must_hold_none_of(&own_limbs);
        stack.must_hold_none_of(&other_forms);
    }
}

/// Moves a value from one frame of the stack to another and back, as a program does that returns it, stores it
/// and passes it on.
#[cfg(feature = "alloc")]
#[inline(never)]
fn travel<Value>(value: Value) -> Value {
    let mut stops = [Some(value), None];
    stops.swap(0, 1);
    black_box(&mut stops);
    stops[1].take().unwrap()
}

#[cfg(feature = "alloc")]
#[test]
fn derived_a_secret_key_that_was_given_back_and_moved_leaves_nothing_where_it_was() {
    for seed in 0x2786..0x278a {
        let (secret, own_limbs, other_forms) = drawn_key(seed);
        let mut is_read = false;
        let stack = run_on_own_stack(|| {
            let secret_key = SecretKey::from_bytes(secret.as_slice()).map(travel);
            is_read = secret_key.is_ok();
        });
        assert!(is_read);
        stack.must_hold_none_of(&own_limbs);
        stack.must_hold_none_of(&other_forms);
    }
}

/// Without a heap, giving the key back by value copies it: the documentation says so. Nothing else may stay.
#[cfg(not(feature = "alloc"))]
#[test]
fn derived_reading_a_secret_key_by_value_leaves_nothing_but_the_key_itself() {
    for seed in 0x2786..0x278a {
        let (secret, _, other_forms) = drawn_key(seed);
        let mut is_read = false;
        let stack = run_on_own_stack(|| {
            is_read = SecretKey::from_bytes(secret.as_slice()).is_ok();
        });
        assert!(is_read);
        stack.must_hold_none_of(&other_forms);
    }
}

/// The limbs of a number, as the crate keeps them.
#[cfg(any(
    feature = "frost",
    all(feature = "alloc", any(feature = "derivation", feature = "musig2"))
))]
fn add_limbs(needles: &mut Needles, bytes: &[u8; 66], name: &'static str) {
    for limb in FieldElement::from_bytes(bytes).unwrap().limbs() {
        needles.add_word(limb, name);
    }
}

#[cfg(all(feature = "alloc", feature = "derivation"))]
#[test]
fn derived_an_extended_key_that_was_given_back_and_moved_leaves_nothing_where_it_was() {
    let mut bytes = Box::new([0; 146]);
    ExtendedSecretKey::from_seed(&[0x4e; 64])
        .unwrap()
        .write(&mut bytes)
        .unwrap();
    let mut needles = Needles::default();
    add_extended_key(&mut needles, &bytes, "the key");
    add_limbs(&mut needles, &bytes[80..].try_into().unwrap(), "the key");
    let mut is_derived = false;
    let stack = run_on_own_stack(|| {
        let root = travel(ExtendedSecretKey::from_seed(&[0x4e; 64]).unwrap());
        let read_again = travel(ExtendedSecretKey::from_bytes(bytes.as_slice()).unwrap());
        let itself = travel(read_again.derive(&[]).unwrap());
        is_derived = itself.secret_key().public_key() == root.secret_key().public_key();
    });
    assert!(is_derived);
    stack.must_hold_none_of(&needles);
}

#[cfg(all(feature = "alloc", feature = "musig2"))]
#[test]
fn derived_a_nonce_that_was_given_back_and_moved_leaves_nothing_where_it_was() {
    let mut generator = SeededGenerator::new(0x2794);
    let secret = draw_secret(&mut generator);
    let secret_key = Box::new(SecretKey::from_bytes(&secret).unwrap());
    let mut fresh = Box::new([0; 32]);
    generator.fill(fresh.as_mut_slice());
    let mut needles = Needles::default();
    let (first, second) = early_nonce_needles(&mut needles, &secret, &fresh);
    add_limbs(&mut needles, &first.to_bytes(), "the first nonce");
    add_limbs(&mut needles, &second.to_bytes(), "the second nonce");
    let mut is_used = true;
    let stack = run_on_own_stack(|| {
        let secret_nonce = SecretNonce::generate(&secret_key, NoncePurpose::AnyGroup, &mut fresh);
        is_used = travel(secret_nonce.unwrap()).is_used();
    });
    assert!(!is_used);
    stack.must_hold_none_of(&needles);
}

/// The share of a member, then its nonce, whose two numbers are computed apart as RFC 9591 says.
#[cfg(all(feature = "alloc", feature = "frost"))]
#[test]
fn derived_a_key_share_and_its_nonce_that_were_moved_leave_nothing_where_they_were() {
    use bitcoin2050_p521_schnorr::hazmat::hash_fields_of_profile;

    let mut generator = SeededGenerator::new(0x2795);
    let dealer_keys =
        [(); 2].map(|()| SecretKey::from_bytes(&draw_secret(&mut generator)).unwrap());
    let commitment = dealer_keys.each_ref().map(|key| *key.public_key());
    let group = frost::Group::from_commitment(&commitment).unwrap();
    let identifier = NonZeroU16::new(1).unwrap();
    let mut secret_share = Box::new([0; 66]);
    frost::deal_share(&mut secret_share, &dealer_keys, identifier).unwrap();
    let mut fresh = Box::new([0; 64]);
    generator.fill(fresh.as_mut_slice());

    let mut needles = Needles::default();
    needles.add_number(&secret_share, "the secret share");
    add_limbs(&mut needles, &secret_share, "the secret share");
    let numbers = [0, 32].map(|start: usize| {
        let hashed = [&fresh[start..start + 32], secret_share.as_slice()].concat();
        let mut draw = hash_fields_of_profile(b"bitcoin2050/p521-frost/v1", b"nonce", &[&hashed]);
        scalar_from_draw(&mut draw)
    });
    for number in &numbers {
        needles.add_number(&number.to_bytes(), "a number of the nonce");
        add_limbs(&mut needles, &number.to_bytes(), "a number of the nonce");
    }
    let mut public_nonce = None;
    let mut is_used = true;
    let stack = run_on_own_stack(|| {
        let key_share = frost::KeyShare::accept(&group, identifier, &secret_share).map(travel);
        let secret_nonce = frost::SecretNonce::generate(&key_share.unwrap(), &mut fresh);
        let secret_nonce = travel(secret_nonce.unwrap());
        is_used = secret_nonce.is_used();
        public_nonce = Some(secret_nonce.public_nonce());
    });
    assert!(!is_used);
    let first_point = encode_point(&multiply_generator_secret(&numbers[0]).unwrap());
    assert_eq!(public_nonce.unwrap().to_bytes()[..66], first_point);
    stack.must_hold_none_of(&needles);
}

/// Both secrets, and the tweak: with the tweaked secret, it gives the first one.
#[cfg(feature = "tweak")]
#[test]
fn derived_tweaking_a_secret_key_leaves_nothing_on_its_stack() {
    for seed in 0x278a..0x278e {
        let mut generator = SeededGenerator::new(seed);
        let secret = draw_secret(&mut generator);
        let tweak = Box::new(draw_secret(&mut generator));
        let sum = Scalar::from_bytes(&secret)
            .unwrap()
            .add(&Scalar::from_bytes(&tweak).unwrap());
        let mut needles = Needles::default();
        needles.add_number(&secret, "the secret key");
        needles.add_number(&tweak, "the tweak");
        needles.add_number(&sum.to_bytes(), "the tweaked secret key");
        let secret_key = Box::new(SecretKey::from_bytes(&secret).unwrap());
        let mut place = Box::new(None);
        let stack = run_on_own_stack(|| {
            black_box(secret_key.add_raw_tweak_into(&mut place, &tweak).is_ok());
        });
        let expected_key = SecretKey::from_bytes(&sum.to_bytes()).unwrap();
        assert_eq!(
            place.as_ref().as_ref().map(SecretKey::public_key),
            Some(expected_key.public_key())
        );
        stack.must_hold_none_of(&needles);
        stack.must_be_written_over();
    }
}

/// A tweak can come from data that is still private.
#[cfg(feature = "tweak")]
#[test]
fn derived_tweaking_a_public_key_leaves_nothing_of_the_tweak() {
    let mut generator = SeededGenerator::new(0x2797);
    let secret_key = SecretKey::from_bytes(&draw_secret(&mut generator)).unwrap();
    let public_key = Box::new(*secret_key.public_key());
    let tweak = Box::new(draw_secret(&mut generator));
    let mut needles = Needles::default();
    needles.add_number(&tweak, "the tweak");
    let mut tweaked_key = None;
    let stack = run_on_own_stack(|| tweaked_key = public_key.add_raw_tweak(&tweak).ok());
    let expected_key = secret_key.add_raw_tweak(&tweak).unwrap();
    assert_eq!(tweaked_key.as_ref(), Some(expected_key.public_key()));
    stack.must_hold_none_of(&needles);
    stack.must_be_written_over();
}

/// The key at an extended key's 146 bytes, and its chain code.
#[cfg(feature = "derivation")]
fn add_extended_key(needles: &mut Needles, bytes: &[u8; 146], name: &'static str) {
    needles.add_bytes(&bytes[16..80], "a chain code");
    needles.add_number(&bytes[80..].try_into().unwrap(), name);
}

#[cfg(feature = "derivation")]
#[test]
fn derived_deriving_leaves_no_secret_on_its_stack() {
    let mut seed = Box::new([0; 64]);
    SeededGenerator::new(0x278e).fill(seed.as_mut_slice());
    let path = [
        ChildIndex::hardened(1).unwrap(),
        ChildIndex::normal(2).unwrap(),
    ];
    let mut root = Box::new(None);
    let mut needles = Needles::default();
    needles.add_bytes(seed.as_slice(), "the seed");
    let making = run_on_own_stack(|| {
        black_box(ExtendedSecretKey::from_seed_into(&mut root, seed.as_slice()).is_ok());
    });
    let start = root.as_ref().as_ref().unwrap();
    let mut bytes = Box::new([0; 146]);
    start.write(&mut bytes).unwrap();
    add_extended_key(&mut needles, &bytes, "the root");
    making.must_hold_none_of(&needles);

    let mut place = Box::new(None);
    let deriving = run_on_own_stack(|| {
        black_box(start.derive_into(&mut place, &path).is_ok());
    });
    let grandchild = place.as_ref().as_ref().unwrap();
    grandchild.write(&mut bytes).unwrap();
    add_extended_key(&mut needles, &bytes, "the grandchild");
    start.derive(&path[..1]).unwrap().write(&mut bytes).unwrap();
    add_extended_key(&mut needles, &bytes, "the child");
    assert!(needles.words.len() > 80);
    deriving.must_hold_none_of(&needles);

    let writing = run_on_own_stack(|| start.write(&mut bytes).unwrap());
    writing.must_hold_none_of(&needles);
    writing.must_be_written_over();
}

/// A key read back from its bytes, then one whose number is refused: its chain code is a secret too.
#[cfg(feature = "derivation")]
#[test]
fn derived_reading_an_extended_key_in_place_leaves_none_of_it_on_the_stack() {
    let mut bytes = Box::new([0; 146]);
    ExtendedSecretKey::from_seed(&[0x4d; 64])
        .unwrap()
        .write(&mut bytes)
        .unwrap();
    let mut refused_bytes = bytes.clone();
    refused_bytes[80..].fill(0xff);
    let mut needles = Needles::default();
    add_extended_key(&mut needles, &bytes, "the key");
    let mut place = Box::new(None);
    let reading = run_on_own_stack(|| {
        black_box(ExtendedSecretKey::read_into(&mut place, bytes.as_slice()).is_ok());
    });
    assert!(place.is_some());
    reading.must_hold_none_of(&needles);
    let refusing = run_on_own_stack(|| {
        black_box(ExtendedSecretKey::read_into(&mut place, refused_bytes.as_slice()).is_ok());
    });
    assert!(place.is_none());
    refusing.must_hold_none_of(&needles);
}

/// The two scalars of a nonce drawn before its group is known, and the values they come from.
#[cfg(feature = "musig2")]
fn early_nonce_needles(
    needles: &mut Needles,
    secret: &[u8; 66],
    fresh: &[u8; 32],
) -> (Scalar, Scalar) {
    let public_key = SecretKey::from_bytes(secret)
        .unwrap()
        .public_key()
        .to_bytes();
    needles.add_number(secret, "the secret key");
    needles.add_bytes(fresh, "the random bytes");
    let mut scalar_of = |tag: &[u8], name| {
        let mut draw: [u8; 66] = hash_fields(tag, &[fresh, secret, &public_key]);
        needles.add_bytes(&draw, "the draw of a nonce");
        let scalar = scalar_from_draw(&mut draw);
        needles.add_number(&scalar.to_bytes(), name);
        needles.add_number(&scalar.negate().to_bytes(), name);
        scalar
    };
    let first = scalar_of(b"musig/early/nonce1", "the first nonce");
    let second = scalar_of(b"musig/early/nonce2", "the second nonce");
    (first, second)
}

/// b and `e a_1` for a group of two keys, computed apart from the module.
#[cfg(feature = "musig2")]
fn session_factors(
    keys: &[PublicKey; 2],
    joint_key: &PublicKey,
    nonces: &[PublicNonce; 2],
    signature: &[u8; 131],
    message: &[u8],
) -> (Scalar, Scalar) {
    let list = [keys[0].to_bytes(), keys[1].to_bytes()].concat();
    let list_hash: [u8; 64] = hash_fields(b"musig/list", &[&list]);
    let mut weight_draw = hash_fields(b"musig/weight", &[&list_hash, &keys[0].to_bytes()]);
    let sum_of_points = |start: usize| {
        let points = nonces.map(|nonce| {
            let encoding: [u8; 66] = nonce.to_bytes()[start..start + 66].try_into().unwrap();
            decode_point(&encoding).unwrap().to_jacobian()
        });
        encode_point(&points[0].add_checked(&points[1]).to_affine().unwrap())
    };
    let joint_key = joint_key.to_bytes();
    let mut binding_draw = hash_fields(
        b"musig/binding",
        &[&sum_of_points(0), &sum_of_points(66), &joint_key, message],
    );
    let nonce_point = SignatureParts::split(signature).nonce_point;
    let challenge_bytes = challenge(&nonce_point, &joint_key, message);
    let key_factor =
        Scalar::from_bytes_reduced(&challenge_bytes).mul(&scalar_from_draw(&mut weight_draw));
    (scalar_from_draw(&mut binding_draw), key_factor)
}

#[cfg(feature = "musig2")]
#[test]
fn derived_a_nonce_and_its_share_leave_no_secret_on_their_stack() {
    let mut generator = SeededGenerator::new(0x278f);
    let secret = Box::new(draw_secret(&mut generator));
    let other_key = SecretKey::from_bytes(&draw_secret(&mut generator)).unwrap();
    let secret_key = Box::new(SecretKey::from_bytes(secret.as_slice()).unwrap());
    let mut fresh = Box::new([0; 32]);
    generator.fill(fresh.as_mut_slice());
    let mut needles = Needles::default();
    let (first, second) = early_nonce_needles(&mut needles, &secret, &fresh);

    let mut place = Box::new(None);
    let drawing = run_on_own_stack(|| {
        let purpose = NoncePurpose::AnyGroup;
        black_box(SecretNonce::generate_into(&mut place, &secret_key, purpose, &mut fresh).is_ok());
    });
    let mut secret_nonce = Box::new(place.take().unwrap());
    let first_point = encode_point(&multiply_generator_secret(&first).unwrap());
    assert_eq!(secret_nonce.public_nonce().to_bytes()[..66], first_point);
    drawing.must_hold_none_of(&needles);
    drawing.must_be_written_over();

    let keys = [*secret_key.public_key(), *other_key.public_key()];
    let group = Group::from_keys(&keys).unwrap();
    let mut other_nonce =
        SecretNonce::generate(&other_key, NoncePurpose::AnyGroup, &mut [1; 32]).unwrap();
    let nonces = [secret_nonce.public_nonce(), other_nonce.public_nonce()];
    let session = Session::start(&group, &nonces, b"message").unwrap();
    let mut share = None;
    let signing = run_on_own_stack(|| {
        share = session.sign_share(&mut secret_nonce, &secret_key).ok();
    });
    let shares = [
        share.unwrap(),
        session.sign_share(&mut other_nonce, &other_key).unwrap(),
    ];
    let signature = session.combine(&shares).unwrap();
    let (binding, key_factor) =
        session_factors(&keys, group.public_key(), &nonces, &signature, b"message");
    let bound_nonce = second.mul(&binding);
    let secret_part = key_factor.mul(&Scalar::from_bytes(&secret).unwrap());
    let nonce = first.add(&bound_nonce);
    // These are the values that signing uses: they give its share.
    assert_eq!(nonce.add(&secret_part).to_bytes(), shares[0].to_bytes());
    needles.add_number(&bound_nonce.to_bytes(), "the second nonce by its factor");
    needles.add_number(&secret_part.to_bytes(), "the secret by its factor");
    needles.add_number(&nonce.to_bytes(), "the nonce of the share");
    signing.must_hold_none_of(&needles);
    signing.must_be_written_over();
}

#[cfg(feature = "adaptor")]
#[test]
fn derived_no_step_of_an_adaptor_signature_leaves_a_secret_on_its_stack() {
    let mut generator = SeededGenerator::new(0x2790);
    let secret = draw_secret(&mut generator);
    let adaptor_bytes = draw_secret(&mut generator);
    let secret_key = Box::new(SecretKey::from_bytes(&secret).unwrap());
    let adaptor_secret = Box::new(SecretKey::from_bytes(&adaptor_bytes).unwrap());
    let adaptor_point = *adaptor_secret.public_key();
    let auxiliary = [5; 32];
    let mut made = None;
    let making = run_on_own_stack(|| {
        made = secret_key
            .presign(b"message", &adaptor_point, &auxiliary)
            .ok();
    });
    let pre_signature = made.unwrap();
    let bytes = pre_signature.to_bytes();

    // The nonce, computed apart: with it, the number of the pre-signature is `k + e d`.
    let public_key = secret_key.public_key().to_bytes();
    let mask: [u8; 66] = hash_fields(b"schnorr/aux", &[&auxiliary]);
    let mut masked_secret = secret;
    for (byte, mask_byte) in masked_secret.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
    let mut draw: [u8; 66] = hash_fields(
        b"schnorr/adaptor/nonce",
        &[
            &masked_secret,
            &public_key,
            &adaptor_point.to_bytes(),
            b"message",
        ],
    );
    let nonce = scalar_from_draw(&mut draw);
    let nonce_point: [u8; 66] = bytes[..66].try_into().unwrap();
    let challenge_bytes = challenge(&nonce_point, &public_key, b"message");
    let product =
        Scalar::from_bytes_reduced(&challenge_bytes).mul(&Scalar::from_bytes(&secret).unwrap());
    assert_eq!(nonce.add(&product).to_bytes()[..], bytes[66..]);
    let mut needles = Needles::default();
    needles.add_number(&secret, "the secret key");
    needles.add_number(&nonce.to_bytes(), "the nonce");
    needles.add_number(&product.to_bytes(), "challenge times secret");
    needles.add_bytes(&masked_secret, "the masked secret");
    making.must_hold_none_of(&needles);
    making.must_be_written_over();

    let mut adaptor_needles = Needles::default();
    adaptor_needles.add_number(&adaptor_bytes, "the adaptor secret");
    let mut signature = None;
    let completing = run_on_own_stack(|| {
        signature = pre_signature
            .complete(secret_key.public_key(), b"message", &adaptor_secret)
            .ok();
    });
    completing.must_hold_none_of(&adaptor_needles);
    let mut place = Box::new(None);
    let extracting = run_on_own_stack(|| {
        let answer = pre_signature.extract_into(&mut place, &adaptor_point, &signature.unwrap());
        black_box(answer.is_ok());
    });
    assert!(place.is_some());
    extracting.must_hold_none_of(&adaptor_needles);
}

/// Another member of a shared key, with a nonce of its own.
#[cfg(feature = "frost")]
fn another_signer(
    group: &frost::Group<'_>,
    dealer_keys: &[SecretKey],
    identifier: NonZeroU16,
) -> frost::Signer {
    let mut secret_share = [0; 66];
    frost::deal_share(&mut secret_share, dealer_keys, identifier).unwrap();
    let key_share = frost::KeyShare::accept(group, identifier, &secret_share).unwrap();
    let mut fresh = [1; 64];
    fresh[..32].fill(2);
    let secret_nonce = frost::SecretNonce::generate(&key_share, &mut fresh).unwrap();
    frost::Signer {
        identifier,
        public_nonce: secret_nonce.public_nonce(),
    }
}

/// A key shared by two members, the first of which deals with every secret on the stack that is searched.
#[cfg(feature = "frost")]
#[test]
fn derived_no_step_of_a_threshold_signature_leaves_a_secret_on_its_stack() {
    let mut generator = SeededGenerator::new(0x2791);
    let secrets = [(); 2].map(|()| draw_secret(&mut generator));
    let dealer_keys =
        Box::new([0, 1].map(|place: usize| SecretKey::from_bytes(&secrets[place]).unwrap()));
    let commitment = [0, 1].map(|place: usize| *dealer_keys[place].public_key());
    let group = frost::Group::from_commitment(&commitment).unwrap();
    let identifiers = [1, 2].map(|number| NonZeroU16::new(number).unwrap());
    let mut secret_share = Box::new([0; 66]);
    let dealing = run_on_own_stack(|| {
        let answer = frost::deal_share(&mut secret_share, dealer_keys.as_slice(), identifiers[0]);
        black_box(answer.is_ok());
    });
    let mut needles = Needles::default();
    needles.add_number(&secrets[0], "the key of the group");
    needles.add_number(&secrets[1], "the second key of the dealer");
    needles.add_number(&secret_share, "the secret share");
    dealing.must_hold_none_of(&needles);

    let mut place = Box::new(None);
    let accepting = run_on_own_stack(|| {
        let answer =
            frost::KeyShare::accept_into(&mut place, &group, identifiers[0], &secret_share);
        black_box(answer.is_ok());
    });
    accepting.must_hold_none_of(&needles);
    let key_share = Box::new(place.take().unwrap());
    let mut kept = Box::new([0; 66]);
    let writing = run_on_own_stack(|| key_share.write_secret(&mut kept).unwrap());
    assert_eq!(kept, secret_share);
    writing.must_hold_none_of(&needles);

    // The two numbers of the nonce, computed apart.
    let mut fresh = Box::new([0; 64]);
    generator.fill(fresh.as_mut_slice());
    needles.add_bytes(fresh.as_slice(), "the random bytes");
    let mut nonce_place = Box::new(None);
    let drawing = run_on_own_stack(|| {
        let answer = frost::SecretNonce::generate_into(&mut nonce_place, &key_share, &mut fresh);
        black_box(answer.is_ok());
    });
    drawing.must_hold_none_of(&needles);
    let mut secret_nonce = Box::new(nonce_place.take().unwrap());

    let signers = [
        frost::Signer {
            identifier: identifiers[0],
            public_nonce: secret_nonce.public_nonce(),
        },
        another_signer(&group, dealer_keys.as_slice(), identifiers[1]),
    ];
    let session = frost::Session::start(&group, &signers, b"message").unwrap();
    let mut share = None;
    let signing = run_on_own_stack(|| {
        share = session.sign_share(&mut secret_nonce, &key_share).ok();
    });
    assert_eq!(session.verify_share(0, &share.unwrap()), Ok(()));
    signing.must_hold_none_of(&needles);
    for stack in [&dealing, &accepting, &writing, &drawing, &signing] {
        stack.must_be_written_over();
    }
}

/// A member proves that it has the first of its keys: a signature, with a nonce of its own.
#[cfg(feature = "frost")]
#[test]
fn derived_a_proof_of_possession_leaves_no_secret_on_its_stack() {
    let mut generator = SeededGenerator::new(0x2798);
    let terms = frost::CreationTerms {
        context: [6; 32],
        threshold: 2,
        member_count: 2,
    };
    let secrets = [(); 2].map(|()| draw_secret(&mut generator));
    let mut needles = Needles::default();
    for secret in &secrets {
        needles.add_number(secret, "a key of the member");
        add_limbs(&mut needles, secret, "a key of the member");
    }
    let keys = Box::new(secrets.map(|secret| SecretKey::from_bytes(&secret).unwrap()));
    let identifier = NonZeroU16::new(1).unwrap();
    let mut is_proved = false;
    let stack = run_on_own_stack(|| {
        is_proved = terms
            .prove_possession(identifier, keys.as_slice(), &[0; 32])
            .is_ok();
    });
    assert!(is_proved);
    stack.must_hold_none_of(&needles);
    stack.must_be_written_over();
}

/// What two members dealt to the first one: added up, or not to the end when the second one cheats.
#[cfg(feature = "frost")]
#[test]
fn derived_the_end_of_a_key_creation_leaves_no_secret_on_its_stack() {
    let mut generator = SeededGenerator::new(0x2792);
    let terms = frost::CreationTerms {
        context: [6; 32],
        threshold: 2,
        member_count: 2,
    };
    let identifiers = [1, 2].map(|number| NonZeroU16::new(number).unwrap());
    let keys = [(); 2]
        .map(|()| [(); 2].map(|()| SecretKey::from_bytes(&draw_secret(&mut generator)).unwrap()));
    let commitments = keys
        .each_ref()
        .map(|own_keys| own_keys.each_ref().map(|key| *key.public_key()));
    let contributions = [0, 1].map(|place: usize| frost::Contribution {
        commitment: &commitments[place],
        possession_proof: terms
            .prove_possession(identifiers[place], &keys[place], &[0; 32])
            .unwrap(),
    });
    let mut group_commitment = commitments[0];
    let creation = frost::Creation::start(&terms, &contributions, &mut group_commitment).unwrap();
    let transcripts = [creation.transcript(); 2];
    let mut dealt_shares = Box::new([[0; 66]; 2]);
    let mut needles = Needles::default();
    let mut total = Scalar::ZERO;
    for (dealt_share, own_keys) in dealt_shares.iter_mut().zip(&keys) {
        frost::deal_share(dealt_share, own_keys, identifiers[0]).unwrap();
        needles.add_number(dealt_share, "a dealt share");
        total = total.add(&Scalar::from_bytes(dealt_share).unwrap());
    }
    needles.add_number(&total.to_bytes(), "the secret share");
    for is_honest in [true, false] {
        dealt_shares[1][60] ^= u8::from(!is_honest);
        let mut place = Box::new(None);
        let stack = run_on_own_stack(|| {
            let shares = dealt_shares.as_slice();
            let answer = creation.finish_into(&mut place, identifiers[0], shares, &transcripts);
            black_box(answer.is_ok());
        });
        assert_eq!(place.is_some(), is_honest);
        stack.must_hold_none_of(&needles);
    }
}

/// With a good signature of the same nonce, a bad one gives the key.
#[test]
fn derived_a_failed_signature_leaves_no_trace() {
    let mut generator = SeededGenerator::new(0x2783);
    let secret = draw_secret(&mut generator);
    let mut secret_key = Box::new(SecretKey::from_bytes(&secret).unwrap());
    secret_key.damage();
    let parts = sign_parts(&secret_key, b"message", &[3; 32]).unwrap();
    let mut needles = Needles::default();
    needles.add_number(&parts.response, "the response of a failed signature");
    let mut has_failed = false;
    let stack = run_on_own_stack(|| {
        has_failed = matches!(
            secret_key.sign(b"message", &[3; 32]),
            Err(SignError::SelfVerificationFailed)
        );
    });
    assert!(has_failed);
    stack.must_hold_none_of(&needles);
}

/// What is delivered is optimised, and there signing stays far from the end of what is cleaned. Without
/// optimisation every variable has its own place on the stack, and only the margin of each other work is asked.
#[test]
fn derived_the_cleaned_stack_is_larger_than_the_used_one() {
    let secret_key = Box::new(SecretKey::from_bytes(&[1; 66]).unwrap());
    let signature = secret_key.sign(b"message", &[0; 32]).unwrap();
    let signing = run_on_own_stack(|| {
        black_box(sign_parts(&secret_key, b"message", &[0; 32]).is_ok());
    });
    let verifying = run_on_own_stack(|| {
        black_box(
            secret_key
                .public_key()
                .verify(b"message", &signature)
                .is_ok(),
        );
    });
    let used = signing.used_length().max(verifying.used_length());
    let limit = match OPTIMISATION_LEVEL {
        "0" => CLEANED_BYTES - SMALLEST_MARGIN_BYTES,
        _ => OPTIMISED_LIMIT_BYTES,
    };
    println!(
        "level {OPTIMISATION_LEVEL}: {used} bytes of stack to sign or verify, {limit} allowed, {CLEANED_BYTES} cleaned"
    );
    assert!((1024..limit).contains(&used), "{used}");
    let cleaned = run_on_own_stack(|| {
        black_box(secret_key.sign(b"message", &[0; 32]).is_ok());
    });
    cleaned.must_be_written_over();
    let read = run_on_own_stack(|| {
        black_box(SecretKey::from_bytes(&[1; 66]).is_ok());
    });
    read.must_be_written_over();
}

/// The limbs of two numbers, as the crate keeps them.
#[cfg(feature = "alloc")]
fn watched_limbs(numbers: [&[u8; 66]; 2]) -> [u64; WATCHED_WORDS] {
    let limbs = numbers.map(|number| FieldElement::from_bytes(number).unwrap().limbs());
    limbs.concat().try_into().unwrap()
}

#[cfg(feature = "alloc")]
#[test]
fn derived_dropping_a_secret_key_wipes_it() {
    let secret = draw_secret(&mut SeededGenerator::new(0x2784));
    let words = watched_limbs([&secret, &secret]);
    let secret_key = SecretKey::from_bytes(&secret).unwrap();
    let forgotten = Box::new(words);
    assert_eq!(
        count_in_freed_blocks(words, || drop(forgotten)),
        WATCHED_WORDS
    );
    assert_eq!(count_in_freed_blocks(words, || drop(secret_key)), 0);
}

/// Without a heap, the secret is in the key itself.
#[cfg(not(feature = "alloc"))]
#[test]
fn derived_dropping_a_secret_key_without_a_heap_wipes_its_place() {
    let secret = draw_secret(&mut SeededGenerator::new(0x2784));
    let limbs = FieldElement::from_bytes(&secret).unwrap().limbs();
    let mut place = Box::new(MaybeUninit::new(SecretKey::from_bytes(&secret).unwrap()));
    // SAFETY: the key is dropped once, and its place, which stays allocated, is read as plain words: the type is
    // made of integers, the nine words of the secret first.
    let (before, after) = unsafe {
        let words = place.as_ptr().cast::<[u64; 9]>();
        let before = words.read();
        ptr::drop_in_place(place.as_mut_ptr());
        (before, words.read())
    };
    assert_eq!(before, limbs);
    assert_eq!(after, [0; 9]);
}

#[cfg(all(feature = "alloc", feature = "derivation"))]
#[test]
fn derived_dropping_an_extended_key_wipes_its_chain_code_too() {
    let mut bytes = Box::new([0; 146]);
    let key = ExtendedSecretKey::from_seed(&[0x4f; 64]).unwrap();
    key.write(&mut bytes).unwrap();
    let number: [u8; 66] = bytes[80..].try_into().unwrap();
    let mut words = watched_limbs([&number, &number]);
    let (chain_code, _) = bytes[16..80].as_chunks::<8>();
    for (word, chunk) in words[9..].iter_mut().zip(chain_code) {
        *word = u64::from_ne_bytes(*chunk);
    }
    assert_eq!(count_in_freed_blocks(words, || drop(key)), 0);
}

#[cfg(all(feature = "alloc", feature = "musig2"))]
#[test]
fn derived_dropping_a_nonce_wipes_both_its_numbers() {
    let secret = draw_secret(&mut SeededGenerator::new(0x2796));
    let secret_key = SecretKey::from_bytes(&secret).unwrap();
    let mut fresh = [0x36; 32];
    let numbers = early_nonce_needles(&mut Needles::default(), &secret, &fresh);
    let words = watched_limbs([&numbers.0.to_bytes(), &numbers.1.to_bytes()]);
    let nonce = SecretNonce::generate(&secret_key, NoncePurpose::AnyGroup, &mut fresh).unwrap();
    assert_eq!(count_in_freed_blocks(words, || drop(nonce)), 0);
}

#[test]
fn neutral_the_paint_is_untouched_by_a_thread_that_does_nothing() {
    let stack = run_on_own_stack(|| {});
    assert!(stack.used_length() < 4096);
}

/// The search must find a secret that a function forgot.
#[test]
fn breaking_the_search_finds_a_secret_left_behind() {
    let secret = Box::new(draw_secret(&mut SeededGenerator::new(0x2785)));
    let mut needles = Needles::default();
    needles.add_number(&secret, "the secret key");
    let stack = run_on_own_stack(|| {
        let mut forgotten_copy = *secret;
        black_box(&mut forgotten_copy);
    });
    assert!(stack.search(&needles).len() >= 8);
}

/// And the other way round: a stack where the secret never was does not hold it.
#[test]
fn inverse_the_search_finds_nothing_where_nothing_was_left() {
    let mut generator = SeededGenerator::new(0x2786);
    let mut needles = Needles::default();
    needles.add_number(&draw_secret(&mut generator), "a secret of nobody");
    let other_secret = Box::new(draw_secret(&mut generator));
    let stack = run_on_own_stack(|| {
        let mut copy = *other_secret;
        black_box(&mut copy);
    });
    stack.must_hold_none_of(&needles);
}

/// Gives the bytes of a key, then fails: what a generator does when the system closes it.
struct RandomSource<'bytes> {
    left: &'bytes [u8],
}

/// What a generator that has given all its bytes answers.
const GENERATOR_RUN_DRY: &str = "no more random bytes";

impl Read for RandomSource<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left.is_empty() {
            return Err(io::Error::other(GENERATOR_RUN_DRY));
        }
        self.left.read(buffer)
    }
}

/// The bytes of a key drawn here, and what must not stay of them.
fn key_of_the_example(seed: u64) -> (Box<[u8; 66]>, Needles) {
    let secret = Box::new(draw_secret(&mut SeededGenerator::new(seed)));
    let mut needles = Needles::default();
    needles.add_number(&secret, "the secret key");
    (secret, needles)
}

#[test]
fn passing_the_example_makes_the_key_that_was_drawn() {
    let (secret, _) = key_of_the_example(0x2790);
    let mut place = None;
    let mut random = RandomSource { left: &secret[..] };
    example::make_secret_key(&mut place, &mut random).unwrap();
    let expected = SecretKey::from_bytes(&secret[..]).unwrap();
    assert_eq!(place.unwrap().public_key(), expected.public_key());
}

#[test]
fn derived_the_example_leaves_no_secret_key_on_its_stack() {
    let (secret, needles) = key_of_the_example(0x2791);
    let mut place = Box::new(None);
    let stack = run_on_own_stack(|| {
        let mut random = RandomSource { left: &secret[..] };
        example::make_secret_key(&mut place, &mut random).unwrap();
    });
    assert!(place.is_some());
    stack.must_hold_none_of(&needles);
}

/// Half a key is a secret too: someone may complete it.
#[test]
fn breaking_a_generator_that_fails_leaves_nothing_of_what_it_gave() {
    let (secret, needles) = key_of_the_example(0x2792);
    let mut place = Box::new(None);
    // The error is dropped once the thread is over: dropping it there would write over what is looked for.
    let mut verdict = Ok(());
    let stack = run_on_own_stack(|| {
        let mut random = RandomSource {
            left: &secret[..40],
        };
        verdict = example::make_secret_key(&mut place, &mut random);
    });
    stack.must_hold_none_of(&needles);
    assert!(place.is_none());
    let read_failure = match &verdict {
        Err(refusal) => refusal
            .downcast_ref::<io::Error>()
            .map(|failure| (failure.kind(), failure.to_string())),
        Ok(()) => None,
    };
    assert_eq!(
        read_failure,
        Some((io::ErrorKind::Other, GENERATOR_RUN_DRY.to_owned()))
    );
}

/// Without its wipe, the same search finds the key: the two tests above do prove something.
#[test]
fn inverse_the_example_without_its_wipe_is_found_out() {
    let (secret, needles) = key_of_the_example(0x2793);
    let mut place = Box::new(None);
    let stack = run_on_own_stack(|| {
        let mut bytes = [0; 66];
        let mut random = RandomSource { left: &secret[..] };
        example::draw_secret_key(&mut place, &mut bytes, &mut random).unwrap();
        black_box(&mut bytes);
    });
    assert!(stack.search(&needles).len() >= 8);
}

#[test]
fn neutral_wiping_some_bytes_changes_no_other() {
    let mut bytes = [0xa5_u8; 48];
    wipe(&mut bytes[8..40]);
    wipe(&mut bytes[4..4]);
    for (place, byte) in bytes.iter().enumerate() {
        let expected = if (8..40).contains(&place) { 0 } else { 0xa5 };
        assert_eq!(*byte, expected, "at {place}");
    }
}

/// The largest scalar, whose digits come from its opposite. It is -1 modulo n, so the response is `k - e`:
/// its first half is the one of the nonce, for anyone to read. What the signature shows is not looked for.
#[test]
fn passing_the_largest_secret_signs_and_leaves_nothing() {
    let mut largest = ORDER_BYTES;
    largest[65] -= 1;
    let secret_key = Box::new(SecretKey::from_bytes(&largest).unwrap());
    let signature = secret_key.sign(b"edge", &[9; 32]).unwrap();
    let mut needles = signing_needles(&largest, b"edge", &[9; 32]);
    let count_before = needles.words.len();
    needles.words.retain(|(needle, _)| {
        !signature
            .windows(size_of::<u64>())
            .any(|window| window == needle.to_ne_bytes())
    });
    assert!(needles.words.len() + 10 > count_before);
    let mut is_signed = false;
    let stack = run_on_own_stack(|| {
        is_signed = secret_key.sign(b"edge", &[9; 32]).is_ok();
    });
    assert!(is_signed);
    stack.must_hold_none_of(&needles);
}

/// The same for a register that a computation did not clear.
#[test]
fn breaking_the_search_finds_a_secret_left_in_a_register() {
    let secret = Box::new(draw_secret(&mut SeededGenerator::new(0x2793)));
    let mut needles = Needles::default();
    needles.add_number(&secret, "the secret key");
    let stack = run_on_own_stack(|| leave_in_a_register(secret[..16].try_into().unwrap()));
    assert_eq!(needles.found_in(&stack.registers).len(), 2);
}

extern "C" fn call_clean_registers(_argument: *mut c_void) {
    clean_registers();
}

extern "C" fn call_nothing(_argument: *mut c_void) {}

/// The registers that a function may change, and did not.
fn registers_not_changed(function: extern "C" fn(*mut c_void)) -> Vec<String> {
    let registers = registers_after(function, ptr::null_mut(), REGISTER_MARK);
    let mark = REGISTER_MARK.to_ne_bytes();
    let mut names = Vec::new();
    for (name, place) in registers_a_function_may_change() {
        let has_the_mark = registers[place]
            .chunks(mark.len())
            .any(|bytes| *bytes == mark);
        if has_the_mark {
            names.push(name);
        }
    }
    names
}

/// So whatever a computation leaves in a register, the cleaning that follows it takes away.
#[test]
fn derived_the_cleaning_changes_every_register() {
    assert_eq!(
        registers_not_changed(call_clean_registers),
        Vec::<String>::new()
    );
}

#[test]
fn inverse_a_function_that_does_nothing_leaves_the_marks() {
    let changeable = registers_a_function_may_change().len();
    let not_changed = registers_not_changed(call_nothing).len();
    // The argument was not marked, and a build without optimisation uses a few more.
    assert!(
        not_changed + 4 >= changeable,
        "{not_changed} of {changeable}"
    );
}

/// What this test holds in its own registers is not what a function leaves: the function starts without it.
#[test]
fn neutral_a_function_starts_with_a_mark_in_the_registers_that_it_must_give_back() {
    let mut found = [0; KEPT_REGISTERS];
    registers_after(
        note_kept_registers,
        found.as_mut_ptr().cast(),
        REGISTER_MARK,
    );
    assert_eq!(found, [REGISTER_MARK; KEPT_REGISTERS]);
}
