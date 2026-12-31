// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Overwriting secrets once they are no longer needed.
//!
//! This crate has no `unsafe` code, so it cannot force a write as C does. It writes zeroes and shows
//! them to [`black_box`], which the compiler must take for a reader. The documentation of the
//! language promises no more than a best effort; a test looks at the memory to see that it works
//! with the compiler in use.

use core::hint::black_box;

/// At least 8 KiB more than the deepest work on a secret takes. A test measures each of them, and refuses less.
///
/// On 64-bit ARM the products are inlined in the formulas of the points, and without optimisation each of them
/// keeps its variables on the stack: the work goes twice as deep there.
const CLEANED_STACK_WORDS: usize = if cfg!(target_arch = "aarch64") {
    15 * 1024
} else {
    8 * 1024
};

/// The lengths copied to clean the registers, in bytes. The function of the system that copies memory chooses
/// its registers by the length: one for each of its ways, on ARM and on x86-64.
const CLEANING_COPIES: [usize; 8] = [16, 32, 64, 96, 128, 256, 512, 1024];
const LONGEST_CLEANING_COPY: usize = 1024;
/// Twice what the processors that are known have, 32 registers of a kind at most.
const NUMBERS_AT_ONCE: usize = 64;

/// Overwrites words with zeroes.
pub(crate) fn wipe_words(words: &mut [u64]) {
    words.fill(0);
    black_box(words);
}

/// Overwrites secret bytes of yours with zeroes: the 66 bytes that a key was read from, a seed, a share.
/// Then the registers of the processor, through which they came. The crate wipes its own, and cannot know when
/// you no longer need yours.
///
/// A best effort: without `unsafe` code, nothing forces the compiler to write. The tests look at the memory
/// to see that it does.
///
/// ```
/// use bitcoin2050_p521_schnorr::wipe;
///
/// fn main() {
///     let mut seed = [7; 32];
///     wipe(&mut seed);
///     assert_eq!(seed, [0; 32]);
/// }
/// ```
pub fn wipe(secret: &mut [u8]) {
    secret.fill(0);
    black_box(secret);
    clean_registers();
}

/// Writes over the stack below the caller, where the functions it called before had their own: the
/// values they moved around, and the copies the compiler made of them. The registers are cleaned too, and
/// first: a function that is called saves some of them on the stack.
///
/// Built with `--cfg bitcoin2050_p521_schnorr_control_without_cleaning`, it does nothing: the tests then see how
/// deep each work really goes. Never build a signer that way.
#[inline(never)]
pub(crate) fn clean_stack() {
    if cfg!(bitcoin2050_p521_schnorr_control_without_cleaning) {
        return;
    }
    clean_registers();
    write_over_the_stack();
}

#[inline(never)]
#[allow(
    clippy::large_stack_arrays,
    reason = "it takes the place of what the calls before it left"
)]
fn write_over_the_stack() {
    let mut used_stack = [0_u64; CLEANED_STACK_WORDS];
    wipe_words(&mut used_stack);
}

/// Overwrites the registers that a function may change. Code without `unsafe` cannot name one, but it can need
/// them all: the numbers below are more than a processor has registers of each kind, and all are used at once.
/// Then it copies zeroes, for the wider registers in which the system copies memory.
///
/// The tests put a mark in every register, call this, and look for the mark.
#[inline(never)]
pub fn clean_registers() {
    crowd_the_registers();
    let zeroes = black_box([0_u8; LONGEST_CLEANING_COPY]);
    let mut copy = [0_u8; LONGEST_CLEANING_COPY];
    for length in CLEANING_COPIES {
        // A length that the compiler does not know: the copy is left to the system.
        let length = black_box(length).min(LONGEST_CLEANING_COPY);
        copy[..length].copy_from_slice(&zeroes[..length]);
        black_box(&mut copy);
    }
}

/// Gives a name to each number of an array, adds them all, then changes each one with the sum: every number is
/// needed until its turn comes.
macro_rules! use_all_at_once {
    ($numbers:ident, $add:expr, $change:expr, [$($name:ident)*]) => {
        let [first, $($name),*] = $numbers;
        let mut sum = first;
        $(sum = $add(sum, $name);)*
        $numbers = [$change(first, sum), $($change($name, sum)),*];
    };
}

/// Uses 64 integers, then 64 fractions, at once. A fraction lives in a vector register, and writing it clears
/// the rest of that register.
#[inline(never)]
fn crowd_the_registers() {
    let mut integers = black_box([0_u64; NUMBERS_AT_ONCE]);
    let mut fractions = black_box([0.0_f64; NUMBERS_AT_ONCE]);
    use_all_at_once!(integers, u64::wrapping_add, |number: u64, sum: u64| number ^ sum, [
        n01 n02 n03 n04 n05 n06 n07 n08 n09 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20
        n21 n22 n23 n24 n25 n26 n27 n28 n29 n30 n31 n32 n33 n34 n35 n36 n37 n38 n39 n40
        n41 n42 n43 n44 n45 n46 n47 n48 n49 n50 n51 n52 n53 n54 n55 n56 n57 n58 n59 n60
        n61 n62 n63
    ]);
    use_all_at_once!(fractions, |sum: f64, number: f64| sum + number, |number: f64, sum: f64| number * sum, [
        n01 n02 n03 n04 n05 n06 n07 n08 n09 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20
        n21 n22 n23 n24 n25 n26 n27 n28 n29 n30 n31 n32 n33 n34 n35 n36 n37 n38 n39 n40
        n41 n42 n43 n44 n45 n46 n47 n48 n49 n50 n51 n52 n53 n54 n55 n56 n57 n58 n59 n60
        n61 n62 n63
    ]);
    black_box((&integers, &fractions));
}
