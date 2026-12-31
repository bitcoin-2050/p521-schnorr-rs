// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The sum of `k_i Q_i` for a batch: Pippenger's bucket method with signed digits. Public values only.
//!
//! Source: N. Pippenger, "On the evaluation of powers and monomials", SIAM Journal on Computing 9(2),
//! 1980, as used for batches by Bernstein, Doumen, Lange and Oosterwijk, "Faster batch forgery
//! identification", INDOCRYPT 2012, section 4. Each scalar is cut into windows of c bits written as
//! digits from `-2^(c-1)` to `2^(c-1)`. For each window, from the top: the sum is doubled c times, each
//! point goes into the bucket of its digit, and the buckets are added with the weights 1 to `2^(c-1)` by
//! two running sums.
//!
//! The additions are the unchecked ones of `point.rs`: one that meets a case they leave out gives Z = 0
//! to the end of its window. That window is then added again with the checked ones: points that follow
//! each other, as the keys P, P + G, P + 2 G do, meet such cases. Equal points are joined first.

use alloc::vec;
use alloc::vec::Vec;

use crate::encoding::{PUBLIC_KEY_BYTES, encode_point};
use crate::point::{AffinePoint, JacobianPoint};
use crate::scalar::Scalar;
use crate::verify_multiply::{AdditionMode, RunningSum};
use crate::wnaf::{LARGEST_WINDOW, PublicNumber, SMALLEST_WINDOW};

/// Bits of a scalar.
const SCALAR_BITS: usize = 521;
/// What an addition into a bucket, an addition of buckets and a doubling cost beside one another:
/// measured times, in tenths of a nanosecond. Only their ratios count.
const BUCKET_ADDITION_COST: usize = 22;
const FULL_ADDITION_COST: usize = 29;
const DOUBLING_COST: usize = 13;

/// A scalar, its point, and the encoding of the point, by which terms are sorted and joined.
pub struct Term {
    scalar: Scalar,
    point: AffinePoint,
    encoding: [u8; PUBLIC_KEY_BYTES],
}

impl Term {
    /// The term `scalar * point`.
    #[must_use]
    pub fn new(scalar: Scalar, point: &AffinePoint) -> Self {
        Self {
            scalar,
            point: *point,
            encoding: encode_point(point),
        }
    }
}

/// The window that costs the least for a number of points.
#[must_use]
pub fn best_window(point_count: usize) -> usize {
    let mut best_window = SMALLEST_WINDOW;
    let mut best_cost = usize::MAX;
    for window in SMALLEST_WINDOW..=LARGEST_WINDOW {
        let window_count = SCALAR_BITS / window + 1;
        let cost_per_window = point_count
            .saturating_mul(BUCKET_ADDITION_COST)
            .saturating_add((1 << window) * FULL_ADDITION_COST + window * DOUBLING_COST);
        let cost = cost_per_window.saturating_mul(window_count);
        if cost < best_cost {
            best_cost = cost;
            best_window = window;
        }
    }
    best_window
}

/// Joins the terms of the same point, adding their scalars: a key that signed many messages is one
/// term.
#[must_use]
pub fn join_equal_points(mut terms: Vec<Term>) -> Vec<Term> {
    terms.sort_unstable_by_key(|term| term.encoding);
    let mut joined: Vec<Term> = Vec::with_capacity(terms.len());
    for term in terms {
        match joined.last_mut() {
            Some(last) if last.encoding == term.encoding => {
                last.scalar = last.scalar.add(&term.scalar);
            }
            _ => joined.push(term),
        }
    }
    joined
}

/// The digits of a scalar, the lowest first: the value of each window plus the carry, brought between
/// `-2^(c-1)` and `2^(c-1)`.
fn bucket_digits(scalar: &Scalar, window: usize) -> Vec<i32> {
    let number = PublicNumber::from_bytes(&scalar.to_bytes());
    let half_range = 1 << (window - 1);
    let mut carry = 0;
    let window_count = SCALAR_BITS / window + 1;
    let mut digits = Vec::with_capacity(window_count);
    for window_index in 0..window_count {
        let mut digit = number.bits(window_index * window, window) + carry;
        carry = 0;
        if digit > half_range {
            digit -= 2 * half_range;
            carry = 1;
        }
        digits.push(digit);
    }
    digits
}

/// Adds a point into the bucket of its digit: bucket j holds the digits `j + 1` and `-(j + 1)`.
fn add_to_bucket(buckets: &mut [RunningSum], digit: i32, point: &AffinePoint, mode: AdditionMode) {
    let Some(bucket_index) = usize::try_from(digit.unsigned_abs())
        .ok()
        .and_then(|absolute| absolute.checked_sub(1))
    else {
        return;
    };
    let Some(bucket) = buckets.get_mut(bucket_index) else {
        return;
    };
    if digit > 0 {
        bucket.add_affine(point, mode);
    } else {
        bucket.add_affine(&point.negate(), mode);
    }
}

/// The sum of `(j + 1) * bucket j`. Going down from the last bucket, `running` is the sum of the buckets
/// met so far, and it is added into `total` at each step. Just after the first bucket that is not empty
/// the two are the same point: if the next bucket is empty the total must double, which the unchecked
/// addition cannot do.
fn sum_buckets(buckets: &[RunningSum], mode: AdditionMode) -> RunningSum {
    let mut running = RunningSum::EMPTY;
    let mut total = RunningSum::EMPTY;
    let mut total_equals_running = false;
    for bucket in buckets.iter().rev() {
        if bucket.is_started() {
            running.add(&bucket.point(), mode);
        }
        if !running.is_started() {
            continue;
        }
        if !total.is_started() {
            total.add(&running.point(), mode);
            total_equals_running = true;
            continue;
        }
        if total_equals_running && !bucket.is_started() {
            total.double();
        } else {
            total.add(&running.point(), mode);
        }
        total_equals_running = false;
    }
    total
}

/// The sum over one window: every point in the bucket of its digit there, then the buckets.
fn sum_window(
    terms: &[Term],
    digits: &[Vec<i32>],
    window: usize,
    window_index: usize,
    mode: AdditionMode,
) -> RunningSum {
    let mut buckets = vec![RunningSum::EMPTY; 1 << (window - 1)];
    for (term, term_digits) in terms.iter().zip(digits) {
        if let Some(digit) = term_digits.get(window_index) {
            add_to_bucket(&mut buckets, *digit, &term.point, mode);
        }
    }
    sum_buckets(&buckets, mode)
}

/// Whether a sum has Z = 0: an unchecked addition met a case that it leaves out, unless the sum is infinity.
fn may_be_spoiled(sum: &RunningSum) -> bool {
    sum.is_started() && sum.point().is_infinity()
}

/// The sum of terms whose points are all different, with a given window.
#[must_use]
pub fn sum_joined_terms(terms: &[Term], window: usize) -> JacobianPoint {
    let digits: Vec<Vec<i32>> = terms
        .iter()
        .map(|term| bucket_digits(&term.scalar, window))
        .collect();
    let mut sum = RunningSum::EMPTY;
    for window_index in (0..=SCALAR_BITS / window).rev() {
        for _ in 0..window {
            sum.double();
        }
        let mut window_sum = sum_window(
            terms,
            &digits,
            window,
            window_index,
            AdditionMode::Unchecked,
        );
        if may_be_spoiled(&window_sum) {
            window_sum = sum_window(terms, &digits, window, window_index, AdditionMode::Checked);
        }
        if !window_sum.is_started() {
            continue;
        }
        let sum_before = sum;
        sum.add(&window_sum.point(), AdditionMode::Unchecked);
        if may_be_spoiled(&sum) {
            sum = sum_before;
            sum.add(&window_sum.point(), AdditionMode::Checked);
        }
    }
    sum.point()
}

/// The sum of `k_i Q_i`.
#[must_use]
pub fn multi_scalar_sum(terms: Vec<Term>) -> JacobianPoint {
    let joined = join_equal_points(terms);
    sum_joined_terms(&joined, best_window(joined.len()))
}
