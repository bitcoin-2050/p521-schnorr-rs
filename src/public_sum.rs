// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A sum of public points, each one multiplied by a public number:
//!
//! ```text
//! a1 P1 + a2 P2 + ...
//! ```
//!
//! The terms come one at a time, and the sum takes the same memory however many there are. They are
//! multiplied four at a time, so that four products share their doublings (Straus; Hankerson, Menezes and
//! Vanstone, Guide to Elliptic Curve Cryptography, Springer, 2004, Algorithm 3.51).
//!
//! The time depends on the points and on the numbers: no secret comes here.

use crate::point::{AffinePoint, JacobianPoint};
use crate::scalar::Scalar;
use crate::verify_multiply::{
    AdditionMode, POINT_TABLE_ENTRIES, POINT_WINDOW, RunningSum, odd_multiples,
};
use crate::wnaf::PublicNumber;

/// The products that share their doublings.
const PRODUCTS_PER_RUN: usize = 4;
/// Digits of a number of 521 bits: one more than its bits.
const DIGITS_PER_TERM: usize = 522;

/// A product to come: the digits of its number, and the odd multiples of its point.
#[derive(Clone, Copy)]
struct WaitingProduct {
    point_table: [JacobianPoint; POINT_TABLE_ENTRIES],
    digits: [i16; DIGITS_PER_TERM],
    digit_count: usize,
}

impl WaitingProduct {
    const EMPTY: Self = Self {
        point_table: [JacobianPoint::INFINITY; POINT_TABLE_ENTRIES],
        digits: [0; DIGITS_PER_TERM],
        digit_count: 0,
    };
}

/// A sum in progress.
pub struct PublicSum {
    total: JacobianPoint,
    waiting: [WaitingProduct; PRODUCTS_PER_RUN],
    waiting_count: usize,
}

impl PublicSum {
    /// Nothing yet.
    pub const EMPTY: Self = Self {
        total: JacobianPoint::INFINITY,
        waiting: [WaitingProduct::EMPTY; PRODUCTS_PER_RUN],
        waiting_count: 0,
    };

    /// Adds P.
    pub fn add_point(&mut self, point: &AffinePoint) {
        self.total = self.total.add_checked(&point.to_jacobian());
    }

    /// Adds a P.
    pub fn add_product(&mut self, scalar: &Scalar, point: &AffinePoint) {
        let number = PublicNumber::from_bytes(&scalar.to_bytes());
        let (digits, digit_count) = number.wnaf_digits(POINT_WINDOW);
        self.waiting[self.waiting_count] = WaitingProduct {
            point_table: odd_multiples(point),
            digits,
            digit_count,
        };
        self.waiting_count += 1;
        if self.waiting_count == PRODUCTS_PER_RUN {
            self.run();
        }
    }

    /// The sum of all the terms.
    #[must_use]
    pub fn finish(mut self) -> JacobianPoint {
        self.run();
        self.total
    }

    /// The place after the highest digit of the products that wait.
    fn highest_digit_count(&self) -> usize {
        let mut highest = 0;
        let mut i = 0;
        while i < self.waiting_count {
            if self.waiting[i].digit_count > highest {
                highest = self.waiting[i].digit_count;
            }
            i += 1;
        }
        highest
    }

    /// Computes the products that wait, and adds them to the total.
    fn run(&mut self) {
        let mut run = RunningSum::EMPTY;
        let mut position = self.highest_digit_count();
        while position > 0 {
            position -= 1;
            run.double();
            let mut i = 0;
            while i < self.waiting_count {
                let product = &self.waiting[i];
                run.add_multiple(
                    &product.point_table,
                    product.digits[position],
                    AdditionMode::Checked,
                );
                i += 1;
            }
        }
        self.total = self.total.add_checked(&run.point());
        self.waiting_count = 0;
    }
}
