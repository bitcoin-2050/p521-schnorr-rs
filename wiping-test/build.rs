// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Tells the test how the crate beside it is compiled: the depth of a stack is not judged alike without optimisation.

use std::env;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    match env::var("OPT_LEVEL") {
        Ok(level) => println!("cargo::rustc-env=OPTIMISATION_LEVEL={level}"),
        Err(refusal) => println!("cargo::error=the level of optimisation is not known: {refusal}"),
    }
}
