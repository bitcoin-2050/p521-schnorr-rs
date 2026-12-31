// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Writes the two files of `tables/` with the arithmetic of the crate. A test compares them with the
//! files of the repository.
//!
//! ```sh
//! cargo run --release --features hazmat --example generate_tables -- tables
//! ```

#[path = "support/generated_tables.rs"]
mod generated_tables;

use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let folder = std::env::args_os()
        .nth(1)
        .ok_or("usage: generate_tables <folder to write in>")?;
    let folder = PathBuf::from(folder);
    fs::write(
        folder.join("verification_generator_tables.bin"),
        generated_tables::verification_tables(),
    )?;
    fs::write(
        folder.join("signing_generator_table.bin"),
        generated_tables::signing_table(),
    )?;
    Ok(())
}
