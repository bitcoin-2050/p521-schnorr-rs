// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What one instruction does to the values that the reading of the machine code follows.

/// Where a value is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Place {
    /// A register, by the name of its widest form.
    Register(String),
    /// Four bytes of the stack frame, at this distance from the stack pointer.
    Stack(i64),
}

/// The memory that an instruction reaches.
#[derive(Clone, Debug, Default)]
pub(crate) struct Memory {
    /// The registers that the address is made of, the stack pointer left out.
    pub(crate) address: Vec<String>,
    /// The distance from the stack pointer, when the address starts from it.
    pub(crate) stack_offset: Option<i64>,
    /// What the instruction adds to the registers of the address.
    pub(crate) distance: i64,
    /// How many bytes are read or written.
    pub(crate) size_bytes: i64,
    /// A constant of the program.
    pub(crate) is_constant: bool,
}

impl Memory {
    /// The places of the stack frame that it covers, when they are known without running the program.
    pub(crate) fn places(&self) -> Option<Vec<Place>> {
        let start = self.stack_offset?;
        if !self.address.is_empty() {
            return None;
        }
        Some(self.places_from(start))
    }

    /// The places of the stack frame that it covers, from the distance where it starts.
    pub(crate) fn places_from(&self, start: i64) -> Vec<Place> {
        let first = start.div_euclid(BYTES_OF_A_PLACE);
        let last = (start + self.size_bytes - 1).div_euclid(BYTES_OF_A_PLACE);
        (first..=last)
            .map(|unit| Place::Stack(unit * BYTES_OF_A_PLACE))
            .collect()
    }
}

/// The bytes that a [`Place::Stack`] stands for.
pub(crate) const BYTES_OF_A_PLACE: i64 = 4;

/// Where the program goes after an instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Next {
    /// To the next line.
    #[default]
    Line,
    /// Always to this label.
    Jump(String),
    /// To this label or to the next line, by the flags or by the registers read.
    Branch(String),
    /// Into another function, and back.
    Call,
    /// Out of the function.
    Leave,
}

/// What the result of an instruction is, beside what it reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Computed from what is read.
    #[default]
    Computed,
    /// What is read, whole and unchanged.
    Copied,
    /// The same whatever is read, as `x ^ x`.
    Constant,
}

/// One instruction.
#[derive(Clone, Debug, Default)]
pub(crate) struct Step {
    pub(crate) text: String,
    pub(crate) reads: Vec<String>,
    pub(crate) writes: Vec<String>,
    pub(crate) loads: Option<Memory>,
    pub(crate) stores: Option<Memory>,
    pub(crate) reads_flags: bool,
    pub(crate) writes_flags: bool,
    /// The address of a place of the stack that is given away.
    pub(crate) taken_offset: Option<i64>,
    pub(crate) outcome: Outcome,
    pub(crate) next: Next,
}

/// A line of a function: a label, or an instruction.
#[derive(Clone, Debug)]
pub(crate) enum Line {
    Label(String),
    Step(Box<Step>),
}
