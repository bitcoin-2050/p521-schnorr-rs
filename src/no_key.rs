// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a multiplication by a secret, or an addition, answers when it gives no key.

use core::error::Error;
use core::fmt::{self, Display, Formatter};

/// The words of a computation that failed, the same wherever it is found.
pub(crate) const COMPUTATION_FAULT_TEXT: &str =
    "a point came out wrong or a key changed: the processor or the memory failed";

/// Why a key is not written: it is no longer the one that was read, because the processor or the memory failed. Its
/// bytes would be those of another key, and nothing in them would say so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputationFault;

impl Display for ComputationFault {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(COMPUTATION_FAULT_TEXT)
    }
}

impl Error for ComputationFault {}

/// Why a number gives no key, or an addition no point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoKey {
    /// Zero, or infinity, which have no key.
    NothingLeft,
    /// The multiplication failed: the processor or the memory did.
    ComputationFault,
}

impl NoKey {
    /// The error of a caller for each of the two.
    pub(crate) fn named<Reason>(self, nothing_left: Reason, computation_fault: Reason) -> Reason {
        match self {
            Self::NothingLeft => nothing_left,
            Self::ComputationFault => computation_fault,
        }
    }
}
