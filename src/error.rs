// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Why a key, a signature or a batch is refused.

use core::error::Error;
use core::fmt::{Display, Formatter, Result};

use crate::no_key::COMPUTATION_FAULT_TEXT;

/// Why the bytes of a public key are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyError {
    /// They are not 66.
    WrongLength {
        /// The length received.
        length: usize,
    },
    /// A bit that must be zero is set in the first one.
    ReservedBitsSet {
        /// The first byte received.
        first_byte: u8,
    },
    /// The x coordinate is not below the prime of the field.
    CoordinateNotBelowPrime,
    /// No point of the curve has this x coordinate.
    NotOnCurve,
}

/// Why a signature is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// It is not 131 bytes long.
    WrongSignatureLength {
        /// The length received.
        length: usize,
    },
    /// A bit that must be zero is set in its first byte.
    SignatureReservedBitsSet {
        /// The first byte received.
        first_byte: u8,
    },
    /// The x coordinate of its point is not below the prime of the field.
    NonceCoordinateNotBelowPrime,
    /// Its number is not below the order of the curve.
    ResponseNotBelowOrder,
    /// No point of the curve has its x coordinate.
    NonceNotOnCurve,
    /// It is well formed, but it is not a signature of this message by this key.
    EquationFails,
}

/// Why the bytes of a secret key are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKeyError {
    /// They are not 66.
    WrongLength {
        /// The length received.
        length: usize,
    },
    /// The number is not below the order of the curve. It is never reduced.
    NotBelowOrder,
    /// The number is zero.
    Zero,
    /// A multiplication gave a point that is not on the curve: the processor or the memory
    /// failed.
    ComputationFault,
}

/// Why no signature was made. None of these happens on a sound machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The nonce came out as zero. The probability is about `2^-521`.
    NonceIsZero,
    /// The signature just made does not verify, so it is not given out: the processor or the memory
    /// failed.
    SelfVerificationFailed,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

/// Why a batch is refused.
#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchError {
    /// There is no signature in it.
    Empty,
    /// One of its signatures is bad.
    InvalidSignature {
        /// The place of the signature, from 0.
        index: usize,
        /// Why it is refused.
        error: VerificationError,
    },
    /// Your source gave no random bytes.
    WeightSourceFailed {
        /// The place of the signature that waited for them.
        index: usize,
    },
    /// Your source gave zero, or a number not below the order of the curve. With a good source this
    /// does not happen.
    WeightOutOfRange {
        /// The place of the signature that waited for it.
        index: usize,
    },
}

impl Display for PublicKeyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        match self {
            Self::WrongLength { length } => {
                write!(formatter, "a public key has 66 bytes, not {length}")
            }
            Self::ReservedBitsSet { first_byte } => write!(
                formatter,
                "a reserved bit is set in the first byte of the public key, {first_byte:#04x}"
            ),
            Self::CoordinateNotBelowPrime => {
                formatter.write_str("the public key is not below the prime of the field")
            }
            Self::NotOnCurve => formatter.write_str("the public key is not a point of the curve"),
        }
    }
}

impl Display for VerificationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        match self {
            Self::WrongSignatureLength { length } => {
                write!(formatter, "a signature has 131 bytes, not {length}")
            }
            Self::SignatureReservedBitsSet { first_byte } => write!(
                formatter,
                "a reserved bit is set in the first byte of the signature, {first_byte:#04x}"
            ),
            Self::NonceCoordinateNotBelowPrime => formatter
                .write_str("the point of the signature is not below the prime of the field"),
            Self::ResponseNotBelowOrder => formatter
                .write_str("the number of the signature is not below the order of the curve"),
            Self::NonceNotOnCurve => {
                formatter.write_str("the point of the signature is not on the curve")
            }
            Self::EquationFails => {
                formatter.write_str("this is not a signature of this message by this key")
            }
        }
    }
}

impl Display for SecretKeyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        match self {
            Self::WrongLength { length } => {
                write!(formatter, "a secret key has 66 bytes, not {length}")
            }
            Self::NotBelowOrder => {
                formatter.write_str("the secret key is not below the order of the curve")
            }
            Self::Zero => formatter.write_str("the secret key is zero"),
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Display for SignError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        match self {
            Self::NonceIsZero => formatter.write_str("the nonce is zero"),
            Self::SelfVerificationFailed => {
                formatter.write_str("the signature just made does not verify")
            }
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

#[cfg(feature = "alloc")]
impl Display for BatchError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        match self {
            Self::Empty => formatter.write_str("the batch has no signature"),
            Self::InvalidSignature { index, error } => {
                write!(formatter, "signature {index} of the batch is bad: {error}")
            }
            Self::WeightSourceFailed { index } => {
                write!(
                    formatter,
                    "no random bytes for signature {index} of the batch"
                )
            }
            Self::WeightOutOfRange { index } => write!(
                formatter,
                "the random bytes for signature {index} of the batch are zero or too large"
            ),
        }
    }
}

impl Error for PublicKeyError {}
impl Error for VerificationError {}
impl Error for SecretKeyError {}
#[cfg(feature = "alloc")]
impl Error for BatchError {}
impl Error for SignError {}
