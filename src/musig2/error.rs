// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Why a group, a nonce, a session or a share is refused.

use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::joint::PublicNonceError;
use crate::no_key::COMPUTATION_FAULT_TEXT;

/// Why there is no joint key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupError {
    /// A group has at least two keys.
    TooFewMembers,
    /// A key comes twice.
    DuplicateKey {
        /// The place of the second one, from 0.
        index: usize,
    },
    /// The keys cancel each other, or a weight came out as zero. The probability is about `2^-521`.
    KeysCancel,
    /// The number added is not below the order of the curve. It is never reduced.
    TweakNotBelowOrder,
    /// The number added cancels the joint key.
    TweakCancelsTheKey,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for GroupError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooFewMembers => formatter.write_str("a group has at least two keys"),
            Self::DuplicateKey { index } => write!(formatter, "key {index} is in the group twice"),
            Self::KeysCancel => formatter.write_str("the keys of the group cancel each other"),
            Self::TweakNotBelowOrder => {
                formatter.write_str("the number added is not below the order of the curve")
            }
            Self::TweakCancelsTheKey => {
                formatter.write_str("the number added cancels the joint key")
            }
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for GroupError {}

/// Why no nonce was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceError {
    /// The random bytes are all zero: nobody filled them, or they made a nonce already.
    FreshBytesAreZero,
    /// The key of the signer is not in the group.
    NotAMember,
    /// The nonce came out as zero. The probability is about `2^-520`.
    NonceIsZero,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for NonceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::FreshBytesAreZero => "the random bytes of the nonce are all zero",
            Self::NotAMember => "the key of the signer is not in the group",
            Self::NonceIsZero => "the nonce came out as zero",
            Self::ComputationFault => COMPUTATION_FAULT_TEXT,
        })
    }
}

impl Error for NonceError {}

/// Why a session does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// There is not one public nonce for each member.
    WrongCount {
        /// How many there are.
        count: usize,
    },
    /// A public nonce comes twice.
    DuplicatePublicNonce {
        /// The place of the second one, from 0.
        index: usize,
    },
    /// The public nonce of a member is not made of two points.
    BadPublicNonce {
        /// The place of the member, from 0.
        index: usize,
        /// Why it is refused.
        error: PublicNonceError,
    },
    /// The public nonces cancel each other: one of the members chose theirs after seeing the others.
    NoncesCancel,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for SessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongCount { count } => {
                write!(formatter, "{count} public nonces, not one for each member")
            }
            Self::DuplicatePublicNonce { index } => {
                write!(
                    formatter,
                    "the public nonce of member {index}, counted from 0, comes twice"
                )
            }
            Self::BadPublicNonce { index, error } => {
                write!(
                    formatter,
                    "the public nonce of member {index}, counted from 0: {error}"
                )
            }
            Self::NoncesCancel => formatter.write_str("the public nonces cancel each other"),
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for SessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BadPublicNonce { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Why no share was made. The nonce is gone all the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareError {
    /// The nonce signed already.
    NonceAlreadyUsed,
    /// The nonce was made with another secret key.
    NonceOfAnotherKey,
    /// The key of the signer is not in the group.
    NotAMember,
    /// The nonce was made for another group, or before a number was added to its key.
    NonceOfAnotherGroup,
    /// The nonce was made for another message.
    NonceOfAnotherMessage,
    /// The session has another public nonce at the place of the signer.
    NonceNotInTheSession,
    /// The share just made is not good, so it is not given out: the processor or the memory failed.
    SelfVerificationFailed,
}

impl Display for ShareError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NonceAlreadyUsed => "the nonce was used already",
            Self::NonceOfAnotherKey => "the nonce was made with another key",
            Self::NotAMember => "the key of the signer is not in the group",
            Self::NonceOfAnotherGroup => "the nonce was made for another group",
            Self::NonceOfAnotherMessage => "the nonce was made for another message",
            Self::NonceNotInTheSession => "the session has another public nonce for this signer",
            Self::SelfVerificationFailed => "the share just made is not good",
        })
    }
}

impl Error for ShareError {}

/// Why a share is refused, or why the shares make no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombineError {
    /// There is not one share for each member.
    WrongCount {
        /// How many there are.
        count: usize,
    },
    /// The group has no member at this place.
    NoSuchMember {
        /// The place asked for, from 0.
        index: usize,
    },
    /// A share is not below the order of the curve.
    ShareNotBelowOrder {
        /// The place of its member, from 0.
        index: usize,
    },
    /// A share is not the one of its member in this session.
    ShareInvalid {
        /// The place of its member, from 0.
        index: usize,
    },
    /// Every share is good and the signature is not, so it is not given out: the processor or the
    /// memory failed.
    SelfVerificationFailed,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for CombineError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongCount { count } => {
                write!(formatter, "{count} shares, not one for each member")
            }
            Self::NoSuchMember { index } => {
                write!(formatter, "the group has no member {index}, counted from 0")
            }
            Self::ShareNotBelowOrder { index } => write!(
                formatter,
                "the share of member {index}, counted from 0, is not below the order of the curve"
            ),
            Self::ShareInvalid { index } => {
                write!(
                    formatter,
                    "the share of member {index}, counted from 0, is not good"
                )
            }
            Self::SelfVerificationFailed => {
                formatter.write_str("the signature just made does not verify")
            }
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for CombineError {}
