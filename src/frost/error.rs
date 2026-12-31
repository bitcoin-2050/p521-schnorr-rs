// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Why a shared key, a nonce, a session or a share is refused.

use core::error::Error;
use core::fmt::{self, Display, Formatter};

use crate::error::{SignError, VerificationError};
use crate::joint::PublicNonceError;
use crate::no_key::COMPUTATION_FAULT_TEXT;

/// A threshold that is not from 2 to 65535.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThresholdError {
    /// The threshold asked for.
    pub threshold: usize,
}

impl Display for ThresholdError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a threshold is from 2 to 65535, not {}",
            self.threshold
        )
    }
}

impl Error for ThresholdError {}

/// Why the dealer has no share for a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DealError {
    /// The number of keys of the dealer is not a threshold.
    Threshold(ThresholdError),
    /// The share of this member is zero. With random keys, the probability is about `2^-521`.
    ShareIsZero,
    /// A key of the dealer is no longer the one that was read: the processor or the memory failed. Its member would refuse
    /// the share, and blame the dealer.
    ComputationFault,
}

impl Display for DealError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Threshold(error) => Display::fmt(error, formatter),
            Self::ShareIsZero => formatter.write_str("the share of this member is zero"),
            Self::ComputationFault => formatter.write_str(COMPUTATION_FAULT_TEXT),
        }
    }
}

impl Error for DealError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Threshold(error) => Some(error),
            Self::ShareIsZero | Self::ComputationFault => None,
        }
    }
}

/// Why a member must not use the share it received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcceptError {
    /// It is not below the order of the curve.
    NotBelowOrder,
    /// It is not the one the commitment gives to this member: the dealer made a mistake, or cheats.
    DoesNotMatch,
    /// The commitment gives this member a share of zero.
    ShareIsZero,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for AcceptError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotBelowOrder => "the secret share is not below the order of the curve",
            Self::DoesNotMatch => "the secret share does not match the commitment",
            Self::ComputationFault => COMPUTATION_FAULT_TEXT,
            Self::ShareIsZero => "the commitment gives this member a share of zero",
        })
    }
}

impl Error for AcceptError {}

/// Why no nonce was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceError {
    /// The bytes given as random cannot be: a half of them is zero, or both halves are the same.
    FreshBytesAreBad,
    /// The nonce came out as zero. The probability is about `2^-520`.
    NonceIsZero,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for NonceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::FreshBytesAreBad => "the bytes given as random are not",
            Self::NonceIsZero => "the nonce came out as zero",
            Self::ComputationFault => COMPUTATION_FAULT_TEXT,
        })
    }
}

impl Error for NonceError {}

/// Why a session does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// There are fewer signers than the threshold.
    NotEnoughSigners {
        /// How many there are.
        count: usize,
    },
    /// An identifier is not above the one before it.
    OutOfOrder {
        /// The place of the signer, from 0.
        index: usize,
    },
    /// The public nonce of a signer is not made of two points.
    BadPublicNonce {
        /// The place of the signer, from 0.
        index: usize,
        /// Why it is refused.
        error: PublicNonceError,
    },
    /// The public nonces cancel each other. The probability is about `2^-521`.
    NoncesCancel,
    /// A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
    /// processor or the memory failed. Nothing is given out.
    ComputationFault,
}

impl Display for SessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnoughSigners { count } => {
                write!(formatter, "too few signers for the threshold: {count}")
            }
            Self::OutOfOrder { index } => write!(
                formatter,
                "the identifier of signer {index}, counted from 0, is not above the one before"
            ),
            Self::BadPublicNonce { index, error } => {
                write!(
                    formatter,
                    "the public nonce of signer {index}, counted from 0: {error}"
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
    /// The nonce was made with another share.
    NonceOfAnotherShare,
    /// The share belongs to another group than the session.
    ShareOfAnotherGroup,
    /// The member is not in the list of the signers.
    NotASigner,
    /// The session has another public nonce for this signer.
    NonceNotInTheSession,
    /// The share just made is not good, so it is not given out: the processor or the memory failed.
    SelfVerificationFailed,
}

impl Display for ShareError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NonceAlreadyUsed => "the nonce was used already",
            Self::NonceOfAnotherShare => "the nonce was made with another share",
            Self::ShareOfAnotherGroup => "the share belongs to another group",
            Self::NotASigner => "the member is not in the list of the signers",
            Self::NonceNotInTheSession => "the session has another public nonce for this signer",
            Self::SelfVerificationFailed => "the share just made is not good",
        })
    }
}

impl Error for ShareError {}

/// Why a share is refused, or why the shares make no signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombineError {
    /// There is not one share for each signer.
    WrongCount {
        /// How many there are.
        count: usize,
    },
    /// The list has no signer at this place.
    NoSuchSigner {
        /// The place asked for, from 0.
        index: usize,
    },
    /// A share is not below the order of the curve.
    ShareNotBelowOrder {
        /// The place of its signer, from 0.
        index: usize,
    },
    /// A share is not the one of its signer in this session.
    ShareInvalid {
        /// The place of its signer, from 0.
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
                write!(formatter, "{count} shares, not one for each signer")
            }
            Self::NoSuchSigner { index } => {
                write!(formatter, "the list has no signer {index}, counted from 0")
            }
            Self::ShareNotBelowOrder { index } => write!(
                formatter,
                "the share of signer {index}, counted from 0, is not below the order of the curve"
            ),
            Self::ShareInvalid { index } => {
                write!(
                    formatter,
                    "the share of signer {index}, counted from 0, is not good"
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

/// Why the terms of a creation are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermsError {
    /// The threshold is not from 2 to 65535.
    Threshold(ThresholdError),
    /// There are fewer members than the threshold, or more than 65535.
    MemberCount {
        /// How many the terms say.
        count: usize,
    },
}

impl Display for TermsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Threshold(error) => Display::fmt(error, formatter),
            Self::MemberCount { count } => write!(
                formatter,
                "{count} members, fewer than the threshold or more than 65535"
            ),
        }
    }
}

impl Error for TermsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Threshold(error) => Some(error),
            Self::MemberCount { .. } => None,
        }
    }
}

/// Why a member has no proof that it has its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PossessionError {
    /// The terms are refused.
    Terms(TermsError),
    /// The identifier is above the number of members.
    NoSuchMember,
    /// There are not as many keys as the threshold.
    WrongKeyCount {
        /// How many there are.
        count: usize,
    },
    /// The signature was not made.
    Sign(SignError),
}

impl Display for PossessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Terms(error) => Display::fmt(error, formatter),
            Self::NoSuchMember => formatter.write_str("the creation has no such member"),
            Self::WrongKeyCount { count } => {
                write!(formatter, "{count} keys, not as many as the threshold")
            }
            Self::Sign(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for PossessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Terms(error) => Some(error),
            Self::Sign(error) => Some(error),
            Self::NoSuchMember | Self::WrongKeyCount { .. } => None,
        }
    }
}

/// The identifier of the member at `index` of a creation: they are the numbers 1, 2, 3 and so on, in order. An error says
/// it, and not the place, which starts at 0: whoever reads it would accuse another member.
fn identifier_at(index: usize) -> usize {
    index.saturating_add(1)
}

/// Why the contributions of the members make no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreationError {
    /// The terms are refused.
    Terms(TermsError),
    /// There is not one contribution for each member.
    WrongCount {
        /// How many there are.
        count: usize,
    },
    /// The room for the commitment of the group is not as long as the threshold.
    WrongGroupCommitmentLength {
        /// Its length.
        length: usize,
    },
    /// The commitment of a member is not as long as the threshold.
    WrongCommitmentLength {
        /// The place of the member, from 0: its identifier is one more.
        index: usize,
    },
    /// A member does not show that it has its key.
    PossessionNotProved {
        /// The place of the member, from 0: its identifier is one more.
        index: usize,
        /// Why its proof is refused.
        error: VerificationError,
    },
    /// The contributions cancel each other.
    ContributionsCancel {
        /// The place in the commitment of the group, from 0.
        index: usize,
    },
}

impl Display for CreationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Terms(error) => Display::fmt(error, formatter),
            Self::WrongCount { count } => {
                write!(formatter, "{count} contributions, not one for each member")
            }
            Self::WrongGroupCommitmentLength { length } => write!(
                formatter,
                "room for {length} points of the group, not as many as the threshold"
            ),
            Self::WrongCommitmentLength { index } => write!(
                formatter,
                "the commitment of member {} is not as long as the threshold",
                identifier_at(*index)
            ),
            Self::PossessionNotProved { index, error } => {
                write!(
                    formatter,
                    "the proof of member {}: {error}",
                    identifier_at(*index)
                )
            }
            Self::ContributionsCancel { index } => {
                write!(
                    formatter,
                    "the points {index} of the members cancel each other"
                )
            }
        }
    }
}

impl Error for CreationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Terms(error) => Some(error),
            Self::PossessionNotProved { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Why a member has no share of the key that was created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinishError {
    /// The identifier is above the number of members.
    NoSuchMember,
    /// There is not one share, or not one transcript, for each member.
    WrongCount {
        /// How many there are.
        count: usize,
    },
    /// A member did not see the same contributions.
    TranscriptsDiffer {
        /// The place of the member, from 0: its identifier is one more.
        index: usize,
    },
    /// The share that a member dealt is not the one its contribution gives.
    DealtShareDoesNotMatch {
        /// The place of the member, from 0: its identifier is one more.
        index: usize,
    },
    /// The sum of the shares is refused, or the computation that checked one of them failed.
    Share(AcceptError),
}

impl Display for FinishError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchMember => formatter.write_str("the creation has no such member"),
            Self::WrongCount { count } => write!(
                formatter,
                "{count} shares or transcripts, not one for each member"
            ),
            Self::TranscriptsDiffer { index } => {
                write!(
                    formatter,
                    "member {} did not see the same contributions",
                    identifier_at(*index)
                )
            }
            Self::DealtShareDoesNotMatch { index } => write!(
                formatter,
                "the share that member {} dealt does not match its contribution",
                identifier_at(*index)
            ),
            Self::Share(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for FinishError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Share(error) => Some(error),
            _ => None,
        }
    }
}
