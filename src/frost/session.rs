// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The session: the shares, and the signature they make (RFC 9591, sections 4.4 to 5.3).

use core::fmt::{self, Debug, Formatter};
use core::num::NonZeroU16;

use crate::draft::scalar_from_draw;
use crate::encoding::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SignatureParts, encode_point};
use crate::generator_multiply::multiply_generator_secret;
use crate::joint::{
    PUBLIC_NONCE_BYTES, PublicNonce, PublicNonceError, SHARE_BYTES, SignatureShare,
};
use crate::public_sum::PublicSum;
use crate::scalar::{SCALAR_BYTES, Scalar};
use crate::sign::SecretKey;
use crate::transcript::{absorb_length, hash_fields_of_profile, start_hash};
use crate::verify::challenge;
use crate::whole_key::verify_own_signature;
use crate::wipe::clean_stack;

use super::PROFILE_ID;
use super::error::{CombineError, SessionError, ShareError};
use super::group::{Group, KeyShare};
use super::interpolation::{interpolation_factor, scalar_of};
use super::nonce::SecretNonce;

const BINDING_TAG: &[u8] = b"rho";
const MESSAGE_TAG: &[u8] = b"msg";
const LIST_TAG: &[u8] = b"com";
/// Bytes of H4 and of H5.
const SESSION_HASH_BYTES: usize = 64;
/// What the list of the signers holds for each one: S(i), `C(D_i)` and `C(E_i)`.
const LIST_ENTRY_BYTES: usize = SCALAR_BYTES + PUBLIC_NONCE_BYTES;
/// The input of H1: C(Q), the hash of the message, the hash of the list and S(i).
const BINDING_INPUT_BYTES: usize = PUBLIC_KEY_BYTES + 2 * SESSION_HASH_BYTES + SCALAR_BYTES;

/// One of those who sign: its identifier, and its public nonce as it was received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The identifier of the member.
    pub identifier: NonZeroU16,
    /// Its public nonce.
    pub public_nonce: PublicNonce,
}

/// The signature of one message by some of the members, once every public nonce is there.
pub struct Session<'session> {
    group: &'session Group<'session>,
    signers: &'session [Signer],
    message: &'session [u8],
    /// H4 of the message.
    pub(crate) message_hash: [u8; SESSION_HASH_BYTES],
    /// H5 of the list of the signers.
    pub(crate) signers_hash: [u8; SESSION_HASH_BYTES],
    /// c.
    pub(crate) challenge: Scalar,
    /// C(R).
    pub(crate) nonce_point: [u8; PUBLIC_KEY_BYTES],
}

impl<'session> Session<'session> {
    /// Starts the signature of a message by at least [`Group::threshold`] members, in the order of their
    /// identifiers.
    ///
    /// # Errors
    ///
    /// The refusal names the place of the signer whose identifier or nonce is bad.
    pub fn start(
        group: &'session Group<'session>,
        signers: &'session [Signer],
        message: &'session [u8],
    ) -> Result<Self, SessionError> {
        if signers.len() < group.threshold() {
            return Err(SessionError::NotEnoughSigners {
                count: signers.len(),
            });
        }
        if !group.public_key().is_whole() {
            return Err(SessionError::ComputationFault);
        }
        check_order(signers)?;
        let mut session = Self {
            group,
            signers,
            message,
            message_hash: hash_message(message),
            signers_hash: hash_signers(signers),
            challenge: Scalar::ZERO,
            nonce_point: [0; PUBLIC_KEY_BYTES],
        };
        let mut sum = PublicSum::EMPTY;
        for index in 0..signers.len() {
            session
                .add_nonce(&mut sum, index)
                .map_err(|error| SessionError::BadPublicNonce { index, error })?;
        }
        let nonce_point = sum.finish().to_affine().ok_or(SessionError::NoncesCancel)?;
        session.nonce_point = encode_point(&nonce_point);
        session.challenge = session.challenge_of_what_is_kept();
        Ok(session)
    }

    /// Signs a share. Read the message before: a member signs for all. The share is verified before it is
    /// given out.
    ///
    /// The nonce is wiped whatever the answer: after a refusal, start again with a new one.
    ///
    /// # Errors
    ///
    /// A nonce that was used, or that was not made by this share for this session.
    pub fn sign_share(
        &self,
        secret_nonce: &mut SecretNonce,
        key_share: &KeyShare,
    ) -> Result<SignatureShare, ShareError> {
        let mut share = SignatureShare::from_bytes([0; SHARE_BYTES]);
        let verdict = self.make_share(&mut share, secret_nonce, key_share);
        secret_nonce.wipe();
        clean_stack();
        verdict.map(|()| share)
    }

    /// Checks the share of the signer at a place in the list, from 0.
    ///
    /// # Errors
    ///
    /// The place, a number not below n, or a share that is not the one of this signer.
    pub fn verify_share(
        &self,
        signer_index: usize,
        share: &SignatureShare,
    ) -> Result<(), CombineError> {
        let index = signer_index;
        if index >= self.signers.len() {
            return Err(CombineError::NoSuchSigner { index });
        }
        let Some(scalar) = Scalar::from_bytes(&share.to_bytes()) else {
            return Err(CombineError::ShareNotBelowOrder { index });
        };
        self.check_share(index, &scalar)
    }

    /// Joins the shares, one for each signer, in the order of the list. The signature is verified before it
    /// is given out: it is an ordinary signature under [`Group::public_key`]. When it is not good, each
    /// share is checked.
    ///
    /// # Errors
    ///
    /// The refusal names the place of the first bad share.
    pub fn combine(
        &self,
        shares: &[SignatureShare],
    ) -> Result<[u8; SIGNATURE_BYTES], CombineError> {
        if shares.len() != self.signers.len() {
            return Err(CombineError::WrongCount {
                count: shares.len(),
            });
        }
        let mut response = Scalar::ZERO;
        for (index, share) in shares.iter().enumerate() {
            let Some(scalar) = Scalar::from_bytes(&share.to_bytes()) else {
                return Err(CombineError::ShareNotBelowOrder { index });
            };
            response = response.add(&scalar);
        }
        let parts = SignatureParts {
            nonce_point: self.nonce_point,
            response: response.to_bytes(),
        };
        if verify_own_signature(self.group.public_key(), self.message, &parts).is_ok() {
            return Ok(parts.join());
        }
        for (index, share) in shares.iter().enumerate() {
            self.verify_share(index, share)?;
        }
        Err(CombineError::SelfVerificationFailed)
    }

    /// c, from the bytes of R, the key of the group and the message.
    fn challenge_of_what_is_kept(&self) -> Scalar {
        let group_key = &self.group.public_key().encoding;
        let challenge_bytes = challenge(&self.nonce_point, group_key, self.message);
        Scalar::from_bytes_reduced(&challenge_bytes)
    }

    /// Whether the hashes and c are still those of the key, of the list and of the message. A share is made of them and
    /// checked with them: that check alone accepts a share that a bit lost in one of them made wrong.
    fn is_whole(&self) -> bool {
        self.group.public_key().is_whole()
            && hash_message(self.message) == self.message_hash
            && hash_signers(self.signers) == self.signers_hash
            && self.challenge_of_what_is_kept().to_bytes() == self.challenge.to_bytes()
    }

    /// Adds `D_i + rho_i E_i` to a sum.
    fn add_nonce(&self, sum: &mut PublicSum, signer_index: usize) -> Result<(), PublicNonceError> {
        let points = self.signers[signer_index].public_nonce.decode()?;
        sum.add_point(&points.first);
        sum.add_product(&self.binding_factor(signer_index), &points.second);
        Ok(())
    }

    /// `rho_i`: H1 of one string, as the RFC writes it.
    fn binding_factor(&self, signer_index: usize) -> Scalar {
        let identifier = scalar_of(self.signers[signer_index].identifier).to_bytes();
        let mut hashed = [0; BINDING_INPUT_BYTES];
        let (group_key, rest) = hashed.split_at_mut(PUBLIC_KEY_BYTES);
        let (message_hash, rest) = rest.split_at_mut(SESSION_HASH_BYTES);
        let (signers_hash, own_identifier) = rest.split_at_mut(SESSION_HASH_BYTES);
        group_key.copy_from_slice(&self.group.public_key().encoding);
        message_hash.copy_from_slice(&self.message_hash);
        signers_hash.copy_from_slice(&self.signers_hash);
        own_identifier.copy_from_slice(&identifier);
        let mut draw = hash_fields_of_profile(PROFILE_ID, BINDING_TAG, &[&hashed]);
        scalar_from_draw(&mut draw)
    }

    /// `c l_i`: what the share of a member is multiplied by.
    fn key_factor(&self, signer_index: usize) -> Scalar {
        let identifiers = self.signers.iter().map(|signer| signer.identifier);
        let own = self.signers[signer_index].identifier;
        self.challenge.mul(&interpolation_factor(identifiers, own))
    }

    /// Checks that `z_i G = D_i + rho_i E_i + c l_i Y_i`. The share is multiplied as a secret is: one just made is
    /// not public before this says that it is good.
    fn check_share(&self, signer_index: usize, share: &Scalar) -> Result<(), CombineError> {
        let invalid = CombineError::ShareInvalid {
            index: signer_index,
        };
        let mut sum = PublicSum::EMPTY;
        self.add_nonce(&mut sum, signer_index)
            .map_err(|_| invalid)?;
        let identifier = self.signers[signer_index].identifier;
        let key_factor = self.key_factor(signer_index);
        self.group
            .add_public_share(&mut sum, identifier, &key_factor);
        let expected = sum.finish();
        let is_good = if share.is_zero() {
            expected.is_infinity()
        } else {
            let share_point =
                multiply_generator_secret(share).ok_or(CombineError::ComputationFault)?;
            expected.equals_affine(&share_point)
        };
        if is_good { Ok(()) } else { Err(invalid) }
    }

    /// Checks everything a share needs before a secret is touched, and finds the place of the signer.
    fn check_signer(
        &self,
        secret_nonce: &SecretNonce,
        key_share: &KeyShare,
    ) -> Result<usize, ShareError> {
        if secret_nonce.is_used() {
            return Err(ShareError::NonceAlreadyUsed);
        }
        if !secret_nonce.is_of_share(key_share) {
            return Err(ShareError::NonceOfAnotherShare);
        }
        if key_share.group_hash != self.group.hash() {
            return Err(ShareError::ShareOfAnotherGroup);
        }
        let place = self
            .signers
            .iter()
            .position(|signer| signer.identifier == key_share.identifier);
        let signer_index = place.ok_or(ShareError::NotASigner)?;
        if self.signers[signer_index].public_nonce != secret_nonce.public_nonce() {
            return Err(ShareError::NonceNotInTheSession);
        }
        Ok(signer_index)
    }

    /// `z_i = d_i + rho_i e_i + c l_i f(i)`, in constant time.
    fn respond(
        &self,
        signer_index: usize,
        secret_nonce: &SecretNonce,
        secret_share: &SecretKey,
    ) -> Scalar {
        let binding_factor = self.binding_factor(signer_index);
        let key_factor = self.key_factor(signer_index);
        let nonce = secret_nonce
            .hiding
            .add(&binding_factor.mul(&secret_nonce.binding));
        nonce.add(&key_factor.mul(&secret_share.secret))
    }

    /// The number of a share before it is verified, for the trial of its time: the verification reads public
    /// values only. It gives the key away with another number made from the same nonce.
    #[cfg(feature = "hazmat")]
    #[must_use]
    pub fn number_not_verified(
        &self,
        signer_index: usize,
        secret_nonce: &SecretNonce,
        secret_share: &SecretKey,
    ) -> Scalar {
        self.respond(signer_index, secret_nonce, secret_share)
    }

    /// Makes a share, and writes it only if it is good.
    #[inline(never)]
    fn make_share(
        &self,
        share: &mut SignatureShare,
        secret_nonce: &SecretNonce,
        key_share: &KeyShare,
    ) -> Result<(), ShareError> {
        let signer_index = self.check_signer(secret_nonce, key_share)?;
        let response = self.respond(signer_index, secret_nonce, &key_share.secret_share);
        if self.check_share(signer_index, &response).is_err() || !self.is_whole() {
            return Err(ShareError::SelfVerificationFailed);
        }
        *share = SignatureShare::from_bytes(response.to_bytes());
        Ok(())
    }
}

impl Debug for Session<'_> {
    /// The key of the group and the point of the signature.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("public_key", self.group.public_key())
            .field("nonce_point", &self.nonce_point)
            .finish_non_exhaustive()
    }
}

/// The identifiers go up: none comes twice, and everybody hashes the same list.
fn check_order(signers: &[Signer]) -> Result<(), SessionError> {
    for (index, pair) in signers.windows(2).enumerate() {
        if pair[1].identifier <= pair[0].identifier {
            return Err(SessionError::OutOfOrder { index: index + 1 });
        }
    }
    Ok(())
}

/// H4 of the message.
fn hash_message(message: &[u8]) -> [u8; SESSION_HASH_BYTES] {
    hash_fields_of_profile(PROFILE_ID, MESSAGE_TAG, &[message])
}

/// H5 of the list: S(i), `C(D_i)` and `C(E_i)` for each signer, one string.
fn hash_signers(signers: &[Signer]) -> [u8; SESSION_HASH_BYTES] {
    let mut sponge = start_hash(PROFILE_ID, LIST_TAG, SESSION_HASH_BYTES);
    absorb_length(&mut sponge, signers.len() * LIST_ENTRY_BYTES);
    for signer in signers {
        sponge.absorb(&scalar_of(signer.identifier).to_bytes());
        sponge.absorb(&signer.public_nonce.to_bytes());
    }
    let mut hash = [0; SESSION_HASH_BYTES];
    sponge.squeeze(&mut hash);
    hash
}
