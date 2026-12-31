// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The session: the shares, and the signature they make.

use core::fmt::{self, Debug, Formatter};

use crate::draft::scalar_from_draw;
use crate::encoding::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SignatureParts, encode_point};
use crate::generator_multiply::multiply_generator_secret;
use crate::joint::{PublicNonce, SHARE_BYTES, SignatureShare};
use crate::point::{AffinePoint, JacobianPoint};
use crate::public_sum::PublicSum;
use crate::scalar::Scalar;
use crate::sign::SecretKey;
use crate::transcript::hash_fields;
use crate::verify::challenge;
use crate::whole_key::verify_own_signature;
use crate::wipe::clean_stack;

use super::error::{CombineError, SessionError, ShareError};
use super::group::Group;
use super::nonce::SecretNonce;

const BINDING_TAG: &[u8] = b"musig/binding";

/// The signature of one message by one group, once every public nonce is there.
pub struct Session<'session> {
    group: &'session Group<'session>,
    public_nonces: &'session [PublicNonce],
    message: &'session [u8],
    /// C(U) and C(V), the sums of the nonces.
    pub(crate) nonce_sums: PublicNonce,
    /// b.
    pub(crate) binding: Scalar,
    /// e.
    pub(crate) challenge: Scalar,
    /// C(R).
    pub(crate) nonce_point: [u8; PUBLIC_KEY_BYTES],
}

/// U and V.
struct NonceSums {
    first: AffinePoint,
    second: AffinePoint,
}

impl<'session> Session<'session> {
    /// Starts the signature of a message, with the public nonce of each member, in the order of the keys.
    ///
    /// # Errors
    ///
    /// The refusal names the member whose nonce is bad.
    pub fn start(
        group: &'session Group<'session>,
        public_nonces: &'session [PublicNonce],
        message: &'session [u8],
    ) -> Result<Self, SessionError> {
        if public_nonces.len() != group.members.len() {
            return Err(SessionError::WrongCount {
                count: public_nonces.len(),
            });
        }
        if !group.public_key().is_whole() {
            return Err(SessionError::ComputationFault);
        }
        check_nonces_differ(public_nonces)?;
        let sums = sum_nonces(public_nonces)?;
        let nonce_sums = PublicNonce::from_points(&sums.first, &sums.second);
        let binding = binding_of(&nonce_sums, group, message);
        let mut sum = PublicSum::EMPTY;
        sum.add_point(&sums.first);
        sum.add_product(&binding, &sums.second);
        let nonce_point = sum.finish().to_affine().ok_or(SessionError::NoncesCancel)?;
        let nonce_point = encode_point(&nonce_point);
        Ok(Self {
            group,
            public_nonces,
            message,
            nonce_sums,
            binding,
            challenge: challenge_of(&nonce_point, group, message),
            nonce_point,
        })
    }

    /// Signs a share with a secret key and its nonce. The share is verified before it is given out.
    ///
    /// The nonce is wiped whatever the answer: after a refusal, start again with a new one.
    ///
    /// # Errors
    ///
    /// A nonce that was used, or that was not made by this key for this session.
    pub fn sign_share(
        &self,
        secret_nonce: &mut SecretNonce,
        secret_key: &SecretKey,
    ) -> Result<SignatureShare, ShareError> {
        let mut share = SignatureShare::from_bytes([0; SHARE_BYTES]);
        let verdict = self.make_share(&mut share, secret_nonce, secret_key);
        secret_nonce.wipe();
        clean_stack();
        verdict.map(|()| share)
    }

    /// Checks the share of the member at a place, from 0. It says who made the signature fail.
    ///
    /// # Errors
    ///
    /// The place, a number not below n, or a share that is not the one of this member.
    pub fn verify_share(
        &self,
        member_index: usize,
        share: &SignatureShare,
    ) -> Result<(), CombineError> {
        if member_index >= self.group.members.len() {
            return Err(CombineError::NoSuchMember {
                index: member_index,
            });
        }
        self.read_share(member_index, share).map(|_| ())
    }

    /// Joins the shares, one for each member, in the order of the keys. Each share is checked, and the
    /// signature is verified before it is given out: it is an ordinary signature under
    /// [`Group::public_key`].
    ///
    /// # Errors
    ///
    /// The refusal names the member whose share is bad.
    pub fn combine(
        &self,
        shares: &[SignatureShare],
    ) -> Result<[u8; SIGNATURE_BYTES], CombineError> {
        if shares.len() != self.group.members.len() {
            return Err(CombineError::WrongCount {
                count: shares.len(),
            });
        }
        let mut response = self.challenge.mul(self.group.total_tweak());
        for (index, share) in shares.iter().enumerate() {
            response = response.add(&self.read_share(index, share)?);
        }
        let parts = SignatureParts {
            nonce_point: self.nonce_point,
            response: response.to_bytes(),
        };
        if verify_own_signature(self.group.public_key(), self.message, &parts).is_err() {
            return Err(CombineError::SelfVerificationFailed);
        }
        Ok(parts.join())
    }

    /// Checks everything a share needs before a secret is touched, and finds the place of the signer.
    fn check_signer(
        &self,
        secret_nonce: &SecretNonce,
        secret_key: &SecretKey,
    ) -> Result<usize, ShareError> {
        if secret_nonce.is_used() {
            return Err(ShareError::NonceAlreadyUsed);
        }
        let signer_key = &secret_key.public_key;
        if !secret_nonce.is_of_key(&signer_key.encoding) {
            return Err(ShareError::NonceOfAnotherKey);
        }
        let Some(signer_index) = self.group.place_of(signer_key) else {
            return Err(ShareError::NotAMember);
        };
        if !secret_nonce.fits_group(self.group) {
            return Err(ShareError::NonceOfAnotherGroup);
        }
        if !secret_nonce.fits_message(self.message) {
            return Err(ShareError::NonceOfAnotherMessage);
        }
        if self.public_nonces[signer_index] != secret_nonce.public_nonce() {
            return Err(ShareError::NonceNotInTheSession);
        }
        Ok(signer_index)
    }

    /// Makes a share, and writes it only if it is good.
    #[inline(never)]
    fn make_share(
        &self,
        share: &mut SignatureShare,
        secret_nonce: &SecretNonce,
        secret_key: &SecretKey,
    ) -> Result<(), ShareError> {
        let signer_index = self.check_signer(secret_nonce, secret_key)?;
        let response = self.respond(signer_index, secret_nonce, secret_key);
        if self.check_share(signer_index, &response).is_err() || !self.is_whole() {
            return Err(ShareError::SelfVerificationFailed);
        }
        *share = SignatureShare::from_bytes(response.to_bytes());
        Ok(())
    }

    /// `s_i = u_i + b v_i + e a_i d_i`, in constant time.
    fn respond(
        &self,
        signer_index: usize,
        secret_nonce: &SecretNonce,
        secret_key: &SecretKey,
    ) -> Scalar {
        let key_factor = self.key_factor(signer_index);
        let nonce = secret_nonce
            .first
            .add(&self.binding.mul(&secret_nonce.second));
        nonce.add(&key_factor.mul(&secret_key.secret))
    }

    /// The number of a share before it is verified, for the trial of its time: the verification reads public
    /// values only. It gives the key away with another number made from the same nonce.
    #[cfg(feature = "hazmat")]
    #[must_use]
    pub fn number_not_verified(
        &self,
        signer_index: usize,
        secret_nonce: &SecretNonce,
        secret_key: &SecretKey,
    ) -> Scalar {
        self.respond(signer_index, secret_nonce, secret_key)
    }

    /// `e a_i`: what the key of a member is multiplied by in its share.
    fn key_factor(&self, member_index: usize) -> Scalar {
        self.challenge.mul(&self.group.weight(member_index))
    }

    /// `U_i + b V_i + e a_i P_i`: what a good share multiplies the generator to. Nothing when the nonce
    /// is not made of two points, which the start of the session excludes.
    fn expected_share_point(&self, member_index: usize) -> Option<JacobianPoint> {
        let points = self.public_nonces[member_index].decode().ok()?;
        let mut sum = PublicSum::EMPTY;
        sum.add_point(&points.first);
        sum.add_product(&self.binding, &points.second);
        sum.add_product(
            &self.key_factor(member_index),
            &self.group.members[member_index].point,
        );
        Some(sum.finish())
    }

    /// Checks that `s_i G = U_i + b V_i + e a_i P_i`. The share is multiplied as a secret is: one just made is
    /// not public before this says that it is good.
    fn check_share(&self, member_index: usize, share: &Scalar) -> Result<(), CombineError> {
        let invalid = CombineError::ShareInvalid {
            index: member_index,
        };
        let expected = self.expected_share_point(member_index).ok_or(invalid)?;
        let is_good = if share.is_zero() {
            expected.is_infinity()
        } else {
            let share_point =
                multiply_generator_secret(share).ok_or(CombineError::ComputationFault)?;
            expected.equals_affine(&share_point)
        };
        if is_good { Ok(()) } else { Err(invalid) }
    }

    /// Whether L, b and e are still those of the group, of the nonces and of the message. A share is made of them and
    /// checked with them: that check alone accepts a share that a bit lost in one of them made wrong.
    fn is_whole(&self) -> bool {
        let binding = binding_of(&self.nonce_sums, self.group, self.message);
        let challenge = challenge_of(&self.nonce_point, self.group, self.message);
        self.group.is_whole()
            && binding.to_bytes() == self.binding.to_bytes()
            && challenge.to_bytes() == self.challenge.to_bytes()
    }

    /// Reads and checks the share of a member.
    fn read_share(
        &self,
        member_index: usize,
        share: &SignatureShare,
    ) -> Result<Scalar, CombineError> {
        let Some(scalar) = Scalar::from_bytes(&share.to_bytes()) else {
            return Err(CombineError::ShareNotBelowOrder {
                index: member_index,
            });
        };
        self.check_share(member_index, &scalar)?;
        Ok(scalar)
    }
}

impl Debug for Session<'_> {
    /// The joint key and the point of the signature.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("public_key", self.group.public_key())
            .field("nonce_point", &self.nonce_point)
            .finish_non_exhaustive()
    }
}

/// Looks for a public nonce that comes twice.
fn check_nonces_differ(public_nonces: &[PublicNonce]) -> Result<(), SessionError> {
    for (index, public_nonce) in public_nonces.iter().enumerate() {
        if public_nonces[..index].contains(public_nonce) {
            return Err(SessionError::DuplicatePublicNonce { index });
        }
    }
    Ok(())
}

fn sum_nonces(public_nonces: &[PublicNonce]) -> Result<NonceSums, SessionError> {
    let mut first = JacobianPoint::INFINITY;
    let mut second = JacobianPoint::INFINITY;
    for (index, public_nonce) in public_nonces.iter().enumerate() {
        let points = public_nonce
            .decode()
            .map_err(|error| SessionError::BadPublicNonce { index, error })?;
        first = first.add_checked(&points.first.to_jacobian());
        second = second.add_checked(&points.second.to_jacobian());
    }
    Ok(NonceSums {
        first: first.to_affine().ok_or(SessionError::NoncesCancel)?,
        second: second.to_affine().ok_or(SessionError::NoncesCancel)?,
    })
}

/// b, from the sums of the nonces, the joint key and the message.
fn binding_of(nonce_sums: &PublicNonce, group: &Group<'_>, message: &[u8]) -> Scalar {
    let sums = nonce_sums.to_bytes();
    let (first, second) = sums.split_at(PUBLIC_KEY_BYTES);
    let joint_key = &group.public_key().encoding;
    let mut draw = hash_fields(BINDING_TAG, &[first, second, joint_key, message]);
    scalar_from_draw(&mut draw)
}

/// e, from the bytes of R, the joint key and the message.
fn challenge_of(nonce_point: &[u8; PUBLIC_KEY_BYTES], group: &Group<'_>, message: &[u8]) -> Scalar {
    let challenge_bytes = challenge(nonce_point, &group.public_key().encoding, message);
    Scalar::from_bytes_reduced(&challenge_bytes)
}
