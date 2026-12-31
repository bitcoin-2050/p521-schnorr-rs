// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

#![doc = include_str!("../docs/frost.md")]

// RFC 9591 with a suite of ours, FROST(P-521, SHAKE256), written after its section 6.6 and described in
// docs/frost.md. D is the hash of transcript.rs under the profile "bitcoin2050/p521-frost/v1":
//
//   H1(m) = the scalar of D(66, "rho", m)         H3(m) = the scalar of D(66, "nonce", m)
//   H4(m) = D(64, "msg", m)                       H5(m) = D(64, "com", m)
//   H2    = the challenge of an ordinary signature, so that PublicKey::verify checks the result
//
//   f(x)  = a_0 + a_1 x + ... + a_(t-1) x^(t-1): the key of the group is a_0, the share of a member f(i)
//   C_j   = a_j G: the commitment;  Y_i = the sum of i^j C_j = f(i) G
//   d, e  = H3(32 random bytes || S(f(i))), twice;  D_i = d_i G,  E_i = e_i G
//   rho_i = H1(C(Q) || H4(message) || H5(list) || S(i)),  list = S(i) || C(D_i) || C(E_i) for each signer
//   R     = the sum of D_i + rho_i E_i;  c = the challenge
//   z_i   = d_i + rho_i e_i + c l_i f(i),  l_i the factor of interpolation.rs
//   z     = the sum of the z_i
//
// A key created together: each member j deals its own polynomial f_j, with the commitment C_jk = a_jk G.
//
//   M_j   = D(64, "possession", terms || U16(j) || C(C_j0) || ... || C(C_j(t-1)))
//   proof = the ordinary signature of M_j by a_j0;  terms = context || U16(t) || U16(n)
//   C_k   = the sum of C_jk: the commitment of the group;  f(i) = the sum of f_j(i)
//   transcript = D(64, "transcript", terms || C(C_10) || ... || proof of 1 || C(C_20) || ... || proof of n)

mod creation;
mod error;
mod group;
mod interpolation;
mod nonce;
mod session;

pub use crate::joint::{
    PUBLIC_NONCE_BYTES, PublicNonce, PublicNonceError, SHARE_BYTES, SignatureShare,
};
pub use creation::{
    CONTEXT_BYTES, Contribution, Creation, CreationTerms, POSSESSION_PROOF_BYTES, TRANSCRIPT_BYTES,
};
pub use error::{
    AcceptError, CombineError, CreationError, DealError, FinishError, NonceError, PossessionError,
    SessionError, ShareError, TermsError, ThresholdError,
};
pub use group::{
    GROUP_HASH_BYTES, Group, KeyShare, LARGEST_THRESHOLD, SECRET_SHARE_BYTES, SMALLEST_THRESHOLD,
    deal_share,
};
pub use nonce::{FRESH_BYTES, SecretNonce};
pub use session::{Session, Signer};

/// The name of our suite, in every hash it makes.
const PROFILE_ID: &[u8] = b"bitcoin2050/p521-frost/v1";
