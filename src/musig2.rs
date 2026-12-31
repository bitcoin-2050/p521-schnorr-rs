// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

#![doc = include_str!("../docs/musig2.md")]

// Source: libp521, docs/wiki/specs/musig2.md and packed.md, draft 6, which follow BIP 327.
//
//   L   = D(64, "musig/list", C(P_1) || ... || C(P_m))
//   a_i = the scalar of D(66, "musig/weight", L, C(P_i)), but a_2 = 1
//   Q_0 = the sum of a_i P_i;  T = the sum of the numbers added;  Q = Q_0 + T G
//   u, v = two scalars drawn for each member;  U_i = u_i G,  V_i = v_i G
//   U, V = the sums of the U_i and of the V_i
//   b   = the scalar of D(66, "musig/binding", C(U), C(V), C(Q), message)
//   R   = U + b V;  e = the challenge of an ordinary signature of the message by Q
//   s_i = u_i + b v_i + e a_i d_i
//   s   = the sum of the s_i, and e T
//
// The secrets are d_i, u_i, v_i and the bytes they are drawn from. Everything else is public.

mod error;
mod group;
mod nonce;
mod session;

pub use crate::joint::{
    PUBLIC_NONCE_BYTES, PublicNonce, PublicNonceError, SHARE_BYTES, SignatureShare,
};
pub use error::{CombineError, GroupError, NonceError, SessionError, ShareError};
pub use group::{Group, RAW_TWEAK_BYTES, sort_keys};
pub use nonce::{FRESH_BYTES, NoncePurpose, SecretNonce};
pub use session::Session;
