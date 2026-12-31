// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of the joint signatures. Several numbers, nonces or shares are one field, one after the
//! other; the keys of the group come last, one field each. A mode says what a nonce is drawn for:
//! `message`, `group` or `key` (nothing but the key of the signer). A secret nonce never leaves the oracle,
//! so a request says how to draw it again.
//!
//! ```text
//! p521-musig-sort <key>...                                              ok <key>...
//! p521-musig-group <tweaks> <key>...                                    ok <joint key>
//! p521-musig-nonce <mode> <secret> <fresh> <tweaks> <message> <key>...  ok <public nonce>
//! p521-musig-share <mode> <secret> <fresh> <tweaks> <message>
//!     <signing secret> <session tweaks> <session message> <public nonces> <key>...   ok <share>
//! p521-musig-verify-share <tweaks> <message> <public nonces> <place> <share> <key>...   ok
//! p521-musig-combine <tweaks> <message> <public nonces> <shares> <key>...   ok <signature>
//! ```

use bitcoin2050_p521_schnorr::PublicKey;
use bitcoin2050_p521_schnorr::musig2::{
    CombineError, Group, GroupError, NonceError, NoncePurpose, PublicNonce, PublicNonceError,
    SecretNonce, Session, SessionError, ShareError, SignatureShare, sort_keys,
};

use crate::{
    Answer, Refusal, array, bad_request, bytes, hex, read_list, read_public_key, read_secret_key,
};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-musig-sort", keys) => {
            let mut keys = read_keys(keys)?;
            sort_keys(&mut keys);
            let encodings: Vec<String> = keys.iter().map(|key| hex(&key.to_bytes())).collect();
            Ok(encodings.join(" "))
        }
        ("p521-musig-group", [tweaks, keys @ ..]) => {
            let keys = read_keys(keys)?;
            Ok(hex(&read_group(&keys, tweaks)?.public_key().to_bytes()))
        }
        ("p521-musig-nonce", operands) => {
            let (nonce, keys) = NonceFields::split(operands)?;
            Ok(hex(&nonce
                .draw(&read_keys(keys)?)?
                .public_nonce()
                .to_bytes()))
        }
        ("p521-musig-share", operands) => {
            let (nonce, rest) = NonceFields::split(operands)?;
            let [signer, session @ ..] = rest else {
                return Err(bad_request("argument-count"));
            };
            let (session, keys) = SessionFields::split(session, 0)?;
            session.run(keys, |session, keys| {
                sign_share(session, &nonce, signer, keys)
            })
        }
        ("p521-musig-verify-share", operands) => {
            let (session, keys) = SessionFields::split(operands, 2)?;
            let [place, share] = session.others else {
                return Err(bad_request("argument-count"));
            };
            session.run(keys, |session, _| {
                let place = place.parse().map_err(|_| bad_request("decimal-field"))?;
                let share = SignatureShare::from_bytes(array(share)?);
                let verdict = session.verify_share(place, &share);
                verdict.map(|()| String::new()).map_err(combine_refusal)
            })
        }
        ("p521-musig-combine", operands) => {
            let (session, keys) = SessionFields::split(operands, 1)?;
            let [shares] = session.others else {
                return Err(bad_request("argument-count"));
            };
            session.run(keys, |session, _| {
                let shares: Vec<SignatureShare> = read_list(shares)?
                    .into_iter()
                    .map(SignatureShare::from_bytes)
                    .collect();
                Ok(hex(&session.combine(&shares).map_err(combine_refusal)?))
            })
        }
        _ => Err(bad_request("unknown-command")),
    }
}

fn sign_share(
    session: &Session<'_>,
    nonce: &NonceFields<'_>,
    signer: &str,
    keys: &[PublicKey],
) -> Answer {
    let mut secret_nonce = nonce.draw(keys)?;
    let share = session
        .sign_share(&mut secret_nonce, &read_secret_key(signer)?)
        .map_err(share_refusal)?;
    Ok(hex(&share.to_bytes()))
}

/// The five fields that say how to draw a nonce again.
struct NonceFields<'line> {
    mode: &'line str,
    secret: &'line str,
    fresh: &'line str,
    tweaks: &'line str,
    message: &'line str,
}

impl<'line> NonceFields<'line> {
    /// The nonce, and the fields after it.
    fn split<'fields>(
        operands: &'fields [&'line str],
    ) -> Result<(Self, &'fields [&'line str]), Refusal> {
        let [mode, secret, fresh, tweaks, message, rest @ ..] = operands else {
            return Err(bad_request("argument-count"));
        };
        let nonce = Self {
            mode,
            secret,
            fresh,
            tweaks,
            message,
        };
        Ok((nonce, rest))
    }

    fn draw(&self, keys: &[PublicKey]) -> Result<SecretNonce, Refusal> {
        let secret_key = read_secret_key(self.secret)?;
        let mut fresh = array(self.fresh)?;
        let message = bytes(self.message)?;
        if self.mode == "key" {
            return SecretNonce::generate(&secret_key, NoncePurpose::AnyGroup, &mut fresh)
                .map_err(nonce_refusal);
        }
        let group = read_group(keys, self.tweaks)?;
        let purpose = if self.mode == "group" {
            NoncePurpose::Group(&group)
        } else {
            NoncePurpose::Message {
                group: &group,
                message: &message,
            }
        };
        SecretNonce::generate(&secret_key, purpose, &mut fresh).map_err(nonce_refusal)
    }
}

/// The three fields of a session, and those that come before its keys.
struct SessionFields<'line, 'fields> {
    tweaks: &'line str,
    message: &'line str,
    public_nonces: &'line str,
    others: &'fields [&'line str],
}

impl<'line, 'fields> SessionFields<'line, 'fields> {
    /// The session with its other fields, and the keys.
    fn split(
        operands: &'fields [&'line str],
        other_count: usize,
    ) -> Result<(Self, &'fields [&'line str]), Refusal> {
        let [tweaks, message, public_nonces, rest @ ..] = operands else {
            return Err(bad_request("argument-count"));
        };
        let Some((others, keys)) = rest.split_at_checked(other_count) else {
            return Err(bad_request("argument-count"));
        };
        let session = Self {
            tweaks,
            message,
            public_nonces,
            others,
        };
        Ok((session, keys))
    }

    /// Starts the session and does something with it and its keys.
    fn run(
        &self,
        keys: &[&str],
        work: impl FnOnce(&Session<'_>, &[PublicKey]) -> Answer,
    ) -> Answer {
        let keys = read_keys(keys)?;
        let group = read_group(&keys, self.tweaks)?;
        let message = bytes(self.message)?;
        let public_nonces: Vec<PublicNonce> = read_list(self.public_nonces)?
            .into_iter()
            .map(PublicNonce::from_bytes)
            .collect();
        let session = Session::start(&group, &public_nonces, &message).map_err(session_refusal)?;
        work(&session, &keys)
    }
}

fn read_keys(fields: &[&str]) -> Result<Vec<PublicKey>, Refusal> {
    fields.iter().map(|field| read_public_key(field)).collect()
}

fn read_group<'keys>(keys: &'keys [PublicKey], tweaks: &str) -> Result<Group<'keys>, Refusal> {
    let mut group = Group::from_keys(keys).map_err(group_refusal)?;
    for tweak in read_list(tweaks)? {
        group = group.add_raw_tweak(&tweak).map_err(group_refusal)?;
    }
    Ok(group)
}

fn group_refusal(error: GroupError) -> Refusal {
    Refusal(match error {
        GroupError::TooFewMembers => "musig-too-few-members".to_owned(),
        GroupError::DuplicateKey { index } => format!("musig-duplicate-key index={index}"),
        GroupError::KeysCancel => "musig-keys-cancel".to_owned(),
        GroupError::TweakNotBelowOrder => "tweak-not-below-order".to_owned(),
        GroupError::TweakCancelsTheKey => "tweak-cancels-the-key".to_owned(),
        GroupError::ComputationFault => "computation-fault".to_owned(),
    })
}

fn nonce_refusal(error: NonceError) -> Refusal {
    Refusal(
        match error {
            NonceError::FreshBytesAreZero => "musig-fresh-bytes-are-zero",
            NonceError::NotAMember => "musig-not-a-member",
            NonceError::NonceIsZero => "sign-nonce-is-zero",
            NonceError::ComputationFault => "computation-fault",
        }
        .to_owned(),
    )
}

fn session_refusal(error: SessionError) -> Refusal {
    Refusal(match error {
        SessionError::WrongCount { count } => format!("musig-wrong-count index={count}"),
        SessionError::DuplicatePublicNonce { index } => {
            format!("musig-duplicate-public-nonce index={index}")
        }
        SessionError::BadPublicNonce { index, error } => match error {
            PublicNonceError::ReservedBitsSet { first_byte } => format!(
                "musig-public-nonce-reserved-bits-set index={index} first_byte={first_byte}"
            ),
            PublicNonceError::CoordinateNotBelowPrime => {
                format!("musig-public-nonce-coordinate-not-below-prime index={index}")
            }
            PublicNonceError::NotOnCurve => {
                format!("musig-public-nonce-not-on-curve index={index}")
            }
        },
        SessionError::NoncesCancel => "musig-nonces-cancel".to_owned(),
        SessionError::ComputationFault => "computation-fault".to_owned(),
    })
}

fn share_refusal(error: ShareError) -> Refusal {
    Refusal(
        match error {
            ShareError::NonceAlreadyUsed => "musig-nonce-already-used",
            ShareError::NonceOfAnotherKey => "musig-nonce-of-another-key",
            ShareError::NotAMember => "musig-not-a-member",
            ShareError::NonceOfAnotherGroup => "musig-nonce-of-another-group",
            ShareError::NonceOfAnotherMessage => "musig-nonce-of-another-message",
            ShareError::NonceNotInTheSession => "musig-nonce-not-in-the-session",
            ShareError::SelfVerificationFailed => {
                "sign-self-verification-failed cause=musig-share-invalid"
            }
        }
        .to_owned(),
    )
}

fn combine_refusal(error: CombineError) -> Refusal {
    Refusal(match error {
        CombineError::WrongCount { count } => format!("musig-wrong-count index={count}"),
        CombineError::NoSuchMember { index } => format!("musig-no-such-member index={index}"),
        CombineError::ShareNotBelowOrder { index } => {
            format!("musig-share-not-below-order index={index}")
        }
        CombineError::ShareInvalid { index } => format!("musig-share-invalid index={index}"),
        CombineError::SelfVerificationFailed => {
            "sign-self-verification-failed cause=equation-fails".to_owned()
        }
        CombineError::ComputationFault => "computation-fault".to_owned(),
    })
}
