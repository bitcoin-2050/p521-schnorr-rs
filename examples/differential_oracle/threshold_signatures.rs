// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The commands of the threshold signatures. The points of a commitment, the secret keys of a dealer, the
//! public nonces and the shares are one field each, one value after the other; a list of identifiers is a
//! field of 2 bytes for each, a single one is a number. A secret nonce never leaves the oracle, so a request
//! says how to draw it again. Those of a key created together are in `key_creations`.
//!
//! ```text
//! p521-frost-group <commitment>                                                      ok <hash>
//! p521-frost-deal <dealer keys> <identifier>                                         ok <secret share>
//! p521-frost-accept <commitment> <identifier> <secret share>                         ok <public share>
//! p521-frost-nonce <commitment> <identifier> <secret share> <fresh>                  ok <public nonce>
//! p521-frost-share <commitment> <identifiers> <public nonces> <message> <identifier> <secret share>
//!     <identifier of the nonce> <secret share of the nonce> <fresh>                  ok <share>
//! p521-frost-verify-share <commitment> <identifiers> <public nonces> <message> <place> <share>    ok
//! p521-frost-combine <commitment> <identifiers> <public nonces> <message> <shares>   ok <signature>
//! ```

use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::frost::{
    AcceptError, CombineError, DealError, Group, KeyShare, NonceError, PublicNonce,
    PublicNonceError, SecretNonce, Session, SessionError, ShareError, SignatureShare, Signer,
    ThresholdError, deal_share,
};
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey};

use crate::key_creations;
use crate::{
    Answer, Refusal, array, bad_request, bytes, hex, public_key_text, read_list, secret_key_text,
};

pub(crate) fn answer(command: &str, operands: &[&str]) -> Answer {
    match (command, operands) {
        ("p521-frost-group", [commitment]) => {
            Ok(hex(&read_group(&read_commitment(commitment)?)?.hash()))
        }
        ("p521-frost-deal", [dealer_keys, identifier]) => deal(dealer_keys, identifier),
        ("p521-frost-accept", [commitment, identifier, secret_share]) => {
            let commitment = read_commitment(commitment)?;
            let group = read_group(&commitment)?;
            let key_share = accept(&group, identifier, secret_share)?;
            let public_share = group.public_share(key_share.identifier());
            let public_share = public_share.ok_or_else(share_is_zero)?;
            Ok(hex(&public_share.to_bytes()))
        }
        ("p521-frost-nonce", [commitment, identifier, secret_share, fresh]) => {
            let commitment = read_commitment(commitment)?;
            let key_share = accept(&read_group(&commitment)?, identifier, secret_share)?;
            let secret_nonce = draw_nonce(&key_share, fresh)?;
            Ok(hex(&secret_nonce.public_nonce().to_bytes()))
        }
        ("p521-frost-share", [commitment, identifiers, nonces, message, rest @ ..]) => {
            let inputs = SessionInputs::read(commitment, identifiers, nonces)?;
            inputs.run(message, |session, group| sign_share(session, group, rest))
        }
        ("p521-frost-verify-share", [commitment, identifiers, nonces, message, place, share]) => {
            let inputs = SessionInputs::read(commitment, identifiers, nonces)?;
            inputs.run(message, |session, _| {
                let place = place.parse().map_err(|_| bad_request("decimal-field"))?;
                let share = SignatureShare::from_bytes(array(share)?);
                let verdict = session.verify_share(place, &share);
                verdict.map(|()| String::new()).map_err(combine_refusal)
            })
        }
        ("p521-frost-combine", [commitment, identifiers, nonces, message, shares]) => {
            let inputs = SessionInputs::read(commitment, identifiers, nonces)?;
            inputs.run(message, |session, _| {
                let shares: Vec<SignatureShare> = read_list(shares)?
                    .into_iter()
                    .map(SignatureShare::from_bytes)
                    .collect();
                Ok(hex(&session.combine(&shares).map_err(combine_refusal)?))
            })
        }
        _ => key_creations::answer(command, operands),
    }
}

/// The commitment and the signers of a session.
struct SessionInputs {
    commitment: Vec<PublicKey>,
    signers: Vec<ReadSigner>,
}

/// A signer as it was received: its identifier may be zero.
struct ReadSigner {
    identifier: u16,
    public_nonce: PublicNonce,
}

impl SessionInputs {
    fn read(commitment: &str, identifiers: &str, nonces: &str) -> Result<Self, Refusal> {
        let commitment = read_commitment(commitment)?;
        read_group(&commitment)?;
        let identifiers: Vec<[u8; 2]> = read_list(identifiers)?;
        let nonces: Vec<[u8; 132]> = read_list(nonces)?;
        if identifiers.len() != nonces.len() {
            return Err(bad_request("signer-count"));
        }
        let signers = identifiers
            .into_iter()
            .zip(nonces)
            .map(|(identifier, nonce)| ReadSigner {
                identifier: u16::from_be_bytes(identifier),
                public_nonce: PublicNonce::from_bytes(nonce),
            })
            .collect();
        Ok(Self {
            commitment,
            signers,
        })
    }

    /// The signers, once their number, then their identifiers up to the first zero, were checked in the
    /// order of the C library, where an identifier can be zero.
    fn signers(&self, threshold: usize) -> Result<Vec<Signer>, Refusal> {
        if self.signers.len() < threshold {
            return Err(session_refusal(SessionError::NotEnoughSigners {
                count: self.signers.len(),
            }));
        }
        let mut signers = Vec::new();
        let mut earlier = 0;
        for (index, signer) in self.signers.iter().enumerate() {
            let identifier = NonZeroU16::new(signer.identifier).ok_or_else(identifier_is_zero)?;
            if signer.identifier <= earlier {
                return Err(session_refusal(SessionError::OutOfOrder { index }));
            }
            earlier = signer.identifier;
            signers.push(Signer {
                identifier,
                public_nonce: signer.public_nonce,
            });
        }
        Ok(signers)
    }

    /// Starts the session and does something with it and its group.
    fn run(&self, message: &str, work: impl FnOnce(&Session<'_>, &Group<'_>) -> Answer) -> Answer {
        let message = bytes(message)?;
        let group = read_group(&self.commitment)?;
        let signers = self.signers(group.threshold())?;
        let session = Session::start(&group, &signers, &message).map_err(session_refusal)?;
        work(&session, &group)
    }
}

fn sign_share(session: &Session<'_>, group: &Group<'_>, operands: &[&str]) -> Answer {
    let [signer, signer_share, nonce_owner, nonce_share, fresh] = operands else {
        return Err(bad_request("argument-count"));
    };
    let nonce_share = accept(group, nonce_owner, nonce_share)?;
    let mut secret_nonce = draw_nonce(&nonce_share, fresh)?;
    let signer_share = accept(group, signer, signer_share)?;
    let share = session
        .sign_share(&mut secret_nonce, &signer_share)
        .map_err(share_refusal)?;
    Ok(hex(&share.to_bytes()))
}

fn deal(secrets: &str, identifier: &str) -> Answer {
    let dealer_keys = read_secret_keys(&read_list(secrets)?)?;
    // The threshold is refused before the identifier, as in C.
    if let Some(threshold_error) = refused_threshold(dealer_keys.len()) {
        return Err(threshold_refusal(threshold_error));
    }
    let mut secret_share = [0; 66];
    deal_share(
        &mut secret_share,
        &dealer_keys,
        read_identifier(identifier)?,
    )
    .map_err(|error| match error {
        DealError::Threshold(error) => threshold_refusal(error),
        DealError::ShareIsZero => share_is_zero(),
        DealError::ComputationFault => Refusal("computation-fault".to_owned()),
    })?;
    Ok(hex(&secret_share))
}

pub(crate) fn read_secret_keys(secrets: &[[u8; 66]]) -> Result<Vec<SecretKey>, Refusal> {
    secrets
        .iter()
        .map(|secret| {
            SecretKey::from_bytes(secret).map_err(|error| Refusal(secret_key_text(error)))
        })
        .collect()
}

fn refused_threshold(threshold: usize) -> Option<ThresholdError> {
    (threshold < 2).then_some(ThresholdError { threshold })
}

pub(crate) fn read_commitment(field: &str) -> Result<Vec<PublicKey>, Refusal> {
    let points: Vec<[u8; 66]> = read_list(field)?;
    points
        .iter()
        .map(|point| PublicKey::from_bytes(point).map_err(|error| Refusal(public_key_text(error))))
        .collect()
}

fn read_group(commitment: &[PublicKey]) -> Result<Group<'_>, Refusal> {
    Group::from_commitment(commitment).map_err(threshold_refusal)
}

pub(crate) fn read_identifier(field: &str) -> Result<NonZeroU16, Refusal> {
    let number: u16 = field.parse().map_err(|_| bad_request("identifier"))?;
    NonZeroU16::new(number).ok_or_else(identifier_is_zero)
}

fn accept(group: &Group<'_>, identifier: &str, secret_share: &str) -> Result<KeyShare, Refusal> {
    let secret_share = array(secret_share)?;
    let accepted = KeyShare::accept(group, read_identifier(identifier)?, &secret_share);
    accepted.map_err(accept_refusal)
}

pub(crate) fn accept_refusal(error: AcceptError) -> Refusal {
    match error {
        AcceptError::NotBelowOrder => Refusal("frost-secret-share-not-below-order".to_owned()),
        AcceptError::DoesNotMatch => Refusal("frost-secret-share-does-not-match".to_owned()),
        AcceptError::ShareIsZero => share_is_zero(),
        AcceptError::ComputationFault => Refusal("computation-fault".to_owned()),
    }
}

fn draw_nonce(key_share: &KeyShare, fresh: &str) -> Result<SecretNonce, Refusal> {
    SecretNonce::generate(key_share, &mut array(fresh)?).map_err(|error| match error {
        NonceError::FreshBytesAreBad => Refusal("frost-fresh-bytes-are-bad".to_owned()),
        NonceError::NonceIsZero => Refusal("sign-nonce-is-zero".to_owned()),
        NonceError::ComputationFault => Refusal("computation-fault".to_owned()),
    })
}

pub(crate) fn share_is_zero() -> Refusal {
    Refusal("frost-secret-share-is-zero".to_owned())
}

fn identifier_is_zero() -> Refusal {
    Refusal("frost-identifier-zero".to_owned())
}

pub(crate) fn threshold_refusal(error: ThresholdError) -> Refusal {
    Refusal(format!("frost-bad-threshold index={}", error.threshold))
}

fn session_refusal(error: SessionError) -> Refusal {
    Refusal(match error {
        SessionError::NotEnoughSigners { count } => {
            format!("frost-not-enough-signers index={count}")
        }
        SessionError::OutOfOrder { index } => {
            format!("frost-signers-out-of-order index={index}")
        }
        SessionError::BadPublicNonce { index, error } => match error {
            PublicNonceError::ReservedBitsSet { first_byte } => format!(
                "frost-public-nonce-reserved-bits-set index={index} first_byte={first_byte}"
            ),
            PublicNonceError::CoordinateNotBelowPrime => {
                format!("frost-public-nonce-coordinate-not-below-prime index={index}")
            }
            PublicNonceError::NotOnCurve => {
                format!("frost-public-nonce-not-on-curve index={index}")
            }
        },
        SessionError::NoncesCancel => "frost-nonces-cancel".to_owned(),
        SessionError::ComputationFault => "computation-fault".to_owned(),
    })
}

fn share_refusal(error: ShareError) -> Refusal {
    Refusal(
        match error {
            ShareError::NonceAlreadyUsed => "frost-nonce-already-used",
            ShareError::NonceOfAnotherShare => "frost-nonce-of-another-share",
            ShareError::ShareOfAnotherGroup => "frost-share-of-another-group",
            ShareError::NotASigner => "frost-not-a-signer",
            ShareError::NonceNotInTheSession => "frost-nonce-not-in-the-session",
            ShareError::SelfVerificationFailed => {
                "sign-self-verification-failed cause=frost-share-invalid"
            }
        }
        .to_owned(),
    )
}

fn combine_refusal(error: CombineError) -> Refusal {
    Refusal(match error {
        CombineError::WrongCount { count } => format!("frost-wrong-count index={count}"),
        CombineError::NoSuchSigner { index } => format!("frost-no-such-signer index={index}"),
        CombineError::ShareNotBelowOrder { index } => {
            format!("frost-share-not-below-order index={index}")
        }
        CombineError::ShareInvalid { index } => format!("frost-share-invalid index={index}"),
        CombineError::SelfVerificationFailed => {
            "sign-self-verification-failed cause=equation-fails".to_owned()
        }
        CombineError::ComputationFault => "computation-fault".to_owned(),
    })
}
