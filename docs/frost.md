# Threshold signatures: FROST

A key shared between several members. Any `threshold` of them sign together; fewer sign nothing, and learn nothing of the key. The signature is an ordinary one of 131 bytes under one group key: `PublicKey::verify` checks it, and nobody can tell from it who signed, or that several people did.

Off by default: `features = ["frost"]`.

> **The suite is ours.** The protocol is the one of [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591), which has no suite for P-521. We wrote one, after its section 6.6: no other text defines it, and no other program speaks it. It can change in another major version.

```rust
use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::frost::{Group, KeyShare, SecretNonce, Session, Signer, deal_share};
use bitcoin2050_p521_schnorr::{SecretKey, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Keys and random bytes that anyone can guess: only for an example.
    // 1. The dealer draws as many keys as the threshold, 2 here. The first one is the key of the group.
    let mut second_key: [u8; 66] = std::array::from_fn(|place| u8::from(place > 0));
    let dealer_keys = [SecretKey::from_bytes(&[1; 66])?, SecretKey::from_bytes(&second_key)?];
    wipe(&mut second_key); // these bytes are the key too
    let commitment = [*dealer_keys[0].public_key(), *dealer_keys[1].public_key()];

    // 2. The members 1, 2 and 3 receive the commitment, and each one its share, in secret.
    let group = Group::from_commitment(&commitment)?;
    let mut key_shares = Vec::new();
    for number in 1..=3 {
        let identifier = NonZeroU16::new(number).ok_or("zero")?;
        let mut secret_share = [0; 66];
        deal_share(&mut secret_share, &dealer_keys, identifier)?;
        key_shares.push(KeyShare::accept(&group, identifier, &secret_share)?);
        wipe(&mut secret_share); // the dealer once it is sent, the member once it is accepted
    }
    drop(dealer_keys);

    // 3. The members 1 and 3 sign. Each one draws a nonce, and sends its public part.
    let mut first_fresh: [u8; 64] = std::array::from_fn(|place| place as u8 + 1);
    let mut third_fresh: [u8; 64] = std::array::from_fn(|place| place as u8 + 2);
    let mut first_nonce = SecretNonce::generate(&key_shares[0], &mut first_fresh)?;
    let mut third_nonce = SecretNonce::generate(&key_shares[2], &mut third_fresh)?;
    let signers = [
        Signer { identifier: key_shares[0].identifier(), public_nonce: first_nonce.public_nonce() },
        Signer { identifier: key_shares[2].identifier(), public_nonce: third_nonce.public_nonce() },
    ];

    // 4. With the nonces of all the signers, each one signs a share, and sends it.
    let message = b"two of three agree";
    let session = Session::start(&group, &signers, message)?;
    let shares = [
        session.sign_share(&mut first_nonce, &key_shares[0])?,
        session.sign_share(&mut third_nonce, &key_shares[2])?,
    ];

    // 5. Anyone joins the shares.
    let signature = session.combine(&shares)?;
    assert!(group.public_key().verify(message, &signature).is_ok());
    Ok(())
}
```

## What travels

| | From | Bytes | Secret |
| --- | --- | ---: | --- |
| the commitment | the dealer | 66 for each unit of the threshold | no |
| the share of the key | the dealer | 66, to each member | **yes** |
| a public nonce | each signer | 132 | no |
| a share of the signature | each signer | 66 | no |

## Keep a share

A key signs days after it was made. `KeyShare::write_secret` writes the 66 bytes of a share, and `KeyShare::accept` makes the share again from them, with the same commitment and the same identifier:

```rust
use std::io::{self, Write};
use std::num::NonZeroU16;
use std::{fs, path::Path};

use bitcoin2050_p521_schnorr::frost::{Group, KeyShare, SECRET_SHARE_BYTES};
use bitcoin2050_p521_schnorr::wipe;

/// In a file that only its owner reads: whoever has these bytes signs as this member.
fn keep(share: &KeyShare, file: &Path) -> io::Result<()> {
    let mut secret_share = [0; SECRET_SHARE_BYTES];
    share
        .write_secret(&mut secret_share)
        .map_err(io::Error::other)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true); // never over another share
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(file).and_then(|mut file| {
        file.write_all(&secret_share)?;
        file.sync_all()
    });
    wipe(&mut secret_share);
    written
}

/// `group` is made from the commitment, which is no secret: keep it beside.
fn read_back(
    group: &Group<'_>,
    identifier: NonZeroU16,
    file: &Path,
) -> Result<KeyShare, Box<dyn std::error::Error>> {
    let mut bytes = fs::read(file)?;
    let share = <&[u8; SECRET_SHARE_BYTES]>::try_from(bytes.as_slice())
        .map(|secret_share| KeyShare::accept(group, identifier, secret_share));
    let share = share.map_err(|_| "this file does not hold a share");
    wipe(&mut bytes);
    Ok(share??)
}
```

A damaged file is refused: the bytes no longer match the commitment.

## What to know before you use it

- **The dealer is trusted.** For a moment it has the whole key, and nothing can show that it forgot it. The members check that their shares belong together, not that the dealer is honest. [Without a dealer](#a-key-without-a-dealer), nobody has the key.
- **Compare the hash of the group** (`Group::hash`) between all the members before you use the shares. A dealer who cheats could give each one a commitment of its own.
- **A nonce signs once.** Two shares made with one nonce give the share of the key away. A share of a signature wipes its nonce, even when it is refused, and no function writes a secret nonce as bytes. A copy of a whole machine, taken between the nonce and the share and started again, is a copy of the nonce: do not do that.
- **The signers must be there at the same time.** A secret nonce stays in the memory of a running program, from the first exchange to the second: if one of them stops in between, all start again with new nonces.
- **Fresh random bytes for each nonce**, from your system. They are wiped once used, and bytes that cannot be random are refused.
- **Read the message before you sign.** Whoever asks for the shares chooses it.
- **One signer who does not answer blocks the signature**: start again with another one.
- **"The share of signer 1, counted from 0, is not good"** speaks of the list that the session was given: the member is `signers[1].identifier`. It sent something false, or signed another message: compare the messages first. A new session leaves that signer out.
- **Threshold minus one is the limit.** As many members as the threshold, if they agree, have the key.
- **Losing shares**: with fewer than the threshold left, the key is lost. This module neither renews shares nor adds members.

## A key without a dealer

The members can create the key together: each one deals a key of its own to all, and the key of the group is the sum (Pedersen, 1991). **This part is ours too**: the RFC leaves it out, and no other text defines this one.

```rust
use std::num::NonZeroU16;

use bitcoin2050_p521_schnorr::frost::{Contribution, Creation, CreationTerms, deal_share};
use bitcoin2050_p521_schnorr::{SecretKey, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two members, who must both sign. Keys that anyone can guess: only for an example.
    let terms = CreationTerms { context: [9; 32], threshold: 2, member_count: 2 };
    let key = |last: u8| {
        let mut bytes = [0; 66];
        bytes[65] = last;
        let key = SecretKey::from_bytes(&bytes);
        wipe(&mut bytes);
        key
    };
    let keys = [[key(11)?, key(12)?], [key(21)?, key(22)?]];
    let numbers = [NonZeroU16::new(1).ok_or("zero")?, NonZeroU16::new(2).ok_or("zero")?];

    // 1. Each member publishes the public keys of its keys, and proves that it has the first one.
    let commitments = keys.each_ref().map(|own| own.each_ref().map(|key| *key.public_key()));
    let mut contributions = Vec::new();
    for (place, own_keys) in keys.iter().enumerate() {
        contributions.push(Contribution {
            commitment: &commitments[place],
            possession_proof: terms.prove_possession(numbers[place], own_keys, &[3; 32])?,
        });
    }

    // 2. Each member checks the contributions of all, and sends the transcript to all.
    let mut group_commitment = commitments[0];
    let creation = Creation::start(&terms, &contributions, &mut group_commitment)?;
    let transcripts = [creation.transcript(), creation.transcript()];

    // 3. Each member deals a share of its own keys to each other one, in secret. Here, to the member 1.
    let mut dealt_shares = [[0; 66]; 2];
    for (share, own_keys) in dealt_shares.iter_mut().zip(&keys) {
        deal_share(share, own_keys, numbers[0])?;
    }

    // 4. With what it received, the member 1 has its share of the key.
    let mut key_share = None;
    creation.finish_into(&mut key_share, numbers[0], &dealt_shares, &transcripts)?;
    // What it received gives its share away. Its own keys are wiped when they are dropped.
    for share in &mut dealt_shares {
        wipe(share);
    }
    assert!(key_share.is_some());
    Ok(())
}
```

What it changes, and what it does not:

- **Nobody ever has the key**, if one member at least is honest and forgets what it drew.
- **Send the shares in secret**, each one to its member, by a way that shows who speaks. The library neither encrypts nor sends anything.
- **Each member proves that it has the key it brings.** Without that, the last one to speak could choose a key that takes the others away, and sign alone.
- **All compare the transcripts**, by a way that shows who speaks. Without that, a member could give different contributions to different members. The end of the creation asks for the transcripts of all, and gives no share before they are the same.
- **Do not use the key before every member has said that its creation is finished.** If some have no share, a payment to this key could be lost.
- **One member who cheats or stops makes the creation fail**, and is named when it can be. All start again with another context, and without this member if they choose.
- The last member to speak can still try many keys and keep the one it likes, among those that nobody can guess. It chooses a few bits of the public key, and learns nothing of the secret.

## How far it is proved

FROST has proofs (Komlo and Goldberg, 2020; Bellare and others, CRYPTO 2022), for hashes whose outputs cover all the numbers below n. In our suite, as in the signatures of the draft, the challenge has 256 bits and does not: this is the one requirement of section 6.6 that it does not meet. No proof covers this exact suite. With proofs of possession, FROST and a key created this way have a proof together (Crites, Komlo and Maller, 2021), for their own protocol, not for this one. All of it is young.

## The suite: FROST(P-521, SHAKE256)

`D(L, tag, ...)` is the hash of the [signatures](../README.md), with the profile `bitcoin2050/p521-frost/v1` in the place of `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n.

| In the RFC | Here |
| --- | --- |
| Group | P-521. An element is written in 66 bytes, C(P), as a public key; infinity has no bytes and is refused |
| Scalar | 66 bytes, the first one weighing the most; a number not below n is refused, never reduced |
| H1(m) | scalar of `D(66, "rho", m)` |
| H2(m) | the challenge of an ordinary signature: `D(32, "schnorr/challenge", C(R), C(Q), message)`, profile `libp521/v6` |
| H3(m) | scalar of `D(66, "nonce", m)` |
| H4(m) | `D(64, "msg", m)` |
| H5(m) | `D(64, "com", m)` |
| Signature | C(R) and the number z, in 131 bytes, as an ordinary signature |
| Identifiers | numbers from 1 to 65535 |

H2 has no context of its own, so that the ordinary verification accepts the signature: the RFC does the same for Ed25519.

Beside the RFC, the hash of a group is `D(64, "commitment", C(C_0) || C(C_1) || ...)`.

### The key created together

A creation is about `terms`, that is the context (32 bytes), the threshold and the number of members (2 bytes each). The member j draws the numbers `a_j0`, `a_j1`, ..., as many as the threshold t.

```text
C_jk       = a_jk G                                     the commitment of the member j
message    = D(64, "possession", terms || j on 2 bytes || C(C_j0) || C(C_j1) || ...)
proof of j = the ordinary signature of this message by a_j0
transcript = D(64, "transcript", terms || C(C_10) || C(C_11) || ... || proof of 1 || C(C_20) || ... )
share of i = the sum of f_j(i), with f_j(x) = a_j0 + a_j1 x + ...
C_k        = the sum of C_jk, the commitment of the group
```

## How it was checked

- a second version, in Python, follows the pseudocode of the RFC. With the P-256 suite of the RFC in the place of ours, it gives every value of the vectors of the RFC (appendix E.4);
- with our suite, it made the 12 signatures of [`tests/data/threshold_signatures.txt`](../tests/data/README.md), of 2 to 7 signers, and the 6 keys created together of [`tests/data/key_creations.txt`](../tests/data/README.md): the crate gives the same bytes. The RFC has no vector for P-521: these are ours.
