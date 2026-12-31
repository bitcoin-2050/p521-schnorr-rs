# Joint signatures: MuSig2

Several keys make one signature together. It is an ordinary signature of 131 bytes under one joint key: `PublicKey::verify` checks it, and nobody can tell from it that several people signed. All the members must sign: this is not a threshold.

Off by default: `features = ["musig2"]`. The format is draft 6 of libp521, which follows [BIP 327](https://bips.dev/327/).

```rust
use bitcoin2050_p521_schnorr::musig2::{Group, NoncePurpose, SecretNonce, Session};
use bitcoin2050_p521_schnorr::{SecretKey, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Keys and random bytes that anyone can guess: only for an example.
    let alice = SecretKey::from_bytes(&[1; 66])?;
    let mut bob_bytes: [u8; 66] = std::array::from_fn(|place| u8::from(place > 0));
    let bob = SecretKey::from_bytes(&bob_bytes)?;
    wipe(&mut bob_bytes); // they are the key too
    let message = b"we both agree";

    // 1. Everybody joins the same keys, in the same order, all different.
    let keys = [*alice.public_key(), *bob.public_key()];
    let group = Group::from_keys(&keys)?;

    // 2. Everybody draws a nonce, and sends its public part to the others.
    let purpose = NoncePurpose::Message { group: &group, message };
    let mut alice_nonce = SecretNonce::generate(&alice, purpose, &mut [2; 32])?;
    let mut bob_nonce = SecretNonce::generate(&bob, purpose, &mut [3; 32])?;
    let public_nonces = [alice_nonce.public_nonce(), bob_nonce.public_nonce()];

    // 3. With all the public nonces, everybody signs a share, and sends it.
    let session = Session::start(&group, &public_nonces, message)?;
    let shares = [
        session.sign_share(&mut alice_nonce, &alice)?,
        session.sign_share(&mut bob_nonce, &bob)?,
    ];

    // 4. Anyone joins the shares.
    let signature = session.combine(&shares)?;
    assert!(group.public_key().verify(message, &signature).is_ok());

    // A nonce signs once.
    assert!(session.sign_share(&mut alice_nonce, &alice).is_err());
    Ok(())
}
```

## What travels

| Step | From each member | Bytes | Secret |
| --- | --- | ---: | --- |
| 1 | its public key | 66 | no |
| 2 | its public nonce | 132 | no |
| 3 | its share | 66 | no |

The secret nonce never leaves its machine. The other values may be seen by anyone. Someone who changes one on the way makes the signature fail, and learns no secret.

## What to know before you use it

- **A nonce signs once.** Two shares made with one nonce give the secret key away. A share wipes its nonce, even when it is refused; no function writes a secret nonce as bytes. A copy of a whole machine, taken between the steps 2 and 3 and started again, is a copy of the nonce: do not do that.
- **Fresh random bytes for each nonce**, from your system. They are wiped once used, and 32 zero bytes are refused, so the same buffer cannot serve twice by mistake. The draft does not ask for this.
- **Tell the nonce what it is for** when you can: the group and the message. It then signs nothing else. `NoncePurpose::Group` and `NoncePurpose::AnyGroup` save a round when they are not known yet.
- **The order of the keys counts**: another order is another joint key. `sort_keys` gives everybody the same one.
- **Know whose keys they are.** A member cannot choose its key so as to sign without the others, and no proof of possession is asked for. But if two of the keys belong to one person, the library cannot tell you.
- **One who does not answer blocks the signature.** A bad share is named by its place, and the refusal comes before any signature.
- **A share proves nothing** to someone outside the session: only the signature does.

`Group::add_raw_tweak` adds a number to the joint key, as the module `tweak` does to a key. All the members add the same ones, before they draw a nonce for the group.

## How far it is proved

MuSig2 has a proof by its authors (Nick, Ruffing and Seurin, CRYPTO 2021). With two nonces for each member, as here, it is in a model that supposes more of the attacker's methods than with four. No proof covers this exact format, on this curve with a challenge of 256 bits: the draft lists what is still open.

## Format

`D(L, tag, ...)` is the hash of the signatures, profile `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n. C(P) is the 66 bytes of a point, S(d) those of a number.

```text
L    = D(64, "musig/list", C(P1) || C(P2) || ...)
a_i  = scalar of D(66, "musig/weight", L, C(P_i))          a_2 = 1, for the second key
Q    = a_1 P_1 + a_2 P_2 + ... + T G                       T: the sum of the numbers added
u, v = scalars of D(66, "musig/nonce1", ...) and D(66, "musig/nonce2", ...),
       of fresh, S(d), C(P), L, C(Q), message
b    = scalar of D(66, "musig/binding", C(U), C(V), C(Q), message)     U, V: the sums of the public nonces
R    = U + b V            e = the challenge of an ordinary signature
s_i  = u_i + b v_i + e a_i d_i
s    = s_1 + s_2 + ... + e T
```

Without the message, the tags of the nonces are `musig/pre/nonce1` and `musig/pre/nonce2`, and the message is left out. Without the group, they are `musig/early/nonce1` and `musig/early/nonce2`, of fresh, S(d) and C(P).

The draft signs messages of 32 bytes in its Go version. Here a message has any length, and 32 bytes give the same signature.

## How it was checked

- the four sessions published with the draft are reproduced, nonces, shares and signatures included ([`tests/draft_vectors`](../tests/draft_vectors/README.md));
- a second version, in Python, written from the text of the draft and sharing nothing with this crate, made the 16 sessions of [`tests/data/joint_signatures.txt`](../tests/data/README.md), of 2 to 7 members: the crate gives the same bytes.
