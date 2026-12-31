# Adaptor signatures

A signature locked to a secret. The signer gives a **pre-signature**, made for a point T. Whoever knows the secret t of T completes it into an ordinary signature of 131 bytes. Whoever sees both the pre-signature and the signature learns t.

It makes two payments happen together, or not at all: to take the first one, someone must publish a signature, and that signature gives the other one the secret it was waiting for.

Off by default: `features = ["adaptor"]`. The format is draft 6 of libp521.

```rust
use bitcoin2050_p521_schnorr::adaptor::PreSignature;
use bitcoin2050_p521_schnorr::{SecretKey, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Keys and random bytes that anyone can guess: only for an example.
    let signer = SecretKey::from_bytes(&[1; 66])?;
    let mut secret_bytes: [u8; 66] = std::array::from_fn(|place| u8::from(place > 0));
    let adaptor_secret = SecretKey::from_bytes(&secret_bytes)?;
    wipe(&mut secret_bytes); // they are the secret too
    let adaptor_point = adaptor_secret.public_key();
    let message = b"pay the holder of the secret";

    // The signer knows the point, and not its secret.
    let sent = signer.presign(message, adaptor_point, &[2; 32])?.to_bytes();

    // The holder of the secret checks what came before doing anything in return.
    let pre_signature = PreSignature::from_bytes(&sent)?;
    pre_signature.verify(signer.public_key(), message, adaptor_point)?;

    // Then completes it, and publishes an ordinary signature.
    let signature = pre_signature.complete(signer.public_key(), message, &adaptor_secret)?;
    assert!(signer.public_key().verify(message, &signature).is_ok());

    // The signer sees it, and learns the secret.
    let learned = pre_signature.extract(adaptor_point, &signature)?;
    assert_eq!(learned.public_key(), adaptor_point);

    // Its 66 bytes open what the secret was for: a file, or the other payment.
    let mut learned_bytes = [0; 66];
    learned.write_to(&mut learned_bytes)?;
    assert_eq!(learned_bytes[1..], [1; 65]);
    wipe(&mut learned_bytes);
    Ok(())
}
```

## What to know before you use it

- **The signature gives the secret away.** That is what it is for. Draw a new t for each exchange, and never use a key that holds something: t is written like a secret key and T like a public key, which makes the mistake easy.
- **Check a pre-signature before you act on it.** It is good for one key, one message and one point.
- **Know that the other side has t.** T proves nothing by itself: anybody can send a point whose secret nobody knows. Their protocol must show it, with a signature by T for instance.
- **A pre-signature is not a signature**, but it is one step from it: whoever holds t can publish at any time.
- **The signer needs the signature** to learn t. If it can be published where the signer does not look, the exchange is broken; the module cannot see to that.
- Signing the same message again, for another point or for none, is safe: each one has a nonce of its own.

A pre-signature whose point is T itself is refused: its maker used no nonce, and it gives their key to everybody.

## How far it is proved

The idea is described by Aumayr and others (ASIACRYPT 2021), with proofs for Schnorr signatures on their own. No proof covers this exact format: the draft lists what is still open. It is young.

## Format

`D(L, tag, ...)` is the hash of the signatures, profile `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n. C(P) is the 66 bytes of a point, S(d) those of a number.

```text
w  = S(d) xor D(66, "schnorr/aux", auxiliary)            as for a signature
k  = scalar of D(66, "schnorr/adaptor/nonce", w, C(P), C(T), message)
R  = k G + T            e = the challenge of an ordinary signature
s' = k + e d            the pre-signature is C(R) then S(s'), 132 bytes
s  = s' + t             the signature is C(R) and S(s) in 131 bytes
```

It is good when `s' G - e P = R - T` and R is not T.

## How it was checked

- the two exchanges published with the draft are reproduced, pre-signatures included ([`tests/draft_vectors`](../tests/draft_vectors/README.md));
- a second version, in Python, written from the text of the draft and sharing nothing with this crate, made the 24 exchanges of [`tests/data/adaptor_signatures.txt`](../tests/data/README.md): the crate gives the same bytes.
