Key derivation: a whole tree of keys from one seed, as BIP 32 does for secp256k1.

Off by default: `features = ["derivation"]`.

```rust
use bitcoin2050_p521_schnorr::derivation::{ChildIndex, DerivationError, ExtendedSecretKey};
use bitcoin2050_p521_schnorr::wipe;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // From 32 to 64 random bytes of your system, kept once for the whole tree. These are for an example.
    let mut seed = [1; 64];
    let root = ExtendedSecretKey::from_seed(&seed)?;
    wipe(&mut seed); // it gives the whole tree

    // m/7': a hardened child. Only the secret key gives it.
    let account = root.derive(&[ChildIndex::hardened(7).ok_or("too large")?])?;

    // m/7'/0/42: the watcher finds the same key from the public side.
    let address = [
        ChildIndex::normal(0).ok_or("too large")?,
        ChildIndex::normal(42).ok_or("too large")?,
    ];
    let secret_side = account.derive(&address)?;
    let public_side = account.to_public().derive(&address)?;
    assert_eq!(secret_side.to_public(), public_side);

    let signature = secret_side.secret_key().sign(b"message", &[0; 32])?;
    public_side.public_key().verify(b"message", &signature)?;

    // The public side has no hardened child.
    let hardened = [ChildIndex::hardened(0).ok_or("too large")?];
    let answer = account.to_public().derive(&hardened);
    assert_eq!(
        answer,
        Err(DerivationError::HardenedFromAPublicKey { position: 0 })
    );
    Ok(())
}
```

## What to know before you use it

**Whoever has an extended public key and the secret key of one of its normal children computes the secret key of the parent**, and then every other child. It is so in BIP 32 as well: the child is the parent plus a number that the extended public key gives. So:

- give an extended public key only to those who may see all its addresses;
- never give the secret key of a normal child to anyone;
- harden the levels between what you give and what you keep.

A tree has 255 levels under its root. An index that is refused is named, never skipped.

**A key that lost a bit in memory makes no child and is not written.** Its child would be a good key, on which you could be paid, and that the seed never gives again. So the public key of the start is computed again from its secret, once for each call whatever the length of the path, and the two copies that it keeps of its chain code are compared. The error is `ComputationFault`: make the key again from the seed.

## The format

The format is draft 6 of libp521, [`hd.md`](https://github.com/Roasbeef/libp521/blob/88cba2909059b9b554085a8a4d6020663c1f728e/docs/wiki/specs/hd.md):

```text
root:            I = D(130, "hd/master", seed)
normal child:    I = D(130, "hd/normal", c, C(P), U32(i))      i from 0 to 2^31 - 1
hardened child:  I = D(130, "hd/hardened", c, S(d), U32(i))    i from 2^31 on
```

The low 521 bits of the first 66 bytes of I, modulo n, are added to the secret of the parent; the 64 others are the chain code c of the child. For the root, they are the secret itself.

An extended key is written in 146 bytes. The draft calls this layout provisional: it can change with it.

| Bytes | What they hold |
| --- | --- |
| 0 to 5 | `P521`, the version 6, the profile 1 |
| 6 | 0 for a secret key, 1 for a public one |
| 7 | the depth, 0 for a root |
| 8 to 11 | the fingerprint of the parent, a hint and not a proof |
| 12 to 15 | the index |
| 16 to 79 | the chain code |
| 80 to 145 | the key |

## How it was checked

- a second version, in Python, written from the text of the draft and sharing nothing with this crate, made the 36 paths of [`tests/data/derivations.txt`](../tests/data/README.md): the crate gives the same bytes;
- the four nodes published with the draft, `m`, `m/7'`, `m/7'/42` and `m/7'/42/17`, are reproduced, extended keys included ([`tests/draft_vectors`](../tests/draft_vectors/README.md)).
