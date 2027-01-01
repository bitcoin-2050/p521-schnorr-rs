# bitcoin2050-p521-schnorr

[![tests](https://github.com/bitcoin-2050/p521-schnorr-rs/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/p521-schnorr-rs/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-p521-schnorr)](https://crates.io/crates/bitcoin2050-p521-schnorr) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-p521-schnorr)](https://docs.rs/bitcoin2050-p521-schnorr) [![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/bitcoin-2050/p521-schnorr-rs/blob/main/LICENSE)

![With bitcoin2050-p521-schnorr, several people make one signature of 131 bytes together, checked as any other.](https://bitcoin2050.org/pictures/p521-schnorr-rs/cover.svg)

Schnorr signatures on the curve P-521: keys of 66 bytes, signatures of 131. Several people can make one signature together, [all of them](#two-people-one-signature) or [two out of three](#two-out-of-three): it has 131 bytes too, and is checked as any other. No dependency, no `unsafe` code, no operating system needed. The crate follows draft 6 of [libp521](https://github.com/Roasbeef/libp521), a proposal for Bitcoin.

```sh
cargo add bitcoin2050-p521-schnorr getrandom
```

Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_p521_schnorr::{PublicKey, SecretKey, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The random generator of your system: 66 bytes for a key, and 32 fresh ones for each signature.
    let mut secret = [0; 66];
    getrandom::fill(&mut secret)?;
    // A key has 521 bits: only the lowest bit of the first byte counts.
    secret[0] &= 1;

    let secret_key = SecretKey::from_bytes(&secret);
    wipe(&mut secret); // these bytes are the key too
    let secret_key = secret_key?;

    let mut auxiliary = [0; 32];
    getrandom::fill(&mut auxiliary)?;
    let public_key_bytes = secret_key.public_key().to_bytes();
    let signature = secret_key.sign(b"message", &auxiliary)?;

    // On the other side, with the 66 bytes of the key and the 131 of the signature:
    let public_key = PublicKey::from_bytes(&public_key_bytes)?;
    public_key.verify(b"message", &signature)?;
    println!("a good signature");
    Ok(())
}
```

```text
a good signature
```

| You want to | Look at |
| --- | --- |
| keep your key, and read it back | [keep a key](#keep-a-key) |
| sign a file, and verify it | [sign a file](#sign-a-file) |
| know why something is refused | [when something is refused](#when-something-is-refused) |
| verify thousands of signatures | [many at once](#verify-many-signatures-at-once) |
| make one signature, all of you together | [two people, one signature](#two-people-one-signature) |
| let enough members of a group sign | [two out of three](#two-out-of-three) |
| make a tree of keys, lock a signature to a secret, commit to data | [five modules](#modules) |
| compare it with other signatures | [beside other signatures](#beside-other-signatures) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/p521-schnorr/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

Use it when a P-256 or secp256k1 key is not wide enough for you, when several people must sign as one, or to try the signatures that the draft proposes.

**This is not post-quantum.** P-521 is an elliptic curve: a large quantum computer breaks it, as it breaks the curve Bitcoin uses today. It only has a wider margin against ordinary computers. For what must still be proved in twenty years, take [`bitcoin2050-shrincs`](https://github.com/bitcoin-2050/shrincs-rs): its signatures rest on SHA-256 alone, and weigh from 548 to 5,777 bytes.

**The draft can still change.** What you sign with version 1.0.0, version 1.0.0 verifies. A later version, made for a later draft, may refuse it: write the version beside your signatures.

| | **This crate** | OpenSSL | |
| --- | ---: | ---: | ---: |
| Verify | **57.1 µs** | 217 µs | 3.8× faster |
| Read a public key | **5.3 µs** | 40.1 µs | 7.6× faster |
| Sign, with the check of the result | **83.5 µs** | 372 µs | 4.5× faster |
| Verify in a batch of 256, for each signature | **39.9 µs** | not offered | |

OpenSSL has no such signature: the comparison puts it together from its functions on the curve, and does the same work on both sides. One thread of a 64-bit ARM processor, OpenSSL 4.1.1. Measure it yourself: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

## Beside other signatures

One thread of the same processor, each in turn, on the same message:

| | Public key | Signature | Verify | Sign |
| --- | ---: | ---: | ---: | ---: |
| **This crate** | 66 bytes | 131 bytes | 57 µs | 84 µs |
| ECDSA on P-521, OpenSSL 4.1.1 | 67 bytes | 132 bytes | 250 µs | 139 µs |
| ECDSA on P-521, the crate `p521` 0.14.1 | 67 bytes | 132 bytes | 273 µs | 87 µs |
| ECDSA on P-256, OpenSSL 4.1.1 | 33 bytes | 64 bytes | 35 µs | 12 µs |
| Ed25519, the crate `ring` 0.17.14 | 32 bytes | 64 bytes | 22 µs | 7.6 µs |

Where another one is ahead, and why:

- **ECDSA by the crate `p521`** signs in the same time, without a check. This crate verifies each signature before it gives it out, which takes more than half of the time, so a signature that was computed wrong never leaves.
- **ECDSA on P-256, and Ed25519**, do both in less time, on a curve half as wide. Take them when one person signs and 128 bits of security are enough. This curve gives about 256, and so does the hash of what is signed.

## Beside libsecp521r1

[libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1), in C, also makes Schnorr signatures on P-521, in a format of its own: its version 4, with a challenge of 521 bits and signatures of 132 bytes. So each library verifies the signatures it made, and the public keys are the same bytes on both sides. Both verify a signature before they give it out, and both take the same time whatever the secret is; libsecp521r1 also masks its nonce. One thread, the same 256 keys and messages, each in turn. The figure is the time of libsecp521r1 divided by the time of this crate: above 1, this crate is ahead. On x86-64, the two columns differ by the compiler of libsecp521r1.

| | 64-bit ARM | x86-64, GCC 12 | x86-64, Clang 14 |
| --- | ---: | ---: | ---: |
| Read a public key | 1.19 | **0.94** | 1.04 |
| Sign, with the check of the result | 1.33 | 1.00 | 1.06 |
| Verify | 1.35 | 1.00 | 1.07 |
| Verify 256 signatures | 1.91 | 1.51 | 1.60 |

Where libsecp521r1 is ahead, and why: **reading a key**, when GCC builds it. Both sides take a square root, 520 squarings in a row of 45 products each. GCC 12 makes one of its squarings in 26 ns and Clang 14 in 28, which is the time of ours in Rust: what is left is the compiler.

## Keep a key

`write_to` gives the 66 bytes of a key, and `SecretKey::from_bytes` makes the same key again from them. In a file that only its owner reads:

```rust
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

use bitcoin2050_p521_schnorr::{SecretKey, wipe};

fn save(secret_key: &SecretKey, path: &Path) -> io::Result<()> {
    let mut bytes = [0; 66];
    secret_key.write_to(&mut bytes).map_err(io::Error::other)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true); // never over another key
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(path).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()
    });
    wipe(&mut bytes);
    written
}
```

A public key is 66 bytes too, and nothing in the bytes says which of the two they are. A public key given in place of the secret one is often refused, and not always: the program would then sign with a key that everybody knows. Give them names that nobody can confuse, keep them in two files, and compare before you sign: `secret_key.public_key()` is the one that you gave to the others, or the file is not the right one.

## Sign a file

![A secret key signs a file in 131 bytes; with the public key, anyone checks it.](https://bitcoin2050.org/pictures/p521-schnorr-rs/sign-file.svg)

Give its bytes to `sign`, as any message. One that does not fit in memory: sign its SHA-256, or another hash that you trust, and say so in the message, `SHA-256 of a release: 5f1c…` for instance, so that nobody takes one for the other. The whole programs, `sign-messages` among them, are in the [cookbook](https://bitcoin2050.org/cookbook/p521-schnorr/).

## When something is refused

The error says exactly why:

```rust
use bitcoin2050_p521_schnorr::{PublicKey, PublicKeyError};

fn main() {
    let answer = PublicKey::from_bytes(&[0; 65]);
    assert_eq!(answer, Err(PublicKeyError::WrongLength { length: 65 }));
}
```

66 zeros are read as a public key: they are a point of the curve. Nobody has its secret key, and no signature is good for it. When every signature is refused, look whether the file of the key was ever filled.

## Verify many signatures at once

From 64 signatures on, a batch is faster than one call for each. When they are all of one key, such as the tickets of a single shop, it is 1.5× faster again:

```rust
use bitcoin2050_p521_schnorr::{BatchError, BatchItem, SecretKey, WeightSourceError, verify_batch};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A key that anyone can guess, and the same auxiliary bytes each time: only for an example.
    let secret_key = SecretKey::from_bytes(&[1; 66])?;
    let messages: Vec<String> = (0..100).map(|number| format!("message {number}")).collect();
    let mut signatures = Vec::new();
    for message in &messages {
        signatures.push(secret_key.sign(message.as_bytes(), &[0; 32])?);
    }
    signatures[42][100] ^= 1;

    let items: Vec<BatchItem<'_>> = messages
        .iter()
        .zip(&signatures)
        .map(|(message, signature)| BatchItem {
            public_key: secret_key.public_key(),
            message: message.as_bytes(),
            signature,
        })
        .collect();

    // The 66 bytes of a weight must come from your system: with bytes that can be guessed, false
    // signatures can be built that pass together.
    let verdict = verify_batch(&items, |weight| {
        getrandom::fill(weight).map_err(|_| WeightSourceError)
    });
    match verdict {
        Ok(()) => println!("all good"),
        Err(BatchError::InvalidSignature { index, error }) => {
            println!("signature {index} is bad: {error}");
        }
        Err(other) => println!("{other}"),
    }
    Ok(())
}
```

A batch stops at the first bad signature that it finds. To have them all, verify each one by itself after a refusal: taking out the bad one and starting again would cost much more when there are many.

A batch takes 1.2 KB of memory for each signature, 120 MB for 100,000, and goes faster as it grows: 40 µs for a signature in a batch of 256, 17 µs in one of 16,384, 16 µs in one of 32,768, with 256 keys. For a long list, `items.chunks(16_384)` with a call for each part takes 20 MB at most. The `index` of a bad signature is then its place in the part.

This part needs memory: it is behind the feature `alloc`, on by default. Everything else is in `no_std` without it.

## Two people, one signature

With `musig2`, several keys make one signature: it is checked as any other, and nobody can tell from it that several people signed. Each keeps their own key, in their own program. This is what each side runs, over any connection:

```sh
cargo add bitcoin2050-p521-schnorr --features musig2
```

```rust
use std::error::Error;
use std::io::{self, Read, Write};

use bitcoin2050_p521_schnorr::musig2::{
    FRESH_BYTES, Group, NoncePurpose, PublicNonce, SecretNonce, Session, SignatureShare, sort_keys,
};
use bitcoin2050_p521_schnorr::{PublicKey, SIGNATURE_BYTES, SecretKey};

/// The joint key, and the signature that it checks.
fn sign_together(
    my_key: &SecretKey,
    their_key: PublicKey,
    message: &[u8],
    connection: &mut (impl Read + Write),
) -> Result<(PublicKey, [u8; SIGNATURE_BYTES]), Box<dyn Error>> {
    // Sorted, so that both sides build the same joint key.
    let mut keys = [*my_key.public_key(), their_key];
    sort_keys(&mut keys);
    let i_am_first = keys[0] == *my_key.public_key();
    let group = Group::from_keys(&keys)?;

    let mut fresh = [0; FRESH_BYTES];
    getrandom::fill(&mut fresh)?;
    let purpose = NoncePurpose::Message { group: &group, message };
    let mut my_nonce = SecretNonce::generate(my_key, purpose, &mut fresh)?;

    // First exchange: the public nonces.
    let mine = my_nonce.public_nonce();
    let theirs = PublicNonce::from_bytes(exchange(connection, &mine.to_bytes())?);
    let nonces = if i_am_first { [mine, theirs] } else { [theirs, mine] };
    let session = Session::start(&group, &nonces, message)?;

    // Second exchange: the shares of the signature.
    let mine = session.sign_share(&mut my_nonce, my_key)?;
    let theirs = SignatureShare::from_bytes(exchange(connection, &mine.to_bytes())?);
    let shares = if i_am_first { [mine, theirs] } else { [theirs, mine] };
    Ok((*group.public_key(), session.combine(&shares)?))
}

/// Sends our bytes, then waits for as many from the other side.
fn exchange<const LENGTH: usize>(
    connection: &mut (impl Read + Write),
    mine: &[u8; LENGTH],
) -> io::Result<[u8; LENGTH]> {
    connection.write_all(mine)?;
    let mut theirs = [0; LENGTH];
    connection.read_exact(&mut theirs)?;
    Ok(theirs)
}
```

- Both programs must run until the end: a secret nonce stays in memory, on purpose, and no function writes it as bytes. If one stops, start both again: they draw new nonces, and nothing is lost.
- "the share of member 1, counted from 0, is not good" says that `keys[1]` sent something false, or signed another message. Compare the messages first.
- Give your connection a time limit: a partner who says nothing would make you wait for ever.
- With more people, sort all the keys. The nonces, then the shares, follow the order of the keys: put each one where the key of the person who sent it stands in the sorted list.
- Everybody must sign. When some are enough, two out of three for instance, take `frost`.

## Two out of three

![Two members of three sign together, the third one is away, and the signature is an ordinary one.](https://bitcoin2050.org/pictures/p521-schnorr-rs/two-of-three.svg)

With `frost`, a key is shared between members, and enough of them sign for all. The signature is an ordinary one again. There are two ways to make the shares:

- **one person deals them.** It is simple, and for a moment that person has the whole key;
- **the members make the key together.** Nobody ever has it, and it takes one more exchange.

Both are written in full in [docs/frost.md](docs/frost.md), with how to keep a share for the day when you sign. A share of the key is a secret: the crate neither encrypts nor sends it, so give it by hand or by a channel that you trust. The program of two members who sign, each on their own machine, is in the [cookbook](https://bitcoin2050.org/cookbook/p521-schnorr/).

## Modules

Each one is a feature, off unless you ask for it:

| Feature | What it does | Take it for | Whose format |
| --- | --- | --- | --- |
| [`musig2`](docs/musig2.md) | One signature made by several keys together (MuSig2) | a contract that all must sign | draft 6 of libp521 |
| [`frost`](docs/frost.md) | A key shared between members, some of whom sign for all (FROST) | two directors out of three | **ours**: RFC 9591 has no suite for P-521 |
| [`derivation`](docs/derivation.md) | A tree of keys from one seed; a watcher that finds the public ones | a key for each device, and one backup | draft 6 of libp521 |
| [`adaptor`](docs/adaptor.md) | A signature locked to a secret, which it reveals | a file against a payment, both or neither | draft 6 of libp521 |
| [`tweak`](docs/tweak.md) | A key that commits to data; the sum of a key and a number | a key that proves which contract it was made for | **ours**: no public text defines one |

**With `derivation`, never give away the secret key of a normal child**: with the public key that the watcher has, it gives the whole tree. Take a hardened child for a key that somebody else will hold.

`cargo add` shows one more, `hazmat`: it opens the arithmetic to the tests of this crate, and is not for programs.

## What it does for you

- Each signature needs a secret number of its own, its nonce: used twice, it gives the key away. Here it comes from the key, the message and your 32 bytes together, so a weak random generator is not enough to lose the key.
- A signature is verified before it is given out, under the public key that is computed again from its point: a bit lost in what the key keeps in memory is seen too. If the processor or the memory failed, you get an error, not a signature that could reveal the key. So it is for a pre-signature, a share, and what several signers join.
- Before another key or a share is made of a secret key, and before its bytes are written, its public key is computed again and compared. With a bit lost in memory, the child, the tweaked key, the share or the backup would look good and open nothing: you get `ComputationFault` instead. It takes the time of making a key. A chain code has no public side to be compared with: it is kept twice.
- A secret key cannot be copied by mistake, compared or printed. Its secret stays on the heap wherever you move the key, and it is wiped when the key is dropped. The stack that signing used is wiped too, and so are the registers of the processor.

## Limits

- It draws no random byte: you give them.
- Making a key or signing takes 65 KiB of stack, most of it to wipe what the work left there, and verifying 16. With `frost`, a function that accepts a share, draws and signs takes 101. Without optimisation, count 90 for `musig2` and 24 to verify. On 64-bit ARM, count 56 more for each, except to verify with optimisation: the work can go deeper there, and more is wiped. The main thread of a program and those of Rust have far more; on a small machine, give it that much.
- It does not wipe the bytes you keep: the ones a secret key was read from, a seed, a share. Wipe them with `wipe` when you no longer need them.
- Without the feature `alloc` there is no heap, and a `SecretKey` that moves leaves its bytes where it was. `SecretKey::read_into` reads a key straight where it will stay: [examples/sign_and_verify.rs](examples/sign_and_verify.rs) shows it. The modules have the same way for what they give back, in the functions whose name ends with `_into`.
- The crate has no `unsafe` code, so it cannot order a wipe that the compiler must keep. A test looks at the stack, the registers and the heap, at six levels of optimisation, to see that it is there ([wiping-test](wiping-test/tests/stack.rs), a package of its own, since it reads memory through pointers).
- The time of signing is written not to depend on the secret. A trial compares the time of two kinds of secret, for one key and for each module: it finds no difference, and finds the one put there on purpose. The compiler and the processor have the last word, so run it on yours: `cargo test --release --test constant_time -- --ignored --nocapture`. Another test runs with the others: it reads the machine code of the functions that secrets go through, for x86-64 and for 64-bit ARM, and accepts no jump and no address that follows a secret ([tests/machine_code.rs](tests/machine_code.rs)).

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play api-tokens` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| give the tokens of an API | [api-tokens](https://bitcoin2050.org/cookbook/p521-schnorr/api-tokens/) |
| make a key that nobody ever has | [make-key-together](https://bitcoin2050.org/cookbook/p521-schnorr/make-key-together/) |
| sell a file to a stranger | [sell-a-file](https://bitcoin2050.org/cookbook/p521-schnorr/sell-a-file/) |
| sign a message, and verify it | [sign-messages](https://bitcoin2050.org/cookbook/p521-schnorr/sign-messages/) |
| sign one contract, both of you | [sign-together](https://bitcoin2050.org/cookbook/p521-schnorr/sign-together/) |
| sign what a fleet of sensors measures | [signed-readings](https://bitcoin2050.org/cookbook/p521-schnorr/signed-readings/) |
| let two out of three people sign | [two-of-three](https://bitcoin2050.org/cookbook/p521-schnorr/two-of-three/) |

It is also in [ward-orders](https://bitcoin2050.org/cookbook/trades/ward-orders/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

One command builds the crate and checks it, in Docker, which is all it needs:

```sh
git clone https://github.com/bitcoin-2050/p521-schnorr-rs && cd p521-schnorr-rs
./reproduce.sh --quick
```

On two cores of a 64-bit ARM processor, it takes about three minutes, and a few more the first time, to build its image. It prints this:

```text
check                                                      result    count                      time
tests, optimised, against OpenSSL                          passed    307 tests                  44 s
tests, without a heap                                      passed    282 tests                  39 s
the signatures published with the draft                    passed    13 tests                    0 s
the stack that each work takes, less than what is cleaned  passed    34 tests                    5 s
keys, signatures and batches, against Python               passed    10 cases                    4 s
tweaked keys, against Python                               passed    10 cases                    7 s
derived keys, against Python                               passed    10 cases                    4 s
joint signatures (MuSig2), against Python                  passed    10 cases                   24 s
adaptor signatures, against Python                         passed    10 cases                    7 s
threshold signatures (FROST), against Python               passed    10 cases                   22 s
the comparison of two programs, on stand-ins               passed    5 tests                     0 s
the version in Python, against the vectors of RFC 9591     passed    13 values                   0 s
Rust against C, answer for answer                          passed    17,463 answers             17 s
the tests of this command itself                           passed    22 tests                    1 s
each fault to plant finds the text it changes              passed    118 faults                  0 s

15 checks in 2 min 54 s: all passed.
```

The command fails if one line fails. The compilers are at fixed versions, and once the image is built, nothing more is downloaded. The full output of each line stays in `reproduce-results`, and what each one runs is in [reproduce/checks.py](reproduce/checks.py). The stand-ins are two small programs, one of which lies: the comparison has to see it.

- `./reproduce.sh` runs everything, in one to two hours on four cores: the planted faults, the fuzzers, and more drawn cases of each kind of signature too.
- `./reproduce.sh --only fuzzing` runs what holds this word in its name.
- `DOCKER_DEFAULT_PLATFORM=linux/amd64 ./reproduce.sh --quick` runs it on x86-64, and `linux/arm64` on ARM. Docker emulates the processor you do not have, and takes longer.
- `./reproduce.sh --here` does without Docker, with the tools of your machine: a warning of theirs is only shown in the output, where the image takes it for an error. It downloads RFC 9591 and the signatures published with the draft first, as the image does.
- The line `Rust against C` needs the C library, [bitcoin2050-p521-schnorr](https://github.com/bitcoin-2050/p521-schnorr): `C_LIBRARY=<its folder> ./reproduce.sh --quick`.

The tests alone: as they are, without a heap, then what stays of a secret in memory:

```sh
cargo test --release
cargo test --release --no-default-features
(cd wiping-test && cargo test --release --all-features)
```

They cover the five modules, whatever the features you ask for. They compare the crate with OpenSSL: they need its library and its headers (tried with versions 3.5 and 4.1), and `pkg-config` to find them. The crate itself needs none of it.

[tests/plant_faults.py](tests/plant_faults.py) checks the tests themselves: it plants faults in a copy, one at a time, and a test must fail for each.

To read the code, start with [src/draft.rs](src/draft.rs), the tags and the profile of the draft, then [src/verify.rs](src/verify.rs) and [src/encoding.rs](src/encoding.rs): what comes from someone else goes through these two. [src/sign.rs](src/sign.rs) is what touches a secret, [src/batch.rs](src/batch.rs) the batch, [src/field.rs](src/field.rs) and [src/scalar.rs](src/scalar.rs) the arithmetic. Each module has the name of its feature.

## How it was checked

- the field, the scalars, the points, the keys, the signatures and the verdicts are compared with OpenSSL, on 10,000 to 100,000 drawn cases for each operation, and SHAKE256 for every length up to three blocks, in every run of the tests;
- a second version of the scheme, in Python, written from the text of the draft, made the 64 keys and signatures of [tests/data](tests/data/README.md): the crate gives the same bytes;
- the C library of the same name gives the same answer to 14,224,491 requests drawn at random, 3,771,338 of them refusals, the five modules included (`examples/differential_oracle`);
- 1,715,442 inputs made by a fuzzer for the verification, judged by the crate and by OpenSSL: no difference; 2,498,785 for the modules: no panic, and no rule broken. These are short runs, 25 minutes in all;
- the stack, the registers of the processor and the freed memory are searched for each secret and for what is computed from it, at six levels of optimisation, with and without a heap: nothing is left;
- the timing trial, 100,000 measurements for each operation, on 64-bit ARM and on x86-64: no alarm for the making of a key, `k G`, the response, signing, nor any step of the five modules, and the difference put there on purpose is seen each time;
- 118 faults planted in the code one at a time, such as a reserved bit let through or a nonce kept after a refusal, are all caught by the tests: [tests/plant_faults.py](tests/plant_faults.py);
- the signatures published with the draft are accepted, and the one made by a single key is reproduced ([tests/draft_vectors](tests/draft_vectors/README.md)).

The verification is proved by machine, in Lean. `PublicKey::from_bytes` then `PublicKey::verify` accept exactly the signatures that draft 6 accepts, and never panic, whatever the bytes given as a key, the message and the bytes given as a signature. The proof goes through every function they call, the field, SHAKE256, the points and the product `s G - e P` with the table of the crate included. Signing, the making of keys, the batch, the modules `tweak`, `derivation`, `musig2`, `adaptor` and `frost`, and the time that the code takes are tested; no proof speaks of the machine code. The proofs are in [bitcoin2050-p521-schnorr-proofs](https://github.com/bitcoin-2050/p521-schnorr-proofs), with the command that replays them.

The tests pass on Linux and macOS on 64-bit ARM, and on Linux and Windows on x86-64.

## The draft

A signature is the point R of its nonce, then its number s: a first byte, the 65 low bytes of the x of R, and the 65 low bytes of s, the highest first. In the first byte, the bit 7 says whether the y of R is odd, the bit 0 is the highest bit of x, the bit 1 the highest bit of s, and the others are zero. A public key is written as R is, on 66 bytes: a first byte with the same two bits, 7 and 0, then the 65 low bytes of x.

The format is the profile `libp521/v6`, at commit [`88cba2909059b9b554085a8a4d6020663c1f728e`](https://github.com/Roasbeef/libp521/blob/88cba2909059b9b554085a8a4d6020663c1f728e/docs/wiki/specs/packed.md). Draft 6 changes the way a nonce is drawn. Two drafts never accept each other's signatures. `DRAFT` gives the number this version follows.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. MIT: keep the LICENSE file if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
