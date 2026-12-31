# Changelog

Versions follow [semantic versioning](https://semver.org). A new draft of libp521 that changes a key or a signature is a new major version here.

## 1.0.0

First version. Schnorr signatures on the curve P-521, as draft 6 of libp521 writes them, profile `libp521/v6` (Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e).

- Read a secret key of 66 random bytes and get its public key: `SecretKey::from_bytes`, `public_key`.
- Keep a secret key, `write_to`, or read it in a place of yours that nothing else copies, `read_into`.
- Sign a message, with 32 fresh random bytes; the signature, 131 bytes, is verified before it is given: `SecretKey::sign`.
- Read a public key of 66 bytes and verify a signature, with an exact reason for each refusal: `PublicKey::verify`, `VerificationError`.
- Verify many signatures at once, with the feature `alloc`, on by default: `verify_batch`, `BatchItem`.
- Be told when the processor or the memory failed, instead of being given a wrong key or a wrong signature: `ComputationFault`.
- Wipe secret bytes of yours with `wipe`. The crate wipes its own keys when they are dropped.
- Read the draft that the crate follows: `DRAFT`.
- Runs without an operating system, and without a heap when `alloc` is off.

### Five modules, off by default

- `tweak`: a key that commits to data, `commit` and `verify_commitment`, or to which a number is added, `add_raw_tweak`. A format of our own.
- `derivation`: a tree of keys from one seed, by paths of normal and hardened indexes: `ExtendedSecretKey`, `ExtendedPublicKey`, `ChildIndex`.
- `derivation`: watch the normal children with public keys alone, and name a key by a hash of it, `key_identifier`.
- `musig2`: one ordinary signature made by several keys together, all of them needed: `Group`, `SecretNonce`, `Session`.
- `musig2`: nonces drawn before the message or the group is known, `NoncePurpose`, and the member who made a signature fail, `verify_share`.
- `adaptor`: a signature locked to a secret, `presign`; the secret opens it, `complete`, and the signature reveals the secret, `extract`.
- `frost`: a key shared by a dealer, `deal_share`, and an ordinary signature by enough of its members: `Group`, `KeyShare`, `Session`.
- `frost`: a key made by its members with no dealer, each one proving that it has its part: `Creation`, `prove_possession`. RFC 9591, a format of our own.
- Open the arithmetic for tests and measures, not for programs, with the feature `hazmat`.

### Where it runs

- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code.
