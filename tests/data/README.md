# Where these vectors come from

The scheme was written a second time in Python, from the text of draft 6 of libp521: `reference.py`, in `tests/differential` of the C library `bitcoin2050-p521-schnorr`. It made these files, from SHAKE256 of fixed labels, so it gives the same files again.

| File | Lines | Fields of a line |
| --- | ---: | --- |
| `signatures.txt` | 64 | name, secret key, auxiliary bytes, message, public key, signature |
| `signatures_of_draft_5.txt` | 64 | the same, signed as draft 5 did: draft 6 refuses these signatures |
| `hashes.txt` | 9 | tag, output, first field, second field |
| `tweaks.txt` | 32 | name, secret of the internal key, data, internal key, committed key, its secret |
| `derivations.txt` | 36 | name, seed, path (4 bytes for each index), extended secret key, extended public key |
| `joint_signatures.txt` | 16 | name, modes, secret keys, random bytes, numbers added, message, joint key, public nonces, shares, signature |
| `adaptor_signatures.txt` | 24 | name, secret key, auxiliary bytes, message, adaptor secret, public key, adaptor point, pre-signature, signature |
| `threshold_signatures.txt` | 12 | name, dealer keys, identifiers (2 bytes each), random bytes, message, hash of the group, secret shares, public nonces, shares, signature |
| `key_creations.txt` | 6 | name, context, threshold (1 byte), keys of the members, auxiliary bytes, proofs, commitment of the group, transcript, secret shares |

Bytes are hexadecimal, `-` is an empty field. `signatures.txt` begins with the smallest and the largest secret keys, then messages around the blocks of 136 bytes of SHAKE256.

In the files of the signatures by several people and of the keys created together, a field holds the values of all the members one after the other. A mode is a letter: what the member knew when it drew its nonce, `m` the message, `g` the group only, `k` nothing but its key.

**Every secret key here is known to the world. Never use one.**

`signatures_of_draft_5.txt` comes from the same program, when it followed draft 5.

These files are never edited to make a test pass. A new draft gets new files.
