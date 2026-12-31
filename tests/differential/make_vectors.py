# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes the files of tests/data with reference.py and the references of the modules.

  python3 make_vectors.py <folder of the data>

Every secret below is known to the world: never use one.
"""

import hashlib
import os
import sys

import reference
import reference_adaptor
import reference_derivation
import reference_frost
import reference_musig2
import reference_tweak

HEADER = "# Made by tests/differential/make_vectors.py, draft {draft} of libp521. See README.md.\n"


def stream(label, length):
    """Bytes that anyone can compute again."""
    return hashlib.shake_256(b"bitcoin2050 p521-schnorr vectors " + label.encode()).digest(length)


def secret_of(label):
    return reference.number_bytes(int.from_bytes(stream(label, 80), "big") % (reference.N - 1) + 1)


def signing_cases():
    """(name, secret, auxiliary, message): the edges first, then drawn cases."""
    zeroes = bytes(32)
    yield "smallest-secret", reference.number_bytes(1), zeroes, b""
    yield "secret-two-is-even", reference.number_bytes(2), zeroes, b"a"
    yield "largest-secret", reference.number_bytes(reference.N - 1), zeroes, b"message"
    yield "second-largest-secret", reference.number_bytes(reference.N - 2), b"\xff" * 32, b"message"
    yield "high-bit-secret", reference.number_bytes(2**520), stream("aux high", 32), stream("message high", 32)
    yield "secret-of-all-ones-below-the-order", reference.number_bytes(2**520 - 1), zeroes, bytes(1)
    # Messages around the blocks of 136 bytes of SHAKE256.
    for length in (1, 31, 32, 33, 64, 135, 136, 137, 271, 272, 273, 1000):
        label = f"message-of-{length}"
        yield label, secret_of(label), stream(label + " aux", 32), stream(label + " message", length)
    for number in range(46):
        label = f"drawn-{number}"
        yield label, secret_of(label), stream(label + " aux", 32), stream(label + " message", 32)


def field(data):
    return data.hex() or "-"


def write_signatures(path):
    with open(path, "w", encoding="ascii") as output:
        output.write(HEADER.format(draft=reference.DRAFT))
        output.write("# name secret auxiliary message public_key signature, in hexadecimal, - for no byte\n")
        for name, secret, auxiliary, message in signing_cases():
            public_key = reference.public_key_of(secret)
            signature = reference.sign(secret, message, auxiliary)
            reference.verify(public_key, message, signature)
            output.write(" ".join([name] + [field(x) for x in (secret, auxiliary, message, public_key, signature)]))
            output.write("\n")


def write_hashes(path):
    with open(path, "w", encoding="ascii") as output:
        output.write(HEADER.format(draft=reference.DRAFT))
        output.write("# tag output field1 field2: D(length of output, tag, field1, field2)\n")
        for length in (0, 1, 65, 66, 67, 135, 136, 137, 400):
            first, second = stream(f"first {length}", length), stream(f"second {length}", 40)
            output_length = 32 + length
            digest = reference.expand(output_length, b"test/tag", first, second)
            output.write(" ".join(["test/tag", field(digest), field(first), field(second)]) + "\n")


def tweak_cases():
    """(name, secret of the internal key, data)."""
    yield "no-data", reference.number_bytes(1), b""
    yield "largest-secret", reference.number_bytes(reference.N - 1), b"data"
    for length in (1, 32, 64, 66, 135, 136, 137, 500):
        label = f"data-of-{length}"
        yield label, secret_of("tweak " + label), stream("tweak " + label, length)
    for number in range(22):
        label = f"drawn-{number}"
        yield label, secret_of("tweak " + label), stream("tweak " + label, 32)


def write_tweaks(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, from docs/tweak.md. See README.md.\n")
        output.write("# name internal_secret data internal_key committed_key committed_secret\n")
        for name, secret, data in tweak_cases():
            internal_key = reference.public_key_of(secret)
            committed_key = reference_tweak.public_key_commit(internal_key, data)
            committed_secret = reference_tweak.secret_key_commit(secret, data)
            if reference.public_key_of(committed_secret) != committed_key:
                raise AssertionError(name)
            fields = (secret, data, internal_key, committed_key, committed_secret)
            output.write(" ".join([name] + [field(x) for x in fields]) + "\n")


HARDENED = reference_derivation.HARDENED
DERIVATION_PATHS = [
    [], [0], [1], [HARDENED - 1], [HARDENED], [2**32 - 1], [HARDENED + 44, HARDENED, HARDENED, 0, 7],
    [HARDENED + 7, 42, 17], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
]


def write_derivations(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, draft 6 of libp521. See README.md.\n")
        output.write("# name seed path extended_secret_key extended_public_key; a path is 4 bytes for each index\n")
        for number, seed_length in enumerate((32, 33, 48, 64)):
            seed = stream(f"seed {number}", seed_length)
            root = reference_derivation.root_of_seed(seed)
            for place, indexes in enumerate(DERIVATION_PATHS):
                node = reference_derivation.walk(root, indexes)
                path_bytes = b"".join(index.to_bytes(4, "big") for index in indexes)
                fields = (seed, path_bytes, reference_derivation.write(node),
                          reference_derivation.write(reference_derivation.public_side(node)))
                output.write(" ".join([f"seed-{number}-path-{place}"] + [field(x) for x in fields]) + "\n")


# For each session: a letter for each member, by what it knew when it drew its nonce ("m" the message, "g" the
# group only, "k" nothing but its key), the numbers added to the joint key, and the length of the message.
JOINT_SESSIONS = [
    ("mm", 0, 32), ("gg", 0, 32), ("kk", 0, 32), ("km", 2, 32), ("mg", 1, 0), ("gk", 1, 1),
    ("mmm", 0, 32), ("kgm", 1, 100), ("mkg", 3, 32), ("gmmk", 0, 136), ("kkkk", 2, 32), ("mmmmm", 1, 32),
    ("gkmgk", 0, 200), ("mmmmmm", 0, 32), ("kgmkgm", 1, 32), ("mmmmmmm", 0, 32),
]


def write_joint_signatures(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, draft 6 of libp521. See README.md.\n")
        output.write("# name modes secret_keys fresh_bytes tweaks message joint_key public_nonces shares signature\n")
        for number, (modes, tweak_count, message_length) in enumerate(JOINT_SESSIONS):
            secrets = [secret_of(f"joint {number} secret {place}") for place in range(len(modes))]
            fresh = [stream(f"joint {number} fresh {place}", 32) for place in range(len(modes))]
            tweaks = [secret_of(f"joint {number} tweak {place}") for place in range(tweak_count)]
            message = stream(f"joint {number} message", message_length)
            keys = [reference.public_key_of(secret) for secret in secrets]
            contexts = {"m": (keys, tweaks, message), "g": (keys, tweaks, None), "k": (None, (), None)}
            drawn = [reference_musig2.draw_nonce(secret, contexts[mode], seed)[1]
                     for mode, secret, seed in zip(modes, secrets, fresh)]
            group = reference_musig2.Group(keys, tweaks)
            session = reference_musig2.Session(group, drawn, message)
            shares = [session.sign_share(secret, secret, contexts[mode], seed)
                      for mode, secret, seed in zip(modes, secrets, fresh)]
            fields = (modes.encode("ascii"), b"".join(secrets), b"".join(fresh), b"".join(tweaks), message,
                      group.public_key, b"".join(drawn), b"".join(shares), session.combine(shares))
            output.write(" ".join([f"joint-{number}"] + [field(x) for x in fields]) + "\n")


def adaptor_cases():
    """(name, secret key, auxiliary, message, adaptor secret): the edges first, then drawn cases."""
    edges = [("one", 1), ("two", 2), ("largest", reference.N - 1)]
    for name, number in edges:
        yield f"{name}-locks", secret_of(f"adaptor {name}"), bytes(32), b"message", reference.number_bytes(number)
        yield f"{name}-signs", reference.number_bytes(number), bytes(32), b"message", secret_of(f"adaptor {name} t")
    for number, length in enumerate([0, 1, 32, 64, 135, 136, 137, 300] + [32] * 10):
        label = f"adaptor {number}"
        yield (f"drawn-{number}", secret_of(label), stream(label + " auxiliary", 32), stream(label + " message", length),
               secret_of(label + " t"))


def write_adaptor_signatures(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, draft 6 of libp521. See README.md.\n")
        output.write("# name secret_key auxiliary message adaptor_secret public_key adaptor_point presignature signature\n")
        for name, secret, auxiliary, message, adaptor_secret in adaptor_cases():
            public_key = reference.public_key_of(secret)
            adaptor_point = reference.public_key_of(adaptor_secret)
            presignature = reference_adaptor.presign(secret, message, adaptor_point, auxiliary)
            signature = reference_adaptor.complete(public_key, message, adaptor_secret, presignature)
            if reference_adaptor.extract(adaptor_point, presignature, signature) != adaptor_secret:
                raise AssertionError(name)
            fields = (secret, auxiliary, message, adaptor_secret, public_key, adaptor_point, presignature, signature)
            output.write(" ".join([name] + [field(x) for x in fields]) + "\n")


# For each signature by some of the members: the threshold, the identifiers of the signers, the length of the
# message.
THRESHOLD_SESSIONS = [
    (2, (1, 2), 32), (2, (1, 3), 32), (2, (2, 3), 0), (2, (1, 2, 3), 32), (2, (300, 40000), 1),
    (2, (65534, 65535), 32), (3, (1, 2, 3), 32), (3, (1, 4, 5), 100), (3, (2, 3, 5, 7), 32),
    (4, (5, 6, 7, 8, 9), 200), (5, (1, 2, 3, 4, 5), 136), (7, (1, 10, 100, 1000, 10000, 60000, 65535), 32),
]


def write_threshold_signatures(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, from docs/frost.md and RFC 9591. See README.md.\n")
        output.write("# name dealer_keys identifiers fresh_bytes message group_hash secret_shares public_nonces shares "
                     "signature; an identifier is 2 bytes\n")
        for number, (threshold, identifiers, message_length) in enumerate(THRESHOLD_SESSIONS):
            label = f"threshold {number}"
            dealer_keys = [secret_of(f"{label} key {place}") for place in range(threshold)]
            commitment = [reference.public_key_of(key) for key in dealer_keys]
            secret_shares = [reference_frost.deal(dealer_keys, identifier) for identifier in identifiers]
            fresh = [stream(f"{label} fresh {identifier}", 64) for identifier in identifiers]
            message = stream(f"{label} message", message_length)
            nonces = [reference_frost.draw_nonce(share, seed)[1] for share, seed in zip(secret_shares, fresh)]
            session = reference_frost.Session(commitment, list(zip(identifiers, nonces)), message)
            shares = [session.sign(identifier, share, seed)
                      for identifier, share, seed in zip(identifiers, secret_shares, fresh)]
            identifier_bytes = b"".join(identifier.to_bytes(2, "big") for identifier in identifiers)
            fields = (b"".join(dealer_keys), identifier_bytes, b"".join(fresh), message,
                      reference_frost.group_hash(commitment), b"".join(secret_shares), b"".join(nonces),
                      b"".join(shares), session.combine(shares))
            output.write(" ".join([f"threshold-{number}"] + [field(x) for x in fields]) + "\n")


# For each key created together: the threshold and the number of members.
CREATIONS = [(2, 2), (2, 3), (3, 3), (2, 5), (3, 4), (3, 5)]


def write_key_creations(path):
    with open(path, "w", encoding="ascii") as output:
        output.write("# Made by tests/differential/make_vectors.py, from docs/frost.md. See README.md.\n")
        output.write("# name context threshold member_keys auxiliaries proofs group_commitment transcript secret_shares; "
                     "the threshold is 1 byte\n")
        for number, (threshold, member_count) in enumerate(CREATIONS):
            label = f"creation {number}"
            terms = (stream(f"{label} context", 32), threshold, member_count)
            identifiers = range(1, member_count + 1)
            keys = [[secret_of(f"{label} member {member} key {place}") for place in range(threshold)]
                    for member in identifiers]
            auxiliaries = [stream(f"{label} auxiliary {member}", 32) for member in identifiers]
            contributions = [([reference.public_key_of(key) for key in own_keys],
                              reference_frost.prove_possession(terms, member, own_keys, auxiliary))
                             for member, own_keys, auxiliary in zip(identifiers, keys, auxiliaries)]
            creation = reference_frost.Creation(terms, contributions)
            secret_shares = [creation.finish(member, [reference_frost.deal(own_keys, member) for own_keys in keys],
                                             [creation.transcript] * member_count) for member in identifiers]
            fields = (terms[0], bytes([threshold]), b"".join(b"".join(own_keys) for own_keys in keys),
                      b"".join(auxiliaries), b"".join(proof for _, proof in contributions),
                      b"".join(creation.group_commitment), creation.transcript, b"".join(secret_shares))
            output.write(" ".join([f"creation-{number}"] + [field(x) for x in fields]) + "\n")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    write_signatures(os.path.join(sys.argv[1], "signatures.txt"))
    write_hashes(os.path.join(sys.argv[1], "hashes.txt"))
    write_tweaks(os.path.join(sys.argv[1], "tweaks.txt"))
    write_derivations(os.path.join(sys.argv[1], "derivations.txt"))
    write_joint_signatures(os.path.join(sys.argv[1], "joint_signatures.txt"))
    write_adaptor_signatures(os.path.join(sys.argv[1], "adaptor_signatures.txt"))
    write_threshold_signatures(os.path.join(sys.argv[1], "threshold_signatures.txt"))
    write_key_creations(os.path.join(sys.argv[1], "key_creations.txt"))


if __name__ == "__main__":
    main()
