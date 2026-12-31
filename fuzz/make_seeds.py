# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes the first inputs of the fuzz targets, from the vectors of the tests.

Usage: python3 fuzz/make_seeds.py <output directory>

`verify` in this directory is for fuzz_verify: for each vector whose message fits in 255 bytes, one input that
verifies its signature and one that signs with its secret key. `modules` is for fuzz_modules: one input for each
vector that its structures can hold. The layouts are in the two targets.
"""

import pathlib
import sys

VECTOR_FOLDER = pathlib.Path(__file__).resolve().parent.parent / "tests" / "data"
LONGEST_MESSAGE = 255
EMPTY_FIELD = "-"
KEY_BYTES = 66


def bytes_of(field):
    return b"" if field == EMPTY_FIELD else bytes.fromhex(field)


def vectors(file_name):
    """(name, values) for each line of a file."""
    for line in (VECTOR_FOLDER / file_name).read_text(encoding="ascii").splitlines():
        if not line.startswith("#"):
            name, *fields = line.split()
            yield name, [bytes_of(field) for field in fields]


def verification_seeds():
    for name, (secret, _auxiliary, message, public_key, signature) in vectors("signatures.txt"):
        if len(message) <= LONGEST_MESSAGE:
            length_and_message = bytes([len(message)]) + message
            yield f"verify-{name}", b"\x00" + public_key + length_and_message + signature
            yield f"sign-{name}", b"\x01" + secret + length_and_message


def references():
    """The references of the tests, to compute the public keys that the vectors leave out."""
    sys.path.insert(0, str(VECTOR_FOLDER.parent / "differential"))
    import reference
    import reference_frost
    return reference, reference_frost


def halves(joined, size):
    return [joined[start:start + size] for start in range(0, len(joined), size)]


def module_seeds():
    reference, reference_frost = references()
    for name, (_seed, _path, secret_key, public_key) in vectors("derivations.txt"):
        yield f"{name}-secret", b"\x00" + secret_key
        yield f"{name}-public", b"\x00" + public_key
    for name, (_key, _auxiliary, message, _secret, public_key, point, presignature, signature) in vectors(
            "adaptor_signatures.txt"):
        yield f"adaptor-{name}", b"\x01" + public_key + point + presignature + signature + message
    for name, (_modes, secrets, _fresh, tweaks, message, _key, nonces, shares, _signature) in vectors(
            "joint_signatures.txt"):
        if len(secrets) == 2 * KEY_BYTES and not tweaks:
            keys = b"".join(map(reference.public_key_of, halves(secrets, KEY_BYTES)))
            yield name, b"\x02" + keys + nonces + shares + message
    for name, (dealer_keys, identifiers, _fresh, message, _hash, secret_shares, nonces, shares, _signature) in vectors(
            "threshold_signatures.txt"):
        numbers = [int.from_bytes(number, "big") for number in halves(identifiers, 2)]
        if len(dealer_keys) == 2 * KEY_BYTES and len(numbers) == 2 and max(numbers) < 256:
            points = b"".join(map(reference.public_key_of, halves(dealer_keys, KEY_BYTES)))
            yield name, (b"\x03" + points + secret_shares[:KEY_BYTES] + bytes(numbers) + nonces + shares + message)
    for name, (context, threshold, member_keys, _auxiliaries, proofs, _commitment, _transcript, _shares) in vectors(
            "key_creations.txt"):
        if threshold == b"\x02" and len(member_keys) == 4 * KEY_BYTES:
            keys = halves(member_keys, KEY_BYTES)
            points = b"".join(map(reference.public_key_of, keys))
            dealt = reference_frost.deal(keys[:2], 1) + reference_frost.deal(keys[2:], 1)
            yield name, b"\x04" + context + points + proofs + dealt


def write(folder, seeds):
    folder.mkdir(parents=True, exist_ok=True)
    count = 0
    for name, content in seeds:
        (folder / name).write_bytes(content)
        count += 1
    print(f"{count} inputs in {folder}")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    output = pathlib.Path(sys.argv[1])
    write(output / "verify", verification_seeds())
    write(output / "modules", module_seeds())


if __name__ == "__main__":
    main()
