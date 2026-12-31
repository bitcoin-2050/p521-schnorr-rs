# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Checks reference_frost.py against RFC 9591, which has no vector for P-521: the same functions, with the suite
FROST(P-256, SHA-256) of the RFC in the place of ours, must give the values of its appendix E.4.

  curl -O https://www.rfc-editor.org/rfc/rfc9591.txt
  python3 check_frost_against_rfc.py rfc9591.txt
"""

import hashlib
import re
import sys

import reference
import reference_frost

CONTEXT = b"FROST-P256-SHA256-v1"
PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
GENERATOR = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
             0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


# ---- The suite of section 6.4.

def expand_message(message, domain, length):
    """expand_message_xmd of RFC 9380, section 5.3.1, with SHA-256."""
    domain += bytes([len(domain)])
    first = hashlib.sha256(bytes(64) + message + length.to_bytes(2, "big") + b"\0" + domain).digest()
    block, output = hashlib.sha256(first + b"\1" + domain).digest(), b""
    for count in range(2, 10):
        output += block
        mixed = bytes(left ^ right for left, right in zip(first, block))
        block = hashlib.sha256(mixed + bytes([count]) + domain).digest()
    return output[:length]


def hash_to_scalar(name, message):
    return int.from_bytes(expand_message(message, CONTEXT + name, 48), "big") % ORDER


def number_bytes(number):
    return number.to_bytes(32, "big")


def encode_point(point):
    return bytes([2 + (point[1] & 1)]) + number_bytes(point[0])


def decode_point(encoding):
    x_coordinate = int.from_bytes(encoding[1:], "big")
    square = (x_coordinate**3 - 3 * x_coordinate + CURVE_B) % PRIME
    y_coordinate = pow(square, (PRIME + 1) // 4, PRIME)
    if y_coordinate**2 % PRIME != square:
        raise ValueError("not a point")
    return x_coordinate, y_coordinate if y_coordinate & 1 == encoding[0] & 1 else PRIME - y_coordinate


def use_the_suite_of_the_rfc():
    reference.P, reference.B = PRIME, CURVE_B
    reference.challenge = lambda nonce, key, message: hash_to_scalar(b"chal", nonce + key + message)
    reference.read_public_key = decode_point
    reference.verify = lambda public_key, message, signature: None
    frost = reference_frost
    frost.G, frost.N = GENERATOR, ORDER
    frost.number_bytes, frost.encode_point = number_bytes, encode_point
    frost.read_nonce_point = lambda place, encoding: decode_point(encoding)
    frost.join_signature = lambda nonce_point, response: nonce_point + response
    frost.hash_1 = lambda message: hash_to_scalar(b"rho", message)
    frost.hash_3 = lambda message: hash_to_scalar(b"nonce", message)
    frost.hash_4 = lambda message: hashlib.sha256(CONTEXT + b"msg" + message).digest()
    frost.hash_5 = lambda message: hashlib.sha256(CONTEXT + b"com" + message).digest()


# ---- The vectors.

def read_vectors(path):
    """{name: bytes} of the last appendix E.4 of the text."""
    with open(path, encoding="utf-8") as text_file:
        text = text_file.read()
    start = text.rindex("E.4.  FROST(P-256, SHA-256)")
    section = text[start:text.index("E.5.  FROST(secp256k1, SHA-256)", start)]
    section = re.sub(r"\n+[^\n]*\[Page \d+\]\n\f?[^\n]*\n+", "\n", section)
    values = {}
    for name, value in re.findall(r"^   ([A-Za-z][\w \[\]]*): ([0-9a-f]+(?:\n   [0-9a-f]+(?=\n))*)", section, re.M):
        digits = re.sub(r"\s", "", value)
        if len(digits) % 2 == 0:
            values[name] = bytes.fromhex(digits)
    return values


def check(name, ours, theirs):
    if ours != theirs:
        sys.exit(f"DIFFERENCE in {name}:\n  ours:    {ours.hex()}\n  the RFC: {theirs.hex()}")
    print(f"ok {name}")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    use_the_suite_of_the_rfc()
    values, frost = read_vectors(sys.argv[1]), reference_frost
    dealer_keys = [values["group_secret_key"], values["share_polynomial_coefficients[1]"]]
    commitment = [encode_point(reference.multiply(int.from_bytes(key, "big"), GENERATOR)) for key in dealer_keys]
    check("group_public_key", commitment[0], values["group_public_key"])
    for identifier in (1, 2, 3):
        check(f"P{identifier} participant_share", frost.deal(dealer_keys, identifier),
              values[f"P{identifier} participant_share"])
    signers, fresh = [], {}
    for identifier in (1, 3):
        own = f"P{identifier} "
        fresh[identifier] = values[own + "hiding_nonce_randomness"] + values[own + "binding_nonce_randomness"]
        numbers, public_nonce = frost.draw_nonce(values[own + "participant_share"], fresh[identifier])
        check(own + "nonces", b"".join(map(number_bytes, numbers)),
              values[own + "hiding_nonce"] + values[own + "binding_nonce"])
        check(own + "nonce commitments", public_nonce,
              values[own + "hiding_nonce_commitment"] + values[own + "binding_nonce_commitment"])
        signers.append((identifier, public_nonce))
    session = frost.Session(commitment, signers, values["message"])
    shares = []
    for place, (identifier, _) in enumerate(signers):
        own = f"P{identifier} "
        check(own + "binding_factor", number_bytes(session.binding_factors[place]), values[own + "binding_factor"])
        secret_share = values[own + "participant_share"]
        shares.append(session.sign(identifier, secret_share, fresh[identifier]))
        check(own + "sig_share", shares[-1], values[own + "sig_share"])
        session.verify_share(place, shares[-1])
    check("sig", session.combine(shares), values["sig"])


if __name__ == "__main__":
    main()
