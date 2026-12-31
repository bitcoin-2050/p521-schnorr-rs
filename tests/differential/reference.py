# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The scheme written a second time, from its text, with Python's own integers and SHAKE256.

It shares nothing with the C code: no limbs, no tables, no fast formulas. It is slow, it is not
constant-time, and it must never sign for real. It makes the vectors of tests/data and judges the
library in compare_with_reference.py.

Source: Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e, docs/wiki/specs/packed.md
(draft 6). Curve: SEC 2 v2.0, section 2.6.1.
"""

import hashlib

DRAFT = 6
PROFILE = b"libp521/v6"

P = 2**521 - 1
A = -3
B = int("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1"
        "bf073573df883d2c34f1ef451fd46b503f00", 16)
G = (int("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ff"
         "a8de3348b3c1856a429bf97e7e31c2e5bd66", 16),
     int("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad"
         "0761353c7086a272c24088be94769fd16650", 16))
N = int("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5"
        "d03bb5c9b8899c47aebb6fb71e91386409", 16)

NUMBER_BYTES = 66
CHALLENGE_BYTES = 32
SIGNATURE_BYTES = 131


class Refusal(Exception):
    """A refusal, with the name the C header gives it, without its prefix."""


# ---- Points: None is infinity.

def add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0]:
        if (left[1] + right[1]) % P == 0:
            return None
        slope = (3 * left[0] ** 2 + A) * pow(2 * left[1], -1, P) % P
    else:
        slope = (right[1] - left[1]) * pow(right[0] - left[0], -1, P) % P
    x_coordinate = (slope * slope - left[0] - right[0]) % P
    return x_coordinate, (slope * (left[0] - x_coordinate) - left[1]) % P


def multiply(scalar, point):
    result = None
    while scalar > 0:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


# ---- Bytes.

def number_bytes(number):
    return number.to_bytes(NUMBER_BYTES, "big")


def encode_point(point):
    return number_bytes(point[0] + ((point[1] & 1) << 527))


def decode_point(encoding, names):
    """`names` are the refusals of a coordinate too large and of a point off the curve."""
    number = int.from_bytes(encoding, "big")
    parity = number >> 527
    x_coordinate = number & ((1 << 527) - 1)
    if x_coordinate >= P:
        raise Refusal(names[0])
    square = (x_coordinate ** 3 + A * x_coordinate + B) % P
    y_coordinate = pow(square, (P + 1) // 4, P)
    if y_coordinate * y_coordinate % P != square:
        raise Refusal(names[1])
    if y_coordinate & 1 != parity:
        y_coordinate = P - y_coordinate
    return x_coordinate, y_coordinate


def read_public_key(encoding):
    if len(encoding) != NUMBER_BYTES:
        raise Refusal("PUBLIC_KEY_WRONG_LENGTH")
    if encoding[0] & 0x7e:
        raise Refusal("PUBLIC_KEY_RESERVED_BITS_SET")
    return decode_point(encoding, ("PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME", "PUBLIC_KEY_NOT_ON_CURVE"))


def read_secret_key(encoding):
    if len(encoding) != NUMBER_BYTES:
        raise Refusal("SECRET_KEY_WRONG_LENGTH")
    secret = int.from_bytes(encoding, "big")
    if secret >= N:
        raise Refusal("SECRET_KEY_NOT_BELOW_ORDER")
    if secret == 0:
        raise Refusal("SECRET_KEY_ZERO")
    return secret


# ---- Hashes.

def framed(field):
    return len(field).to_bytes(8, "big") + field


def expand(length, tag, *fields):
    text = framed(PROFILE) + framed(b"SHAKE256") + framed(tag) + length.to_bytes(8, "big")
    for field in fields:
        text += framed(field)
    return hashlib.shake_256(text).digest(length)


def scalar_from_draw(draw):
    """The low 521 bits of the draw, modulo n."""
    return int.from_bytes(draw, "big") % 2**521 % N


def challenge(nonce_point, public_key, message):
    return int.from_bytes(expand(CHALLENGE_BYTES, b"schnorr/challenge", nonce_point, public_key, message), "big")


# ---- The scheme.

def public_key_of(secret_key):
    return encode_point(multiply(read_secret_key(secret_key), G))


def sign(secret_key, message, auxiliary):
    secret = read_secret_key(secret_key)
    public_key = encode_point(multiply(secret, G))
    mask = expand(NUMBER_BYTES, b"schnorr/aux", auxiliary)
    masked_secret = bytes(left ^ right for left, right in zip(number_bytes(secret), mask))
    nonce = scalar_from_draw(expand(NUMBER_BYTES, b"schnorr/nonce", masked_secret, public_key, message))
    if nonce == 0:
        raise Refusal("SIGN_NONCE_IS_ZERO")
    nonce_point = encode_point(multiply(nonce, G))
    response = number_bytes((nonce + challenge(nonce_point, public_key, message) * secret) % N)
    return bytes([nonce_point[0] | response[0] << 1]) + nonce_point[1:] + response[1:]


def verify(public_key, message, signature):
    """Returns nothing for a good signature, and raises the refusal of a bad one."""
    key_point = read_public_key(public_key)
    if len(signature) != SIGNATURE_BYTES:
        raise Refusal("SIGNATURE_WRONG_LENGTH")
    if signature[0] & 0x7c:
        raise Refusal("SIGNATURE_RESERVED_BITS_SET")
    nonce_encoding = bytes([signature[0] & 0x81]) + signature[1:NUMBER_BYTES]
    response = int.from_bytes(bytes([signature[0] >> 1 & 1]) + signature[NUMBER_BYTES:], "big")
    if int.from_bytes(nonce_encoding, "big") & ((1 << 527) - 1) >= P:
        raise Refusal("NONCE_COORDINATE_NOT_BELOW_PRIME")
    if response >= N:
        raise Refusal("RESPONSE_NOT_BELOW_ORDER")
    nonce_point = decode_point(nonce_encoding, ("NONCE_COORDINATE_NOT_BELOW_PRIME", "NONCE_NOT_ON_CURVE"))
    right_side = add(nonce_point, multiply(challenge(nonce_encoding, public_key, message), key_point))
    if multiply(response, G) != right_side:
        raise Refusal("EQUATION_FAILS")
