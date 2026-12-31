# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The adaptor signatures written a second time, from docs/wiki/specs/packed.md of libp521, draft 6. Like
reference.py: slow, and never for real keys.

A secret t and its point T are written as a secret key and its public key are.
"""

import reference
from reference import G, N, Refusal, add, decode_point, encode_point, expand, multiply, number_bytes, scalar_from_draw


def opposite(point):
    return point[0], reference.P - point[1]


def presign(secret_key, message, adaptor_point, auxiliary):
    secret = reference.read_secret_key(secret_key)
    lock = reference.read_public_key(adaptor_point)
    public_key = encode_point(multiply(secret, G))
    mask = expand(66, b"schnorr/aux", auxiliary)
    masked_secret = bytes(left ^ right for left, right in zip(number_bytes(secret), mask))
    nonce = scalar_from_draw(expand(66, b"schnorr/adaptor/nonce", masked_secret, public_key, adaptor_point, message))
    nonce_point = add(multiply(nonce, G), lock)
    if nonce == 0 or nonce_point is None:
        raise Refusal("SIGN_NONCE_IS_ZERO")
    encoding = encode_point(nonce_point)
    return encoding + number_bytes((nonce + reference.challenge(encoding, public_key, message) * secret) % N)


def read(presignature):
    """The point and the number of a pre-signature."""
    if len(presignature) != 132:
        raise Refusal("PRESIGNATURE_WRONG_LENGTH")
    if presignature[0] & 0x7e:
        raise Refusal("PRESIGNATURE_RESERVED_BITS_SET")
    names = ("PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME", "PRESIGNATURE_NOT_ON_CURVE")
    if int.from_bytes(presignature[:66], "big") & ((1 << 527) - 1) >= reference.P:
        raise Refusal(names[0])
    response = int.from_bytes(presignature[66:], "big")
    if response >= N:
        raise Refusal("PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER")
    return decode_point(presignature[:66], names), response


def verify(public_key, message, adaptor_point, presignature):
    nonce_point, response = read(presignature)
    key_point, lock = reference.read_public_key(public_key), reference.read_public_key(adaptor_point)
    if nonce_point == lock:
        raise Refusal("PRESIGNATURE_WITHOUT_A_NONCE")
    challenge = reference.challenge(presignature[:66], public_key, message)
    right_side = add(add(nonce_point, opposite(lock)), multiply(challenge, key_point))
    if multiply(response, G) != right_side:
        raise Refusal("PRESIGNATURE_EQUATION_FAILS")
    return b""


def complete(public_key, message, adaptor_secret, presignature):
    verify(public_key, message, reference.public_key_of(adaptor_secret), presignature)
    response = number_bytes((read(presignature)[1] + reference.read_secret_key(adaptor_secret)) % N)
    signature = bytes([presignature[0] | response[0] << 1]) + presignature[1:66] + response[1:]
    reference.verify(public_key, message, signature)
    return signature


def extract(adaptor_point, presignature, signature):
    _, response = read(presignature)
    if len(signature) != 131:
        raise Refusal("SIGNATURE_WRONG_LENGTH")
    if signature[0] & 0x7c:
        raise Refusal("SIGNATURE_RESERVED_BITS_SET")
    nonce_encoding = bytes([signature[0] & 0x81]) + signature[1:66]
    completed = int.from_bytes(bytes([signature[0] >> 1 & 1]) + signature[66:], "big")
    if int.from_bytes(nonce_encoding, "big") & ((1 << 527) - 1) >= reference.P:
        raise Refusal("NONCE_COORDINATE_NOT_BELOW_PRIME")
    if completed >= N:
        raise Refusal("RESPONSE_NOT_BELOW_ORDER")
    decode_point(nonce_encoding, ("NONCE_COORDINATE_NOT_BELOW_PRIME", "NONCE_NOT_ON_CURVE"))
    if nonce_encoding != presignature[:66]:
        raise Refusal("PRESIGNATURE_OF_ANOTHER_SIGNATURE")
    secret = number_bytes((completed - response) % N)
    if secret == bytes(66) or reference.public_key_of(secret) != adaptor_point:
        raise Refusal("ADAPTOR_SECRET_NOT_FOUND")
    return secret
