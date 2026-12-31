# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tweaks written a second time, from docs/tweak.md. Like reference.py: slow, and never for real keys."""

import hashlib

import reference

PROFILE = b"bitcoin2050/p521-tweak/v1"
COMMITMENT_TAG = b"tweak/commitment"


def commitment_tweak(internal_key, data):
    """t: the low 521 bits of the framed hash, modulo n."""
    length = reference.NUMBER_BYTES
    text = b"".join(reference.framed(field) for field in (PROFILE, b"SHAKE256", COMMITMENT_TAG))
    text += length.to_bytes(8, "big") + reference.framed(internal_key) + reference.framed(data)
    return reference.scalar_from_draw(hashlib.shake_256(text).digest(length))


def read_raw_tweak(bytes_of_tweak):
    tweak = int.from_bytes(bytes_of_tweak, "big")
    if tweak >= reference.N:
        raise reference.Refusal("TWEAK_NOT_BELOW_ORDER")
    return tweak


def add_to_public_key(public_key, tweak):
    point = reference.read_public_key(public_key)
    if tweak == 0:
        raise reference.Refusal("TWEAK_ZERO")
    tweaked_point = reference.add(point, reference.multiply(tweak, reference.G))
    if tweaked_point is None:
        raise reference.Refusal("TWEAK_CANCELS_THE_KEY")
    return reference.encode_point(tweaked_point)


def add_to_secret_key(secret_key, tweak):
    secret = reference.read_secret_key(secret_key)
    if tweak == 0:
        raise reference.Refusal("TWEAK_ZERO")
    tweaked_secret = (secret + tweak) % reference.N
    if tweaked_secret == 0:
        raise reference.Refusal("TWEAK_CANCELS_THE_KEY")
    return reference.number_bytes(tweaked_secret)


def public_key_commit(internal_key, data):
    return add_to_public_key(internal_key, commitment_tweak(internal_key, data))


def secret_key_commit(internal_key, data):
    return add_to_secret_key(internal_key, commitment_tweak(reference.public_key_of(internal_key), data))


def public_key_add_raw_tweak(public_key, tweak):
    reference.read_public_key(public_key)
    return add_to_public_key(public_key, read_raw_tweak(tweak))


def secret_key_add_raw_tweak(secret_key, tweak):
    reference.read_secret_key(secret_key)
    return add_to_secret_key(secret_key, read_raw_tweak(tweak))


def commitment_verify(committed_key, internal_key, data):
    reference.read_public_key(committed_key)
    if public_key_commit(internal_key, data) != committed_key:
        raise reference.Refusal("COMMITMENT_DOES_NOT_MATCH")
