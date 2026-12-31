# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The joint signatures written a second time, from docs/wiki/specs/musig2.md of libp521, draft 6. Like
reference.py: slow, and never for real keys.

A context is what a nonce is drawn for: (keys, tweaks, message), with None for what is not known yet.
"""

import reference
from reference import G, N, Refusal, add, encode_point, expand, multiply, number_bytes, scalar_from_draw


class Group:
    """The keys joined, and the numbers added to them."""

    def __init__(self, keys, tweaks=()):
        if len(keys) < 2:
            raise Refusal("MUSIG_TOO_FEW_MEMBERS")
        refuse_twins(keys, "MUSIG_DUPLICATE_KEY")
        self.keys = list(keys)
        self.points = [reference.read_public_key(key) for key in keys]
        self.list_hash = expand(64, b"musig/list", b"".join(keys))
        self.weights = [1 if place == 1 else scalar_from_draw(expand(66, b"musig/weight", self.list_hash, key))
                        for place, key in enumerate(keys)]
        self.point = sum_of(multiply(weight, point) for weight, point in zip(self.weights, self.points))
        if self.point is None or 0 in self.weights:
            raise Refusal("MUSIG_KEYS_CANCEL")
        self.tweak = 0
        for tweak in tweaks:
            self.add_tweak(int.from_bytes(tweak, "big"))
        self.public_key = encode_point(self.point)

    def add_tweak(self, number):
        if number >= N:
            raise Refusal("TWEAK_NOT_BELOW_ORDER")
        self.point = add(self.point, multiply(number, G))
        if self.point is None:
            raise Refusal("TWEAK_CANCELS_THE_KEY")
        self.tweak = (self.tweak + number) % N


def sum_of(points):
    total = None
    for point in points:
        total = add(total, point)
    return total


def refused(name, place, **values):
    """A refusal that names a place, and maybe a first byte."""
    refusal = Refusal(name)
    refusal.place = place
    refusal.first_byte = values.get("first_byte")
    return refusal


def refuse_twins(values, name):
    for place, value in enumerate(values):
        if value in values[:place]:
            raise refused(name, place)


def draw_nonce(secret_key, context, fresh):
    """The two scalars of a nonce, and its public part."""
    keys, tweaks, message = context
    if fresh == bytes(32):
        raise Refusal("MUSIG_FRESH_BYTES_ARE_ZERO")
    public_key = reference.public_key_of(secret_key)
    fields, prefix = [fresh, secret_key, public_key], b"musig/early/nonce"
    if keys is not None:
        group = Group(keys, tweaks)
        if public_key not in keys:
            raise Refusal("MUSIG_NOT_A_MEMBER")
        fields += [group.list_hash, group.public_key]
        prefix = b"musig/pre/nonce"
        if message is not None:
            fields.append(message)
            prefix = b"musig/nonce"
    scalars = [scalar_from_draw(expand(66, prefix + suffix, *fields)) for suffix in (b"1", b"2")]
    if 0 in scalars:
        raise Refusal("SIGN_NONCE_IS_ZERO")
    return scalars, b"".join(encode_point(multiply(scalar, G)) for scalar in scalars)


def read_public_nonce(place, public_nonce):
    points = []
    for half in (public_nonce[:66], public_nonce[66:]):
        if half[0] & 0x7e:
            raise refused("MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET", place, first_byte=half[0])
        try:
            points.append(reference.decode_point(half, ("MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME",
                                                        "MUSIG_PUBLIC_NONCE_NOT_ON_CURVE")))
        except Refusal as refusal:
            raise refused(str(refusal), place) from None
    return points


class Session:
    """The signature of one message by one group, once every public nonce is there."""

    def __init__(self, group, public_nonces, message):
        if len(public_nonces) != len(group.keys):
            raise refused("MUSIG_WRONG_COUNT", len(public_nonces))
        refuse_twins(public_nonces, "MUSIG_DUPLICATE_PUBLIC_NONCE")
        self.group, self.public_nonces, self.message = group, public_nonces, message
        self.nonce_points = [read_public_nonce(place, nonce) for place, nonce in enumerate(public_nonces)]
        sums = [sum_of(points[half] for points in self.nonce_points) for half in (0, 1)]
        if None in sums:
            raise Refusal("MUSIG_NONCES_CANCEL")
        self.binding = scalar_from_draw(expand(66, b"musig/binding", encode_point(sums[0]), encode_point(sums[1]),
                                               group.public_key, message))
        nonce_point = add(sums[0], multiply(self.binding, sums[1]))
        if nonce_point is None:
            raise Refusal("MUSIG_NONCES_CANCEL")
        self.nonce_point = encode_point(nonce_point)
        self.challenge = reference.challenge(self.nonce_point, group.public_key, message)

    def sign_share(self, secret_key, nonce_owner, context, fresh):
        """The share of `secret_key`, with the nonce that `nonce_owner` drew for `context`."""
        scalars, public_nonce = draw_nonce(nonce_owner, context, fresh)
        public_key = reference.public_key_of(secret_key)
        if public_key != reference.public_key_of(nonce_owner):
            raise Refusal("MUSIG_NONCE_OF_ANOTHER_KEY")
        if public_key not in self.group.keys:
            raise Refusal("MUSIG_NOT_A_MEMBER")
        place = self.group.keys.index(public_key)
        keys, tweaks, message = context
        if keys is not None:
            drawn_for = Group(keys, tweaks)
            if (drawn_for.keys, drawn_for.public_key) != (self.group.keys, self.group.public_key):
                raise Refusal("MUSIG_NONCE_OF_ANOTHER_GROUP")
        if message is not None and message != self.message:
            raise Refusal("MUSIG_NONCE_OF_ANOTHER_MESSAGE")
        if public_nonce != self.public_nonces[place]:
            raise Refusal("MUSIG_NONCE_NOT_IN_THE_SESSION")
        secret = int.from_bytes(secret_key, "big")
        return number_bytes((scalars[0] + self.binding * scalars[1]
                             + self.challenge * self.group.weights[place] * secret) % N)

    def verify_share(self, place, share):
        if place >= len(self.group.keys):
            raise refused("MUSIG_NO_SUCH_MEMBER", place)
        number = int.from_bytes(share, "big")
        if number >= N:
            raise refused("MUSIG_SHARE_NOT_BELOW_ORDER", place)
        first, second = self.nonce_points[place]
        key_factor = self.challenge * self.group.weights[place] % N
        expected = sum_of([first, multiply(self.binding, second), multiply(key_factor, self.group.points[place])])
        if multiply(number, G) != expected:
            raise refused("MUSIG_SHARE_INVALID", place)
        return b""

    def combine(self, shares):
        if len(shares) != len(self.group.keys):
            raise refused("MUSIG_WRONG_COUNT", len(shares))
        total = self.challenge * self.group.tweak
        for place, share in enumerate(shares):
            self.verify_share(place, share)
            total += int.from_bytes(share, "big")
        response = number_bytes(total % N)
        signature = bytes([self.nonce_point[0] | response[0] << 1]) + self.nonce_point[1:] + response[1:]
        reference.verify(self.group.public_key, self.message, signature)
        return signature
