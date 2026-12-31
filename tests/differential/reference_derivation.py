# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The key derivation written a second time, from docs/wiki/specs/hd.md of libp521, draft 6. Like
reference.py: slow, and never for real keys.

An extended key is (kind, depth, fingerprint of the parent, index, chain code, key), kind 0 for a secret.
"""

import reference
from reference import Refusal

FORMAT = b"P521\x06\x01"
HARDENED = 2**31
ENVELOPE_BYTES = 146
SECRET, PUBLIC = 0, 1


def split(tag, *fields):
    stream = reference.expand(130, tag, *fields)
    return reference.scalar_from_draw(stream[:66]), stream[66:]


def identifier(public_key):
    return reference.expand(32, b"hd/id", public_key)


def root_of_seed(seed):
    if not 32 <= len(seed) <= 64:
        raise Refusal("SEED_WRONG_LENGTH")
    secret, chain_code = split(b"hd/master", seed)
    if secret == 0:
        raise Refusal("DERIVED_KEY_IS_ZERO")
    return SECRET, 0, bytes(4), 0, chain_code, reference.number_bytes(secret)


def public_side(node):
    kind, depth, parent, index, chain_code, key = node
    if kind != SECRET:
        raise ValueError("this key is public already")
    return PUBLIC, depth, parent, index, chain_code, reference.public_key_of(key)


def child(node, index):
    kind, depth, _, _, chain_code, key = node
    if kind == PUBLIC and index >= HARDENED:
        raise Refusal("HARDENED_FROM_A_PUBLIC_KEY")
    if depth == 255:
        raise Refusal("DERIVATION_TOO_DEEP")
    public_key = key if kind == PUBLIC else reference.public_key_of(key)
    index_bytes = index.to_bytes(4, "big")
    if index >= HARDENED:
        tweak, child_chain_code = split(b"hd/hardened", chain_code, key, index_bytes)
    else:
        tweak, child_chain_code = split(b"hd/normal", chain_code, public_key, index_bytes)
    if kind == SECRET:
        child_secret = (int.from_bytes(key, "big") + tweak) % reference.N
        child_key = reference.number_bytes(child_secret) if child_secret else None
    else:
        point = reference.add(reference.read_public_key(key), reference.multiply(tweak, reference.G))
        child_key = reference.encode_point(point) if point else None
    if child_key is None:
        raise Refusal("DERIVED_KEY_IS_ZERO")
    return kind, depth + 1, identifier(public_key)[:4], index, child_chain_code, child_key


def walk(node, path):
    """The descendant, or the refusal with the place of its index in the path."""
    for place, index in enumerate(path):
        try:
            node = child(node, index)
        except Refusal as refusal:
            refusal.place = place
            raise
    return node


def write(node):
    kind, depth, parent, index, chain_code, key = node
    return FORMAT + bytes([kind, depth]) + parent + index.to_bytes(4, "big") + chain_code + key


def read(expected_kind, envelope):
    if len(envelope) != ENVELOPE_BYTES:
        raise Refusal("EXTENDED_KEY_WRONG_LENGTH")
    if envelope[:6] != FORMAT:
        raise Refusal("EXTENDED_KEY_UNKNOWN_FORMAT")
    kind, depth, parent, key = envelope[6], envelope[7], envelope[8:12], envelope[80:]
    index = int.from_bytes(envelope[12:16], "big")
    if kind != expected_kind:
        raise Refusal("EXTENDED_KEY_WRONG_KIND")
    if depth == 0 and (parent != bytes(4) or index != 0):
        raise Refusal("EXTENDED_KEY_ROOT_WITH_A_PARENT")
    if kind == SECRET:
        reference.read_secret_key(key)
    else:
        reference.read_public_key(key)
    return kind, depth, parent, index, envelope[16:80], key
