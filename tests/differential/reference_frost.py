# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The threshold signatures written a second time, from the pseudocode of RFC 9591 and the suite of
docs/frost.md. Like reference.py: slow, and never for real keys.

A commitment list is [(identifier, public nonce)], in the order of the identifiers.
"""

import hashlib

import reference
from reference import G, N, Refusal, add, encode_point, framed, multiply, number_bytes, scalar_from_draw

PROFILE = b"bitcoin2050/p521-frost/v1"
LARGEST_THRESHOLD = 65535


# ---- The suite: the hashes of section 6.6 of the RFC.

def expand(length, tag, *fields):
    text = framed(PROFILE) + framed(b"SHAKE256") + framed(tag) + length.to_bytes(8, "big")
    return hashlib.shake_256(text + b"".join(framed(field) for field in fields)).digest(length)


def hash_1(message):
    return scalar_from_draw(expand(66, b"rho", message))


def hash_3(message):
    return scalar_from_draw(expand(66, b"nonce", message))


def hash_4(message):
    return expand(64, b"msg", message)


def hash_5(message):
    return expand(64, b"com", message)


# ---- Refusals that name a place.

def refused(name, place, first_byte=None):
    refusal = Refusal(name)
    refusal.place, refusal.first_byte = place, first_byte
    return refusal


# ---- Sharing a key (appendix C).

def check_threshold(threshold):
    if not 2 <= threshold <= LARGEST_THRESHOLD:
        raise refused("FROST_BAD_THRESHOLD", threshold)


def check_identifier(identifier):
    if identifier == 0:
        raise Refusal("FROST_IDENTIFIER_ZERO")


def deal(dealer_keys, identifier):
    """The share of a member: the polynomial at its identifier."""
    check_threshold(len(dealer_keys))
    check_identifier(identifier)
    value = sum(int.from_bytes(key, "big") * identifier ** power for power, key in enumerate(dealer_keys)) % N
    if value == 0:
        raise Refusal("FROST_SECRET_SHARE_IS_ZERO")
    return number_bytes(value)


def group_hash(commitment):
    check_threshold(len(commitment))
    return expand(64, b"commitment", b"".join(commitment))


def public_share(commitment, identifier):
    check_identifier(identifier)
    total = None
    for power, encoding in enumerate(commitment):
        total = add(total, multiply(identifier ** power % N, reference.read_public_key(encoding)))
    if total is None:
        raise Refusal("FROST_SECRET_SHARE_IS_ZERO")
    return encode_point(total)


def accept(commitment, identifier, secret_share):
    """The public key of a share that belongs to the commitment."""
    expected = public_share(commitment, identifier)
    secret = int.from_bytes(secret_share, "big")
    if secret >= N:
        raise Refusal("FROST_SECRET_SHARE_NOT_BELOW_ORDER")
    if secret == 0 or encode_point(multiply(secret, G)) != expected:
        raise Refusal("FROST_SECRET_SHARE_DOES_NOT_MATCH")
    return expected


# ---- Creating a key together. The contributions are [(commitment, proof)], in the order of the identifiers.

def check_terms(threshold, member_count):
    check_threshold(threshold)
    if not threshold <= member_count <= 65535:
        raise refused("FROST_BAD_MEMBER_COUNT", member_count)


def terms_bytes(context, threshold, member_count):
    return context + threshold.to_bytes(2, "big") + member_count.to_bytes(2, "big")


def possession_message(terms, identifier, commitment):
    return expand(64, b"possession", terms_bytes(*terms) + identifier.to_bytes(2, "big") + b"".join(commitment))


def prove_possession(terms, identifier, own_keys, auxiliary):
    """`terms` is (context, threshold, number of members)."""
    check_terms(*terms[1:])
    check_member(terms, identifier)
    commitment = [reference.public_key_of(key) for key in own_keys]
    return reference.sign(own_keys[0], possession_message(terms, identifier, commitment), auxiliary)


def check_member(terms, identifier):
    check_identifier(identifier)
    if identifier > terms[2]:
        raise Refusal("FROST_NO_SUCH_MEMBER")


class Creation:
    """What every member computes from the contributions of all."""

    def __init__(self, terms, contributions):
        check_terms(*terms[1:])
        for place, (commitment, proof) in enumerate(contributions):
            try:
                reference.verify(commitment[0], possession_message(terms, place + 1, commitment), proof)
            except Refusal as refusal:
                named = refused("FROST_POSSESSION_NOT_PROVED", place)
                named.cause, named.proof = str(refusal), proof
                raise named from None
        self.terms, self.contributions = terms, contributions
        self.group_commitment = []
        for coefficient in range(terms[1]):
            total = None
            for commitment, _ in contributions:
                total = add(total, reference.read_public_key(commitment[coefficient]))
            if total is None:
                raise refused("FROST_CONTRIBUTIONS_CANCEL", coefficient)
            self.group_commitment.append(encode_point(total))
        published = b"".join(b"".join(commitment) + proof for commitment, proof in contributions)
        self.transcript = expand(64, b"transcript", terms_bytes(*terms) + published)

    def finish(self, identifier, dealt_shares, transcripts):
        """The secret share of a member."""
        check_member(self.terms, identifier)
        for place, transcript in enumerate(transcripts):
            if transcript != self.transcript:
                raise refused("FROST_TRANSCRIPTS_DIFFER", place)
        total = 0
        for place, ((commitment, _), share) in enumerate(zip(self.contributions, dealt_shares)):
            try:
                accept(commitment, identifier, share)
            except Refusal:
                raise refused("FROST_DEALT_SHARE_DOES_NOT_MATCH", place) from None
            total += int.from_bytes(share, "big")
        secret_share = number_bytes(total % N)
        accept(self.group_commitment, identifier, secret_share)
        return secret_share


# ---- Signing (sections 4 and 5).

def draw_nonce(secret_share, fresh):
    """The two numbers of a nonce, and its public part."""
    halves = fresh[:32], fresh[32:]
    if bytes(32) in halves or halves[0] == halves[1]:
        raise Refusal("FROST_FRESH_BYTES_ARE_BAD")
    numbers = [hash_3(half + secret_share) for half in halves]
    if 0 in numbers:
        raise Refusal("SIGN_NONCE_IS_ZERO")
    return numbers, b"".join(encode_point(multiply(number, G)) for number in numbers)


def read_nonce_point(place, encoding):
    if encoding[0] & 0x7e:
        raise refused("FROST_PUBLIC_NONCE_RESERVED_BITS_SET", place, encoding[0])
    try:
        return reference.decode_point(encoding, ("FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME",
                                                 "FROST_PUBLIC_NONCE_NOT_ON_CURVE"))
    except Refusal as refusal:
        raise refused(str(refusal), place) from None


def read_public_nonce(place, public_nonce):
    half = len(public_nonce) // 2
    return read_nonce_point(place, public_nonce[:half]), read_nonce_point(place, public_nonce[half:])


def join_signature(nonce_point, response):
    return bytes([nonce_point[0] | response[0] << 1]) + nonce_point[1:] + response[1:]


def interpolating_value(identifiers, own):
    numerator = denominator = 1
    for other in identifiers:
        if other != own:
            numerator = numerator * other % N
            denominator = denominator * (other - own) % N
    return numerator * pow(denominator, -1, N) % N


class Session:
    """The signature of one message by some of the members."""

    def __init__(self, commitment, signers, message):
        check_threshold(len(commitment))
        if len(signers) < len(commitment):
            raise refused("FROST_NOT_ENOUGH_SIGNERS", len(signers))
        earlier = 0
        for place, (identifier, _) in enumerate(signers):
            check_identifier(identifier)
            if identifier <= earlier:
                raise refused("FROST_SIGNERS_OUT_OF_ORDER", place)
            earlier = identifier
        self.commitment, self.signers, self.message = commitment, signers, message
        self.group_key = commitment[0]
        listed = b"".join(number_bytes(identifier) + public_nonce for identifier, public_nonce in signers)
        prefix = self.group_key + hash_4(message) + hash_5(listed)
        self.binding_factors = [hash_1(prefix + number_bytes(identifier)) for identifier, _ in signers]
        self.commitment_shares = []
        total = None
        for place, (_, public_nonce) in enumerate(signers):
            hiding, binding = read_public_nonce(place, public_nonce)
            self.commitment_shares.append(add(hiding, multiply(self.binding_factors[place], binding)))
            total = add(total, self.commitment_shares[-1])
        if total is None:
            raise Refusal("FROST_NONCES_CANCEL")
        self.nonce_point = encode_point(total)
        self.challenge = reference.challenge(self.nonce_point, self.group_key, message)

    def key_factor(self, place):
        identifiers = [identifier for identifier, _ in self.signers]
        return self.challenge * interpolating_value(identifiers, identifiers[place]) % N

    def sign(self, identifier, secret_share, fresh, nonce_owner=None):
        """The share of a member, with the nonce that `nonce_owner`, (identifier, secret share), drew."""
        nonce_identifier, nonce_share = nonce_owner or (identifier, secret_share)
        accept(self.commitment, nonce_identifier, nonce_share)
        numbers, public_nonce = draw_nonce(nonce_share, fresh)
        accept(self.commitment, identifier, secret_share)
        if secret_share != nonce_share:
            raise Refusal("FROST_NONCE_OF_ANOTHER_SHARE")
        identifiers = [listed for listed, _ in self.signers]
        if identifier not in identifiers:
            raise Refusal("FROST_NOT_A_SIGNER")
        place = identifiers.index(identifier)
        if self.signers[place][1] != public_nonce:
            raise Refusal("FROST_NONCE_NOT_IN_THE_SESSION")
        return number_bytes((numbers[0] + numbers[1] * self.binding_factors[place]
                             + self.key_factor(place) * int.from_bytes(secret_share, "big")) % N)

    def verify_share(self, place, share):
        if place >= len(self.signers):
            raise refused("FROST_NO_SUCH_SIGNER", place)
        number = int.from_bytes(share, "big")
        if number >= N:
            raise refused("FROST_SHARE_NOT_BELOW_ORDER", place)
        member = reference.read_public_key(public_share(self.commitment, self.signers[place][0]))
        if multiply(number, G) != add(self.commitment_shares[place], multiply(self.key_factor(place), member)):
            raise refused("FROST_SHARE_INVALID", place)
        return b""

    def combine(self, shares):
        if len(shares) != len(self.signers):
            raise refused("FROST_WRONG_COUNT", len(shares))
        for place, share in enumerate(shares):
            if int.from_bytes(share, "big") >= N:
                raise refused("FROST_SHARE_NOT_BELOW_ORDER", place)
        response = number_bytes(sum(int.from_bytes(share, "big") for share in shares) % N)
        signature = join_signature(self.nonce_point, response)
        try:
            reference.verify(self.group_key, self.message, signature)
        except Refusal:
            for place, share in enumerate(shares):
                self.verify_share(place, share)
            raise
        return signature
