# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Compares the library with reference.py on drawn cases, answer for answer.

  python3 compare_with_reference.py <p521_schnorr_oracle> <number of cases> <any word as a seed> [<module>...]

Each case makes a key and a signature with both, compares every byte, then compares the verdicts on
the signature and on copies of it changed in one way each. Now and then it also compares a batch,
a multiplication and a few operations of the field and the scalars. Stops at the first difference.
"""

import random
import subprocess
import sys

import reference
import reference_adaptor
import reference_derivation
import reference_frost
import reference_musig2
import reference_tweak

PRIME, ORDER = reference.P, reference.N
MESSAGE_LENGTHS = [0, 1, 32, 32, 32, 32, 63, 64, 135, 136, 137, 300]
BATCH_SIZES = [1, 2, 63, 64, 65, 80]
CASES_BETWEEN_BATCHES = 50


class Oracle:
    """The library behind its line protocol."""

    def __init__(self, program):
        self.process = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, command, *fields):
        line = " ".join([command] + [field if isinstance(field, str) else field.hex() or "-" for field in fields])
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().rstrip("\n")


def compare(what, ours, theirs):
    if ours != theirs:
        sys.exit(f"DIFFERENCE in {what}:\n  library:   {ours}\n  reference: {theirs}")


def refusal_text(name, data):
    """The oracle's text of a refusal, with the value the header promises."""
    text = "error " + name.lower().replace("_", "-")
    if name.endswith("WRONG_LENGTH"):
        text += f" length={len(data)}"
    if name.endswith("RESERVED_BITS_SET"):
        text += f" first_byte={data[0]}"
    return text


def reference_verdict(public_key, message, signature):
    try:
        reference.verify(public_key, message, signature)
    except reference.Refusal as refusal:
        name = str(refusal)
        return refusal_text(name, public_key if name.startswith("PUBLIC_KEY") else signature)
    return "ok"


def changed_signatures(signature, draw):
    """Copies of a signature, each changed in one way."""
    def flip(bit):
        changed = bytearray(signature)
        changed[bit // 8] ^= 1 << bit % 8
        return bytes(changed)

    def with_parts(nonce_point, response):
        return bytes([nonce_point[0] | response[0] << 1]) + nonce_point[1:] + response[1:]

    nonce_point = bytes([signature[0] & 0x81]) + signature[1:66]
    response = bytes([signature[0] >> 1 & 1]) + signature[66:]
    number = int.from_bytes(response, "big")
    yield "one bit", flip(draw.randrange(8 * len(signature)))
    yield "a bit of the first byte", flip(draw.randrange(8))
    yield "the parity of the point", flip(7)
    yield "one byte less", signature[:-1]
    yield "one byte more", signature + b"\0"
    yield "nothing", b""
    yield "a drawn point", with_parts(bytes([draw.choice([0, 1, 0x80, 0x81])]) + draw.randbytes(65), response)
    yield "a point of p", with_parts(reference.number_bytes(PRIME), response)
    yield "a point of p - 1", with_parts(reference.number_bytes(PRIME - 1), response)
    yield "a point of zero", with_parts(bytes(66), response)
    yield "a response of zero", with_parts(nonce_point, bytes(66))
    yield "a response of n - 1", with_parts(nonce_point, reference.number_bytes(ORDER - 1))
    yield "a response of n", with_parts(nonce_point, reference.number_bytes(ORDER))
    yield "a response of 2^521 - 1", with_parts(nonce_point, reference.number_bytes(2**521 - 1))
    yield "the opposite response", with_parts(nonce_point, reference.number_bytes(-number % ORDER))
    yield "a response one larger", with_parts(nonce_point, reference.number_bytes((number + 1) % ORDER))


def changed_keys(public_key, draw):
    yield bytes([public_key[0] ^ 0x80]) + public_key[1:]
    yield bytes([public_key[0] | 1 << draw.randrange(1, 7)]) + public_key[1:]
    yield public_key[:-1]
    yield reference.number_bytes(PRIME)
    yield bytes([draw.choice([0, 1, 0x80, 0x81])]) + draw.randbytes(65)


def draw_secret(draw):
    edges = [1, 2, 3, ORDER - 1, ORDER - 2, 2**520, 2**520 - 1, 16, 2**256, 2**512]
    return draw.choice(edges) if draw.random() < 0.1 else draw.randrange(1, ORDER)


def compare_case(oracle, draw):
    """One key and one signature; returns them for the batches."""
    secret = reference.number_bytes(draw_secret(draw))
    message = draw.randbytes(draw.choice(MESSAGE_LENGTHS))
    auxiliary = draw.randbytes(32)
    public_key = reference.public_key_of(secret)
    signature = reference.sign(secret, message, auxiliary)
    compare("a public key", oracle.ask("p521-public-key", secret), "ok " + public_key.hex())
    compare("a signature", oracle.ask("p521-sign", secret, auxiliary, message), "ok " + signature.hex())
    compare("a good signature", oracle.ask("p521-verify", public_key, message, signature), "ok")
    for name, changed in changed_signatures(signature, draw):
        compare(f"a signature with {name}", oracle.ask("p521-verify", public_key, message, changed),
                reference_verdict(public_key, message, changed))
    for changed in changed_keys(public_key, draw):
        compare("a changed key", oracle.ask("p521-verify", changed, message, signature),
                reference_verdict(changed, message, signature))
    return public_key, message, signature


def compare_secret_refusals(oracle, draw):
    for secret in (bytes(66), reference.number_bytes(ORDER), reference.number_bytes(2**521 - 1),
                   b"\xff" * 66, draw.randbytes(65), draw.randbytes(67), b""):
        try:
            answer = "ok " + reference.public_key_of(secret).hex()
        except reference.Refusal as refusal:
            answer = refusal_text(str(refusal), secret)
        compare("a refused secret key", oracle.ask("p521-public-key", secret), answer)


def compare_batch(oracle, draw, cases):
    """A batch of the last cases, whole or with one bad signature."""
    size = min(draw.choice(BATCH_SIZES), len(cases))
    batch = [list(case) for case in draw.sample(cases, size)]
    weights = b"".join(draw.randbytes(66) for _ in range(size))
    fields = [field for case in batch for field in case]
    compare("a good batch", oracle.ask("p521-batch", "draft", str(size), weights, *fields), "ok")
    index = draw.randrange(size)
    batch[index][1] = batch[index][1] + b"!"
    fields = [field for case in batch for field in case]
    compare("a batch with one bad signature", oracle.ask("p521-batch", "draft", str(size), weights, *fields),
            f"error batch-invalid-signature index={index} cause=equation-fails")


def limbs_of(number):
    """A number below 2^521 in limbs, as the field takes them."""
    return ",".join(f"{number >> 58 * i & (1 << 58) - 1:x}" for i in range(9))


def compare_arithmetic(oracle, draw):
    left, right = (draw.choice([0, 1, PRIME - 1, draw.randrange(PRIME)]) for _ in range(2))
    for name, result in (("add", left + right), ("sub", left - right), ("mul", left * right)):
        compare(f"field {name}", oracle.ask("p521-field", name, limbs_of(left), limbs_of(right)),
                "ok " + reference.number_bytes(result % PRIME).hex())
    compare("field invert", oracle.ask("p521-field", "invert", limbs_of(left)),
            "ok " + reference.number_bytes(pow(left, PRIME - 2, PRIME)).hex())
    left, right = (draw.choice([0, 1, ORDER - 1, draw.randrange(ORDER)]) for _ in range(2))
    for name, result in (("add", left + right), ("mul", left * right)):
        compare(f"scalar {name}", oracle.ask("p521-scalar", name, reference.number_bytes(left),
                                             reference.number_bytes(right)),
                "ok " + reference.number_bytes(result % ORDER).hex())
    wide = draw.randbytes(draw.randrange(1, 131))
    compare("scalar reduce", oracle.ask("p521-scalar-reduce", wide),
            "ok " + reference.number_bytes(int.from_bytes(wide, "big") % ORDER).hex())


def compare_multiplication(oracle, draw):
    """s G - e P, with P a small multiple of G so that additions meet their left-out cases."""
    multiple = draw.choice([1, 2, 3, ORDER - 1, draw.randrange(1, ORDER)])
    point = reference.multiply(multiple, reference.G)
    challenge = draw.choice([0, 1, 2, 2**256 - 1, draw.randrange(2**256)])
    response = draw.choice([0, 1, ORDER - 1, challenge * multiple % ORDER, draw.randrange(ORDER)])
    result = reference.multiply((response - challenge * multiple) % ORDER, reference.G)
    expected = "ok infinity" if result is None else "ok " + " ".join(reference.number_bytes(x).hex() for x in result)
    compare("s G - e P", oracle.ask("p521-generator-minus-point", reference.number_bytes(response),
                                    challenge.to_bytes(32, "big"), reference.encode_point(point)), expected)


def answer_of(function, *arguments):
    """The oracle's text of what a function of a reference gives, or refuses."""
    try:
        return "ok " + function(*arguments).hex()
    except reference.Refusal as refusal:
        return refusal_text(str(refusal), b"")


def secret_answer_of(function, *arguments):
    """The same for a secret key, which the oracle shows by its public key and a signature."""
    try:
        secret = function(*arguments)
    except reference.Refusal as refusal:
        return refusal_text(str(refusal), b"")
    return f"ok {reference.public_key_of(secret).hex()} {reference.sign(secret, b'', bytes(32)).hex()}"


def compare_tweaks(oracle, draw):
    number = draw_secret(draw)
    secret = reference.number_bytes(number)
    public_key = reference.public_key_of(secret)
    data = draw.randbytes(draw.choice(MESSAGE_LENGTHS))
    committed_key = reference_tweak.public_key_commit(public_key, data)
    compare("a committed key", oracle.ask("p521-tweak-commit-public", public_key, data), "ok " + committed_key.hex())
    compare("a committed secret", oracle.ask("p521-tweak-commit-secret", secret, data),
            secret_answer_of(reference_tweak.secret_key_commit, secret, data))
    compare("a commitment", oracle.ask("p521-tweak-verify", committed_key, public_key, data), "ok")
    compare("other data", oracle.ask("p521-tweak-verify", committed_key, public_key, data + b"!"),
            "error commitment-does-not-match")
    for tweak in (0, number, ORDER - number, ORDER, 2**521 - 1, draw.randrange(1, ORDER)):
        tweak_bytes = reference.number_bytes(tweak)
        compare("a raw tweak", oracle.ask("p521-tweak-raw-public", public_key, tweak_bytes),
                answer_of(reference_tweak.public_key_add_raw_tweak, public_key, tweak_bytes))
        compare("a raw tweak of a secret", oracle.ask("p521-tweak-raw-secret", secret, tweak_bytes),
                secret_answer_of(reference_tweak.secret_key_add_raw_tweak, secret, tweak_bytes))


HARDENED = reference_derivation.HARDENED


def derivation_answer(function, *arguments):
    """The oracle's text of an extended key of the reference, or of its refusal."""
    try:
        return "ok " + reference_derivation.write(function(*arguments)).hex()
    except reference.Refusal as refusal:
        text = refusal_text(str(refusal), arguments[-1] if isinstance(arguments[-1], bytes) else b"")
        return f"{text} index={refusal.place}" if hasattr(refusal, "place") else text


def compare_derivations(oracle, draw):
    seed = draw.randbytes(draw.choice([31, 32, 47, 64, 64, 64, 65]))
    compare("a root", oracle.ask("p521-derivation-root", seed),
            derivation_answer(reference_derivation.root_of_seed, seed))
    if not 32 <= len(seed) <= 64:
        return
    root = reference_derivation.root_of_seed(seed)
    public_root = reference_derivation.public_side(root)
    path = [draw.choice([0, HARDENED - 1, HARDENED, 2**32 - 1, draw.randrange(2**32)]) for _ in range(draw.randrange(4))]
    normal_path = [index % HARDENED for index in path]
    for start, command, indexes in ((root, "secret", path), (public_root, "public", path),
                                    (public_root, "public", normal_path)):
        written_path = ",".join(map(str, indexes)) or "-"
        compare("a descendant", oracle.ask(f"p521-derivation-{command}", reference_derivation.write(start), written_path),
                derivation_answer(reference_derivation.walk, start, indexes))
    compare("a public side", oracle.ask("p521-derivation-neuter", reference_derivation.write(root)),
            "ok " + reference_derivation.write(public_root).hex())
    compare("an identifier", oracle.ask("p521-derivation-identifier", public_root[5]),
            "ok " + reference_derivation.identifier(public_root[5]).hex())
    changed = bytearray(reference_derivation.write(root))
    changed[draw.randrange(16)] ^= 1 << draw.randrange(8)
    try:
        expected = "ok " + reference_derivation.write(reference_derivation.read(0, bytes(changed))).hex()
    except reference.Refusal as refusal:
        expected = refusal_text(str(refusal), bytes(changed))
        if str(refusal) == "EXTENDED_KEY_WRONG_KIND":
            expected += f" first_byte={changed[6]}"
    compare("a changed extended key", oracle.ask("p521-derivation-secret", bytes(changed), "-"), expected)


def placed_answer(function, *arguments):
    """The oracle's text of the bytes of a function of the reference, or of a refusal that may name a place."""
    try:
        return ("ok " + function(*arguments).hex()).rstrip()
    except reference.Refusal as refusal:
        text = "error " + str(refusal).lower().replace("_", "-")
        if hasattr(refusal, "place"):
            text += f" index={refusal.place}"
        if getattr(refusal, "first_byte", None) is not None:
            text += f" first_byte={refusal.first_byte}"
        return text


def replaced(values, place, value):
    return values[:place] + [value] + values[place + 1:]


def wrong_shares(shares, place, draw):
    """Lists of shares with a mistake at a place, or not of the right length."""
    share = shares[place]
    yield replaced(shares, place, reference.number_bytes((int.from_bytes(share, "big") + 1) % ORDER))
    yield replaced(shares, place, shares[place - 1])
    yield replaced(shares, place, bytes(66))
    yield replaced(shares, place, reference.number_bytes(draw.choice([ORDER, 2**521 - 1])))
    yield shares[1:]


def wrong_nonces(nonces, place, draw):
    """The same for the public nonces; the last one cancels the others."""
    half = draw.choice([0, 66])

    def with_half(encoding):
        return replaced(nonces, place, nonces[place][:half] + encoding + nonces[place][half + 66:])

    yield replaced(nonces, place, nonces[place - 1])
    yield with_half(reference.number_bytes(PRIME))
    yield with_half(b"\x42" + nonces[place][half + 1:half + 66])
    yield with_half(bytes([draw.choice([0, 1, 0x80, 0x81])]) + draw.randbytes(65))
    yield nonces + [nonces[0]]
    total = reference_musig2.sum_of(reference.decode_point(nonce[half:half + 66], ("", ""))
                                    for other, nonce in enumerate(nonces) if other != place)
    yield with_half(reference.encode_point((total[0], PRIME - total[1])))


def compare_joint_signatures(oracle, draw):
    """A session of two to four members, its shares, its signature, and what is refused."""
    secrets = [reference.number_bytes(draw.randrange(1, ORDER)) for _ in range(draw.choice([2, 2, 3, 4]))]
    keys = [reference.public_key_of(secret) for secret in secrets]
    tweaks = [reference.number_bytes(draw.choice([0, 1, draw.randrange(ORDER)])) for _ in range(draw.randrange(3))]
    message = draw.randbytes(draw.choice(MESSAGE_LENGTHS))
    contexts = {"message": (keys, tweaks, message), "group": (keys, tweaks, None), "key": (None, (), None)}
    group = reference_musig2.Group(keys, tweaks)
    added = b"".join(tweaks)
    compare("a joint key", oracle.ask("p521-musig-group", added, *keys), "ok " + group.public_key.hex())
    compare("sorted keys", oracle.ask("p521-musig-sort", *keys), " ".join(["ok"] + [key.hex() for key in sorted(keys)]))
    modes = [draw.choice(list(contexts)) for _ in secrets]
    fresh = [draw.randbytes(32) for _ in secrets]
    nonces = []
    for mode, secret, seed in zip(modes, secrets, fresh):
        nonces.append(reference_musig2.draw_nonce(secret, contexts[mode], seed)[1])
        compare("a public nonce", oracle.ask("p521-musig-nonce", mode, secret, seed, added, message, *keys),
                "ok " + nonces[-1].hex())
    session = reference_musig2.Session(group, nonces, message)
    fields = (added, message, b"".join(nonces))
    shares = []
    for mode, secret, seed in zip(modes, secrets, fresh):
        shares.append(session.sign_share(secret, secret, contexts[mode], seed))
        compare("a share", oracle.ask("p521-musig-share", mode, secret, seed, added, message, secret, *fields, *keys),
                "ok " + shares[-1].hex())
    signature = session.combine(shares)
    compare("a joint signature", oracle.ask("p521-musig-combine", *fields, b"".join(shares), *keys),
            "ok " + signature.hex())
    compare("a joint signature, verified", oracle.ask("p521-verify", group.public_key, message, signature), "ok")
    place = draw.randrange(len(keys))
    for wrong in wrong_shares(shares, place, draw):
        compare("a wrong share", oracle.ask("p521-musig-combine", *fields, b"".join(wrong), *keys),
                placed_answer(session.combine, wrong))
    mode, secret, seed = modes[place], secrets[place], fresh[place]
    drawn = (mode, secret, seed, added, message)
    for wrong in wrong_nonces(nonces, place, draw):
        compare("a wrong nonce",
                oracle.ask("p521-musig-share", *drawn, secret, added, message, b"".join(wrong), *keys),
                placed_answer(lambda: reference_musig2.Session(group, wrong, message).sign_share(
                    secret, secret, contexts[mode], seed)))
    compare("the nonce of another", oracle.ask("p521-musig-share", *drawn, secrets[place - 1], *fields, *keys),
            placed_answer(session.sign_share, secrets[place - 1], secret, contexts[mode], seed))
    other_group = reference_musig2.Group(keys, tweaks + [reference.number_bytes(7)])
    other_added = added + reference.number_bytes(7)
    for changed_group, changed_added, changed_message in ((other_group, other_added, message),
                                                          (group, added, message + b"!")):
        changed_session = reference_musig2.Session(changed_group, nonces, changed_message)
        compare("a nonce kept for something else",
                oracle.ask("p521-musig-share", *drawn, secret, changed_added, changed_message, b"".join(nonces), *keys),
                placed_answer(changed_session.sign_share, secret, secret, contexts[mode], seed))


def adaptor_answer(function, *arguments):
    """The oracle's text of the bytes of a function of the reference; the last argument is what was read."""
    try:
        return ("ok " + function(*arguments).hex()).rstrip()
    except reference.Refusal as refusal:
        return refusal_text(str(refusal), arguments[-1])


def compare_adaptor_signatures(oracle, draw):
    """An exchange, then what each step refuses."""
    signer, lock, other = (reference.number_bytes(draw_secret(draw)) for _ in range(3))
    message, auxiliary = draw.randbytes(draw.choice(MESSAGE_LENGTHS)), draw.randbytes(32)
    public_key, adaptor_point = reference.public_key_of(signer), reference.public_key_of(lock)
    presignature = reference_adaptor.presign(signer, message, adaptor_point, auxiliary)
    compare("a pre-signature", oracle.ask("p521-adaptor-presign", signer, auxiliary, message, adaptor_point),
            "ok " + presignature.hex())
    signature = reference_adaptor.complete(public_key, message, lock, presignature)
    compare("a completion", oracle.ask("p521-adaptor-complete", public_key, message, lock, presignature),
            "ok " + signature.hex())
    compare("an adaptor secret", oracle.ask("p521-adaptor-extract", adaptor_point, presignature, signature),
            "ok " + lock.hex())
    compare("another secret", oracle.ask("p521-adaptor-complete", public_key, message, other, presignature),
            adaptor_answer(reference_adaptor.complete, public_key, message, other, presignature))
    parts = [presignature[:66], presignature[66:]]
    wrong = [presignature[:-1], presignature + b"\0", adaptor_point + parts[1],
             bytes([presignature[0] | 1 << draw.randrange(1, 7)]) + presignature[1:],
             reference.number_bytes(PRIME) + parts[1], parts[0] + reference.number_bytes(ORDER),
             bytes([draw.choice([0, 1, 0x80, 0x81])]) + draw.randbytes(65) + parts[1],
             parts[0] + reference.number_bytes(draw.randrange(ORDER))]
    for changed in wrong:
        compare("a changed pre-signature", oracle.ask("p521-adaptor-verify", public_key, message, adaptor_point, changed),
                adaptor_answer(reference_adaptor.verify, public_key, message, adaptor_point, changed))
    for name, changed in changed_signatures(signature, draw):
        compare(f"the secret of a signature with {name}",
                oracle.ask("p521-adaptor-extract", adaptor_point, presignature, changed),
                adaptor_answer(reference_adaptor.extract, adaptor_point, presignature, changed))


def compare_shared_key(oracle, draw, dealer_keys, identifiers):
    """The dealer and the members; returns the commitment and the secret shares."""
    commitment = [reference.public_key_of(key) for key in dealer_keys]
    points = b"".join(commitment)
    compare("a commitment", oracle.ask("p521-frost-group", points), "ok " + reference_frost.group_hash(commitment).hex())
    compare("a short commitment", oracle.ask("p521-frost-group", commitment[0]),
            placed_answer(reference_frost.group_hash, commitment[:1]))
    secret_shares = []
    for identifier in identifiers:
        secret_shares.append(reference_frost.deal(dealer_keys, identifier))
        compare("a secret share", oracle.ask("p521-frost-deal", b"".join(dealer_keys), str(identifier)),
                "ok " + secret_shares[-1].hex())
    for identifier, share in ((identifiers[0], secret_shares[0]), (identifiers[0], secret_shares[1]), (0, secret_shares[0]),
                              (identifiers[1], bytes(66)), (identifiers[1], reference.number_bytes(ORDER))):
        compare("the acceptance of a share", oracle.ask("p521-frost-accept", points, str(identifier), share),
                placed_answer(reference_frost.accept, commitment, identifier, share))
    return commitment, secret_shares


def creation_answer(function, *arguments):
    """The oracle's text of what a creation gives, or of its refusal, which may have a cause."""
    try:
        return function(*arguments)
    except reference.Refusal as refusal:
        text = "error " + str(refusal).lower().replace("_", "-")
        if hasattr(refusal, "place"):
            text += f" index={refusal.place}"
        if hasattr(refusal, "cause"):
            text += refusal_text(refusal.cause, refusal.proof).replace("error ", " cause=").replace("first", "cause_first")
        return text


def compare_key_creation(oracle, draw):
    """A key that its members create together, and what is refused."""
    threshold, member_count = draw.choice([(2, 2), (2, 3), (3, 3)])
    terms = (draw.randbytes(32), threshold, member_count)
    fields = (terms[0], str(threshold), str(member_count))
    keys = [[reference.number_bytes(draw.randrange(1, ORDER)) for _ in range(threshold)] for _ in range(member_count)]
    contributions = []
    for place, own_keys in enumerate(keys):
        auxiliary = draw.randbytes(32)
        proof = reference_frost.prove_possession(terms, place + 1, own_keys, auxiliary)
        compare("a proof of possession", oracle.ask("p521-frost-prove", *fields, str(place + 1), b"".join(own_keys),
                                                    auxiliary), "ok " + proof.hex())
        contributions.append(([reference.public_key_of(key) for key in own_keys], proof))

    def published(some_contributions):
        return (b"".join(b"".join(commitment) for commitment, _ in some_contributions),
                b"".join(proof for _, proof in some_contributions))

    def created(some_terms, some_contributions):
        creation = reference_frost.Creation(some_terms, some_contributions)
        return f"ok {creation.transcript.hex()} {reference_frost.group_hash(creation.group_commitment).hex()}"

    creation = reference_frost.Creation(terms, contributions)
    compare("a creation", oracle.ask("p521-frost-create", *fields, *published(contributions)), created(terms, contributions))
    place = draw.randrange(member_count)
    changed_proof = bytearray(contributions[place][1])
    changed_proof[draw.randrange(131)] ^= 1 << draw.randrange(8)
    for changed in (replaced(contributions, place, (contributions[place][0], bytes(changed_proof))),
                    contributions[1:] + contributions[:1]):
        compare("a changed contribution", oracle.ask("p521-frost-create", *fields, *published(changed)),
                creation_answer(created, terms, changed))
    receiver = draw.randrange(1, member_count + 1)
    dealt = [reference_frost.deal(own_keys, receiver) for own_keys in keys]
    transcripts = [creation.transcript] * member_count

    def finished(some_dealt, some_transcripts):
        share = creation.finish(receiver, some_dealt, some_transcripts)
        return "ok " + reference.public_key_of(share).hex()

    for some_dealt, some_transcripts in ((dealt, transcripts), (replaced(dealt, place, dealt[place - 1]), transcripts),
                                         (dealt, replaced(transcripts, place, bytes(64)))):
        compare("the end of a creation", oracle.ask("p521-frost-finish", *fields, *published(contributions), str(receiver),
                                                    b"".join(some_dealt), b"".join(some_transcripts)),
                creation_answer(finished, some_dealt, some_transcripts))


def compare_threshold_signatures(oracle, draw):
    """A shared key, a signature by enough members, and what is refused; then a key created together."""
    compare_key_creation(oracle, draw)
    dealer_keys = [reference.number_bytes(draw.randrange(1, ORDER)) for _ in range(draw.choice([2, 2, 3, 4]))]
    identifiers = sorted(draw.sample([1, 2, 3, 4, 5, 300, 65535], len(dealer_keys) + draw.randrange(2)))
    commitment, secret_shares = compare_shared_key(oracle, draw, dealer_keys, identifiers)
    points, message = b"".join(commitment), draw.randbytes(draw.choice(MESSAGE_LENGTHS))
    fresh = [draw.randbytes(64) for _ in identifiers]
    nonces = []
    for identifier, share, seed in zip(identifiers, secret_shares, fresh):
        nonces.append(reference_frost.draw_nonce(share, seed)[1])
        compare("a public nonce", oracle.ask("p521-frost-nonce", points, str(identifier), share, seed),
                "ok " + nonces[-1].hex())

    def fields(some_identifiers=identifiers, some_nonces=nonces):
        listed = b"".join(identifier.to_bytes(2, "big") for identifier in some_identifiers)
        return points, listed, b"".join(some_nonces), message

    session = reference_frost.Session(commitment, list(zip(identifiers, nonces)), message)
    shares = []
    for identifier, share, seed in zip(identifiers, secret_shares, fresh):
        shares.append(session.sign(identifier, share, seed))
        owner = (str(identifier), share)
        compare("a share", oracle.ask("p521-frost-share", *fields(), *owner, *owner, seed), "ok " + shares[-1].hex())
    signature = session.combine(shares)
    compare("a threshold signature", oracle.ask("p521-frost-combine", *fields(), b"".join(shares)),
            "ok " + signature.hex())
    compare("a threshold signature, verified", oracle.ask("p521-verify", commitment[0], message, signature), "ok")
    place = draw.randrange(len(identifiers))
    for wrong in wrong_shares(shares, place, draw):
        compare("a wrong share", oracle.ask("p521-frost-combine", *fields(), b"".join(wrong)),
                placed_answer(session.combine, wrong))
    owner = (str(identifiers[place]), secret_shares[place])
    half = draw.choice([0, 66])
    wrong_points = [reference.number_bytes(PRIME), b"\x42" + nonces[place][half + 1:half + 66],
                    bytes([draw.choice([0, 1, 0x80, 0x81])]) + draw.randbytes(65)]
    wrong_lists = [(identifiers, replaced(nonces, place, nonces[place][:half] + point + nonces[place][half + 66:]))
                   for point in wrong_points]
    wrong_lists += [(identifiers[1:], nonces[1:]), (identifiers[:1], nonces[:1]), (identifiers[::-1], nonces),
                    ([0] + identifiers[1:], nonces), (replaced(identifiers, 1, identifiers[0]), nonces)]
    for some_identifiers, some_nonces in wrong_lists:
        compare("a wrong list", oracle.ask("p521-frost-share", *fields(some_identifiers, some_nonces), *owner, *owner,
                                           fresh[place]),
                placed_answer(lambda: reference_frost.Session(
                    commitment, list(zip(some_identifiers, some_nonces)), message).sign(
                        identifiers[place], secret_shares[place], fresh[place])))
    other = (identifiers[place - 1], secret_shares[place - 1])
    compare("the nonce of another", oracle.ask("p521-frost-share", *fields(), *owner, str(other[0]), other[1], fresh[place]),
            placed_answer(session.sign, identifiers[place], secret_shares[place], fresh[place], other))


MODULES = {"adaptor": compare_adaptor_signatures, "derivation": compare_derivations,
           "frost": compare_threshold_signatures, "musig2": compare_joint_signatures, "tweak": compare_tweaks}


def main():
    if len(sys.argv) < 4 or not set(sys.argv[4:]) <= set(MODULES):
        sys.exit(__doc__)
    oracle, count, draw = Oracle(sys.argv[1]), int(sys.argv[2]), random.Random(sys.argv[3])
    cases = []
    compare_secret_refusals(oracle, draw)
    for number in range(1, count + 1):
        cases.append(compare_case(oracle, draw))
        del cases[:-100]
        compare_arithmetic(oracle, draw)
        compare_multiplication(oracle, draw)
        for module in sys.argv[4:]:
            MODULES[module](oracle, draw)
        if number % CASES_BETWEEN_BATCHES == 0:
            compare_batch(oracle, draw, cases)
            print(f"{number} cases, no difference", flush=True)
    print(f"done: {count} cases, no difference")


if __name__ == "__main__":
    main()
