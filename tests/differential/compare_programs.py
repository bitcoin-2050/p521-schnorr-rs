# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Compares two programs that speak the protocol of the oracle, on drawn requests, answer for answer.

  python3 compare_programs.py <first program> <second program> <number of cases> <any word as a seed> [<module>...]

A module is a word such as `tweak`: both programs must have been built with it.

Unlike compare_with_reference.py it knows no right answer, so it is fast: both programs get the same
requests and must give the same text, refusals and their values included. Stops at the first difference.
"""

import random
import subprocess
import sys

ORDER = int("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)
PRIME = 2**521 - 1
CASES_PER_ROUND = 200
BATCH_SIZES = [1, 2, 63, 64, 65, 100]


class Program:
    def __init__(self, path):
        self.path = path
        self.process = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, requests):
        """The answers to many requests. Few enough at once for the pipes to hold them."""
        answers = []
        for request in requests:
            self.process.stdin.write(request + "\n")
            self.process.stdin.flush()
            answers.append(self.process.stdout.readline().rstrip("\n"))
        return answers


def text(data):
    return data.hex() or "-"


def number_bytes(number):
    return number.to_bytes(66, "big")


def ask_both(programs, requests):
    first, second = (program.ask(requests) for program in programs)
    for request, left, right in zip(requests, first, second):
        if left != right or not left:
            sys.exit(f"DIFFERENCE\n  request: {request}\n  {programs[0].path}: {left}\n  {programs[1].path}: {right}")
    return first


def limbs(draw):
    """Limbs anywhere within the bounds of a tight element, its edges included."""
    values = [draw.choice([0, 2**58 - 1, 2**59 - 1, draw.randrange(2**59)]) for _ in range(8)]
    values.append(draw.choice([0, 2**57 - 1, 2**58 - 1, draw.randrange(2**58)]))
    return ",".join(f"{value:x}" for value in values)


def arithmetic_requests(draw):
    for operation in ("add", "sub", "mul"):
        yield f"p521-field {operation} {limbs(draw)} {limbs(draw)}"
    for operation in ("square", "negate", "double", "invert", "sqrt", "identity"):
        yield f"p521-field {operation} {limbs(draw)}"
    left, right = (text(number_bytes(draw.choice([0, 1, ORDER - 1, draw.randrange(ORDER)]))) for _ in range(2))
    yield f"p521-scalar add {left} {right}"
    yield f"p521-scalar mul {left} {right}"
    yield f"p521-scalar negate {left}"
    yield f"p521-scalar-reduce {text(draw.randbytes(draw.randrange(1, 131)))}"


def altered(data, draw):
    """A copy with one change: a bit, a length, or an edge value."""
    kind = draw.randrange(5)
    changed = bytearray(data)
    if kind < 2:
        bit = draw.randrange(8 * len(changed)) if kind == 0 else draw.randrange(8)
        changed[bit // 8] ^= 1 << bit % 8
        return bytes(changed)
    if kind == 2:
        return data[:draw.randrange(len(data))]
    start = draw.choice([0, 66]) if len(data) > 66 else 0
    edge = number_bytes(draw.choice([0, 1, PRIME - 1, PRIME, ORDER - 1, ORDER]))
    changed[start:start + 65] = edge[1:]
    if kind == 4:
        changed[0] |= 3
    return bytes(changed[:len(data)])


def tweak_inputs(draw, secrets):
    """Two secrets, some data, and a number to add, its edges included."""
    secret, other_secret = draw.sample(secrets, 2)
    data = draw.randbytes(draw.choice([0, 1, 32, 32, 66, 136, 300]))
    number = int.from_bytes(secret, "big")
    raw = number_bytes(draw.choice([0, 1, number, (ORDER - number) % ORDER, ORDER - 1, ORDER, 2**521 - 1]
                                   + [draw.randrange(ORDER)] * 7))
    return secret, other_secret, data, raw


def compare_tweaks(programs, draw, secrets):
    secret, other_secret, data, raw = tweak_inputs(draw, secrets)
    keys = ask_both(programs, [f"p521-public-key {text(secret)}", f"p521-public-key {text(other_secret)}"])
    requests = [f"p521-tweak-commit-secret {text(secret)} {text(data)}",
                f"p521-tweak-raw-secret {text(secret)} {text(raw)}"]
    if not all(key.startswith("ok") for key in keys):
        return ask_both(programs, requests)
    key, other_key = (key[3:] for key in keys)
    committed = ask_both(programs, [f"p521-tweak-commit-public {key} {text(data)}"])[0][3:]
    changed = altered(data, draw) if data else b"x"
    requests += [f"p521-tweak-verify {committed} {key} {text(data)}",
                 f"p521-tweak-verify {committed} {key} {text(changed)}",
                 f"p521-tweak-verify {committed} {other_key} {text(data)}",
                 f"p521-tweak-verify {text(altered(bytes.fromhex(committed), draw))} {key} {text(data)}",
                 f"p521-tweak-raw-public {key} {text(raw)}"]
    return ask_both(programs, requests)


HARDENED = 2**31


def draw_index(draw):
    return draw.choice([0, 1, HARDENED - 1, HARDENED, 2**32 - 1] + [draw.randrange(2**32)] * 5)


def altered_envelope(envelope, draw):
    """A copy of an extended key with one byte of its head changed, or a change anywhere."""
    if draw.random() < 0.5:
        return altered(envelope, draw)
    changed = bytearray(envelope)
    changed[draw.randrange(16)] = draw.choice([0, 1, 2, 255])
    return bytes(changed)


def compare_derivations(programs, draw, secrets):
    seed = draw.randbytes(draw.choice([31, 32, 33, 48, 64, 64, 64, 65]))
    answers = ask_both(programs, [f"p521-derivation-root {text(seed)}"])
    if not answers[0].startswith("ok"):
        return answers
    root = answers[0][3:]
    indexes = [draw_index(draw) for _ in range(draw.choice([0, 1, 1, 2, 3, 5]))]
    path = ",".join(map(str, indexes)) or "-"
    normal_path = ",".join(str(index % HARDENED) for index in indexes) or "-"
    answers += ask_both(programs, [f"p521-derivation-neuter {root}"])
    public_root = answers[-1][3:]
    changed = text(altered_envelope(bytes.fromhex(root), draw))
    changed_public = text(altered_envelope(bytes.fromhex(public_root), draw))
    answers += ask_both(programs, [
        f"p521-derivation-secret {root} {path}", f"p521-derivation-secret {root} {normal_path}",
        f"p521-derivation-public {public_root} {path}", f"p521-derivation-public {public_root} {normal_path}",
        f"p521-derivation-secret {changed} {path}", f"p521-derivation-public {changed_public} {normal_path}",
        f"p521-derivation-secret {public_root} -", f"p521-derivation-identifier {public_root[160:]}"])
    if draw.random() < 0.02:
        deep_path = ",".join(["0"] * draw.choice([254, 255, 256]))
        answers += ask_both(programs, [f"p521-derivation-secret {root} {deep_path}",
                                       f"p521-derivation-public {public_root} {deep_path}"])
    return answers


def altered_piece(pieces, draw):
    """The pieces with one of them changed, repeated, or left out."""
    pieces = list(pieces)
    place = draw.randrange(len(pieces))
    kind = draw.randrange(4)
    if kind == 0:
        pieces[place] = pieces[place - 1]
    elif kind == 1:
        del pieces[place]
    else:
        whole = altered(pieces[place], draw) + bytes(len(pieces[place]))
        pieces[place] = whole[:len(pieces[place])]
    return pieces


def joint_tweaks(draw):
    """The numbers added to a joint key, now and then one that is refused."""
    numbers = [draw.choice([0, 1, ORDER - 1] + [draw.randrange(ORDER)] * 5)
               for _ in range(draw.choice([0, 0, 1, 2]))]
    if draw.random() < 0.05:
        numbers.append(draw.choice([ORDER, 2**521 - 1]))
    return text(b"".join(map(number_bytes, numbers)))


def compare_joint_signatures(programs, draw, secrets):
    """A whole session, then the same with one thing changed at each step."""
    good_secrets = [secret for secret in secrets if 0 < int.from_bytes(secret, "big") < ORDER]
    members = draw.sample(good_secrets, draw.choice([1] + [2] * 9 + [3] * 6 + [5, 5, 9]))
    keys = [answer[3:] for answer in ask_both(programs, [f"p521-public-key {text(secret)}" for secret in members])]
    group = " ".join(keys)
    tweaks, message = joint_tweaks(draw), text(draw.randbytes(draw.choice([0, 1, 32, 32, 32, 150])))
    answers = ask_both(programs, [f"p521-musig-group {tweaks} {group}", f"p521-musig-sort {group}",
                                  f"p521-musig-group {tweaks} {group} {draw.choice(keys)}"])
    if not answers[0].startswith("ok"):
        return answers
    draws = [f"{draw.choice(['message', 'group', 'key'])} {text(secret)} {text(draw.randbytes(32))} {tweaks} {message}"
             for secret in members]
    nonces = ask_both(programs, [f"p521-musig-nonce {drawn} {group}" for drawn in draws])
    public_nonces = [bytes.fromhex(nonce[3:]) for nonce in nonces]
    session = f"{tweaks} {message} {text(b''.join(public_nonces))}"
    shares = ask_both(programs, [f"p521-musig-share {drawn} {text(secret)} {session} {group}"
                                 for drawn, secret in zip(draws, members)])
    share_bytes = [bytes.fromhex(share[3:]) for share in shares]
    answers += nonces + shares
    answers += ask_both(programs, [f"p521-musig-combine {session} {text(b''.join(share_bytes))} {group}"])
    joint_key, signature = answers[0][3:], answers[-1][3:]
    changed_nonces = f"{tweaks} {message} {text(b''.join(altered_piece(public_nonces, draw)))}"
    other_message = f"{tweaks} {text(b'another message')} {text(b''.join(public_nonces))}"
    other_group = f"{text(number_bytes(7))} {message} {text(b''.join(public_nonces))}"
    place = draw.randrange(len(members))
    requests = [f"p521-verify {joint_key} {message} {signature}",
                f"p521-musig-combine {session} {text(b''.join(altered_piece(share_bytes, draw)))} {group}",
                f"p521-musig-verify-share {session} {place} {text(share_bytes[place])} {group}",
                f"p521-musig-verify-share {session} {place + 1} {text(share_bytes[place])} {group}"]
    for changed in (changed_nonces, other_message, other_group):
        requests.append(f"p521-musig-share {draws[place]} {text(members[place])} {changed} {group}")
    requests.append(f"p521-musig-share {draws[place]} {text(members[place - 1])} {session} {group}")
    stranger = draw.choice(secrets)
    requests += [f"p521-musig-nonce group {text(stranger)} {text(draw.choice([bytes(32), b'x' * 32]))} {tweaks} "
                 f"{message} {group}"]
    return answers + ask_both(programs, requests)


def altered_statement(statement, draw):
    """(public key, message, adaptor point) with one of them changed."""
    changed = list(statement)
    place = draw.randrange(3)
    changed[place] = altered(changed[place], draw) if changed[place] else b"x"
    return " ".join(map(text, changed))


def compare_adaptor_signatures(programs, draw, secrets):
    """A pre-signature, its completion and its secret, then the same with one thing changed at each step."""
    signer, lock, other = draw.sample(secrets, 3)
    message = draw.randbytes(draw.choice([0, 1, 32, 32, 32, 150]))
    keys = ask_both(programs, [f"p521-public-key {text(secret)}" for secret in (signer, lock)])
    auxiliary = text(draw.randbytes(32))
    if not all(key.startswith("ok") for key in keys):
        return ask_both(programs, [f"p521-adaptor-presign {text(signer)} {auxiliary} {text(message)} "
                                   f"{text(altered(number_bytes(7), draw))}"])
    public_key, adaptor_point = (bytes.fromhex(key[3:]) for key in keys)
    statement = (public_key, message, adaptor_point)
    answers = ask_both(programs, [f"p521-adaptor-presign {text(signer)} {auxiliary} {text(message)} {text(adaptor_point)}"])
    presignature = bytes.fromhex(answers[0][3:])
    completion = f"p521-adaptor-complete {text(public_key)} {text(message)}"
    answers += ask_both(programs, [f"{completion} {text(lock)} {text(presignature)}"])
    signature = bytes.fromhex(answers[-1][3:])
    without_a_nonce = adaptor_point + presignature[66:]
    changed = text(altered(presignature, draw))
    requests = [f"p521-verify {text(public_key)} {text(message)} {text(signature)}",
                f"p521-adaptor-extract {text(adaptor_point)} {text(presignature)} {text(signature)}",
                f"p521-adaptor-extract {text(adaptor_point)} {text(presignature)} {text(altered(signature, draw))}",
                f"p521-adaptor-extract {text(adaptor_point)} {changed} {text(signature)}",
                f"p521-adaptor-extract {text(public_key)} {text(presignature)} {text(signature)}",
                f"{completion} {text(other)} {text(presignature)}", f"{completion} {text(lock)} {changed}"]
    for described, given in ((" ".join(map(text, statement)), presignature), (altered_statement(statement, draw), presignature),
                             (" ".join(map(text, statement)), without_a_nonce)):
        requests.append(f"p521-adaptor-verify {described} {text(given)}")
    requests.append(f"p521-adaptor-verify {' '.join(map(text, statement))} {changed}")
    return answers + ask_both(programs, requests)


def identifier_list(identifiers):
    return text(b"".join(identifier.to_bytes(2, "big") for identifier in identifiers))


def draw_fresh(draw):
    """The random bytes of a threshold nonce, now and then bytes that are refused."""
    half = draw.randbytes(32)
    if draw.random() < 0.05:
        return draw.choice([bytes(64), half + half, half + bytes(32), bytes(32) + half])
    return half + draw.randbytes(32)


def compare_key_creation(programs, draw, secrets):
    """A key that its members create together, then the same with one thing changed at each step."""
    threshold, member_count = draw.choice([(2, 2), (2, 3), (3, 3), (2, 4), (3, 5), (4, 6)])
    good_secrets = [secret for secret in secrets if 0 < int.from_bytes(secret, "big") < ORDER]
    keys = [draw.sample(good_secrets, threshold) for _ in range(member_count)]
    context = text(draw.randbytes(32))
    terms = f"{context} {threshold} {member_count}"
    numbers = range(1, member_count + 1)
    points = [answer[3:] for answer in ask_both(programs, [f"p521-public-key {text(key)}" for own in keys for key in own])]
    joined_keys = [text(b"".join(own)) for own in keys]
    proofs = [answer[3:] for answer in ask_both(programs, [
        f"p521-frost-prove {terms} {number} {own} {text(draw.randbytes(32))}" for number, own in zip(numbers, joined_keys)])]
    published = f"{''.join(points)} {''.join(proofs)}"
    answers = ask_both(programs, [f"p521-frost-create {terms} {published}"])
    if not answers[0].startswith("ok"):
        return answers
    transcript = answers[0].split()[1]
    receiver = draw.choice(numbers)
    dealt = [answer[3:] for answer in ask_both(programs, [f"p521-frost-deal {own} {receiver}" for own in joined_keys])]
    end = f"{receiver} {''.join(dealt)} {transcript * member_count}"
    changed_proofs = list(proofs)
    place = draw.randrange(member_count)
    changed_proofs[place] = text((altered(bytes.fromhex(proofs[place]), draw) + bytes(131))[:131])
    changed_dealt = list(dealt)
    changed_dealt[place] = text((altered(bytes.fromhex(dealt[place]), draw) + bytes(66))[:66])
    changed_transcripts = altered(bytes.fromhex(transcript * member_count), draw).ljust(64 * member_count, b"\0")
    swapped = "".join(points[threshold:] + points[:threshold]) + " " + "".join(proofs[1:] + proofs[:1])
    return answers + ask_both(programs, [
        f"p521-frost-finish {terms} {published} {end}",
        f"p521-frost-finish {terms} {published} {draw.choice([0, member_count + 1])} {''.join(dealt)} {transcript * member_count}",
        f"p521-frost-finish {terms} {published} {receiver} {''.join(changed_dealt)} {transcript * member_count}",
        f"p521-frost-finish {terms} {published} {receiver} {''.join(dealt)} {text(changed_transcripts[:64 * member_count])}",
        f"p521-frost-create {terms} {''.join(points)} {''.join(changed_proofs)}",
        f"p521-frost-create {terms} {swapped}",
        f"p521-frost-create {text(draw.randbytes(32))} {threshold} {member_count} {published}",
        f"p521-frost-create {context} {draw.choice([0, 1, 65536])} {member_count} {published}",
        f"p521-frost-create {context} {threshold} {draw.choice([threshold - 1, 65536])} {published}",
        f"p521-frost-prove {terms} {draw.choice([0, member_count + 1])} {joined_keys[0]} {context}"])


def compare_threshold_signatures(programs, draw, secrets):
    """A shared key and a signature by some of its members, then the same with one thing changed at each step."""
    if draw.random() < 0.25:
        return compare_key_creation(programs, draw, secrets)
    dealer_keys = draw.sample(secrets, draw.choice([2, 2, 2, 3, 3, 4, 6]))
    dealt_keys = text(b"".join(dealer_keys))
    if draw.random() < 0.02 or not all(0 < int.from_bytes(key, "big") < ORDER for key in dealer_keys):
        few_keys = text(b"".join(dealer_keys[:draw.randrange(3)]))
        return ask_both(programs, [f"p521-frost-deal {dealt_keys} 1", f"p521-frost-deal {few_keys} 1"])
    points = [answer[3:] for answer in ask_both(programs, [f"p521-public-key {text(key)}" for key in dealer_keys])]
    commitment = "".join(points)
    identifiers = sorted(draw.sample([1, 2, 3, 4, 5, 6, 7, 8, 300, 40000, 65534, 65535],
                                     draw.randrange(len(points), len(points) + 3)))
    answers = ask_both(programs, [f"p521-frost-group {commitment}", f"p521-frost-group {commitment[:132]}"]
                       + [f"p521-frost-deal {dealt_keys} {identifier}" for identifier in [0] + identifiers])
    share_answers = answers[3:]
    # A share can be refused: zero, for the keys 2 and n - 1 at the identifier 2. Both programs refused it alike,
    # and there is nothing to sign with.
    if not all(answer.startswith("ok") for answer in share_answers):
        return answers
    secret_shares = [answer[3:] for answer in share_answers]
    fresh = [text(draw_fresh(draw)) for _ in identifiers]
    owners = [f"{identifier} {share}" for identifier, share in zip(identifiers, secret_shares)]
    nonces = ask_both(programs, [f"p521-frost-nonce {commitment} {owner} {seed}" for owner, seed in zip(owners, fresh)])
    answers += nonces
    place = draw.randrange(len(identifiers))
    changed_share = text(altered(bytes.fromhex(secret_shares[place]), draw).ljust(66, b"\0"))
    answers += ask_both(programs, [f"p521-frost-accept {commitment} {owners[place]}",
                                   f"p521-frost-accept {commitment} {identifiers[place]} {changed_share}",
                                   f"p521-frost-accept {commitment} {identifiers[place - 1]} {secret_shares[place]}"])
    if not all(nonce.startswith("ok") for nonce in nonces):
        return answers
    public_nonces = [bytes.fromhex(nonce[3:]) for nonce in nonces]
    message = text(draw.randbytes(draw.choice([0, 1, 32, 32, 32, 150])))

    def session(some_identifiers=identifiers, some_nonces=public_nonces, some_message=message):
        return f"{commitment} {identifier_list(some_identifiers)} {text(b''.join(some_nonces))} {some_message}"

    shares = ask_both(programs, [f"p521-frost-share {session()} {owner} {owner} {seed}"
                                 for owner, seed in zip(owners, fresh)])
    share_bytes = [bytes.fromhex(share[3:]) for share in shares]
    answers += shares + ask_both(programs, [f"p521-frost-combine {session()} {text(b''.join(share_bytes))}"])
    signature = answers[-1][3:]
    drawn = f"{owners[place]} {fresh[place]}"
    others = identifiers[:place] + identifiers[place + 1:]
    fewer = session(others, public_nonces[:place] + public_nonces[place + 1:])
    shuffled = draw.sample(identifiers, len(identifiers))
    changed_nonces = list(public_nonces)
    changed_nonces[place] = (altered(public_nonces[place], draw) + bytes(132))[:132]
    requests = [f"p521-verify {points[0]} {message} {signature}",
                f"p521-frost-combine {session()} {text(b''.join(altered_piece(share_bytes, draw)))}",
                f"p521-frost-verify-share {session()} {place} {text(share_bytes[place])}",
                f"p521-frost-verify-share {session()} {place + 1} {text(share_bytes[place])}",
                f"p521-frost-share {session()} {owners[place - 1]} {drawn}"]
    for changed in (fewer, session(shuffled), session([0] + identifiers[1:]), session(some_nonces=changed_nonces),
                    session(some_message=text(b"another message"))):
        requests.append(f"p521-frost-share {changed} {owners[place]} {drawn}")
    return answers + ask_both(programs, requests)


MODULES = {"adaptor": compare_adaptor_signatures, "derivation": compare_derivations,
           "frost": compare_threshold_signatures, "musig2": compare_joint_signatures, "tweak": compare_tweaks}


def compare_round(programs, draw, modules):
    secrets = [number_bytes(draw.choice([1, 2, ORDER - 1, ORDER, 0]) if draw.random() < 0.02
                            else draw.randrange(1, ORDER)) for _ in range(CASES_PER_ROUND)]
    messages = [draw.randbytes(draw.choice([0, 1, 32, 32, 32, 136, 200])) for _ in secrets]
    keys = ask_both(programs, [f"p521-public-key {text(secret)}" for secret in secrets])
    signatures = ask_both(programs, [f"p521-sign {text(secret)} {text(draw.randbytes(32))} {text(message)}"
                                     for secret, message in zip(secrets, messages)])
    good = [(bytes.fromhex(key[3:]), message, bytes.fromhex(signature[3:]))
            for key, message, signature in zip(keys, messages, signatures) if key.startswith("ok")]
    requests = []
    for key, message, signature in good:
        requests.append(f"p521-verify {text(key)} {text(message)} {text(signature)}")
        requests.append(f"p521-verify {text(key)} {text(message)} {text(altered(signature, draw))}")
        requests.append(f"p521-verify {text(altered(key, draw))} {text(message)} {text(signature)}")
        challenge = draw.choice([bytes(32), b"\xff" * 32, draw.randbytes(32)])
        requests.append(f"p521-generator-minus-point {text(number_bytes(draw.randrange(ORDER)))} "
                        f"{text(challenge)} {text(key)}")
        requests.extend(arithmetic_requests(draw))
    verdicts = ask_both(programs, requests)
    refused = sum(verdict.startswith("error") for verdict in verdicts)
    batch = draw.sample(good, min(draw.choice(BATCH_SIZES), len(good)))
    if draw.random() < 0.5:
        index = draw.randrange(len(batch))
        batch[index] = (batch[index][0], batch[index][1], altered(batch[index][2], draw))
    fields = " ".join(text(field) for case in batch for field in case)
    weights = text(draw.randbytes(66 * draw.choice([len(batch), len(batch), len(batch) // 2 + 1])))
    ask_both(programs, [f"p521-batch draft {len(batch)} {weights} {fields}"])
    answer_count = 2 * len(secrets) + len(requests) + 1
    for module in modules:
        for _ in secrets:
            module_answers = MODULES[module](programs, draw, secrets)
            answer_count += len(module_answers)
            refused += sum(answer.startswith("error") for answer in module_answers)
    return answer_count, refused


def main():
    if len(sys.argv) < 5 or not set(sys.argv[5:]) <= set(MODULES):
        sys.exit(__doc__)
    programs = [Program(sys.argv[1]), Program(sys.argv[2])]
    count, draw = int(sys.argv[3]), random.Random(sys.argv[4])
    answers, refusals, cases = 0, 0, 0
    while cases < count:
        round_answers, round_refusals = compare_round(programs, draw, sys.argv[5:])
        answers += round_answers
        refusals += round_refusals
        cases += CASES_PER_ROUND
        if cases % (25 * CASES_PER_ROUND) == 0:
            print(f"{cases} cases, {answers} answers, {refusals} refusals, no difference", flush=True)
    print(f"done: {cases} cases, {answers} answers, {refusals} refusals, no difference")


if __name__ == "__main__":
    main()
