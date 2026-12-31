# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The comparison of two programs, on stand-ins that answer as told: `python3 -m unittest test_compare_programs`."""

import random
import unittest

import compare_programs

SHARE_IS_ZERO = "error frost-secret-share-is-zero"
IDENTIFIER_ZERO = "error frost-identifier-zero"
NONCE_REFUSED = "error frost-nonce-refused"
SECRETS = [compare_programs.number_bytes(number) for number in range(3, 40)]
SEED = "a refused share"


class StandIn:
    """A program that answers the requests of a threshold signature as it is told, and keeps what it was asked."""

    def __init__(self, path, refuses_shares):
        self.path = path
        self.refuses_shares = refuses_shares
        self.requests = []

    def ask(self, requests):
        self.requests.extend(requests)
        return [self.answer(request) for request in requests]

    def answer(self, request):
        words = request.split()
        if words[0] != "p521-frost-deal":
            return self.answer_other(words[0])
        if words[-1] == "0":
            return IDENTIFIER_ZERO
        if self.refuses_shares:
            return SHARE_IS_ZERO
        return "ok " + "11" * 66

    @staticmethod
    def answer_other(command):
        if command == "p521-frost-nonce":
            # The case ends there: what comes after the nonces is not what these tests look at.
            return NONCE_REFUSED
        return "ok " + "22" * 66


class NeverRare(random.Random):
    """Draws as the comparison does, except that the rare branches, below a fraction, are never taken."""

    def random(self):
        return 0.5

    # Defined again so that whole numbers are still drawn from bits, and not from `random`, which no longer moves.
    def getrandbits(self, bit_count):
        return super().getrandbits(bit_count)


def compare_with(first, second):
    return compare_programs.compare_threshold_signatures([first, second], NeverRare(SEED), SECRETS)


class RefusedShareTests(unittest.TestCase):
    def test_passing_shares_given_by_both_lead_to_their_nonces(self):
        first, second = StandIn("first", False), StandIn("second", False)
        compare_with(first, second)
        self.assertTrue(any(request.startswith("p521-frost-nonce") for request in first.requests))

    def test_breaking_a_share_refused_by_both_ends_the_case_without_an_error(self):
        first, second = StandIn("first", True), StandIn("second", True)
        answers = compare_with(first, second)
        self.assertEqual(answers[-1], SHARE_IS_ZERO)
        self.assertFalse(any(request.startswith("p521-frost-nonce") for request in first.requests))

    def test_neutral_a_refused_share_keeps_every_answer_already_compared(self):
        first, second = StandIn("first", True), StandIn("second", True)
        answers = compare_with(first, second)
        asked = first.requests[len(first.requests) - len(answers):]
        self.assertEqual(answers, [first.answer(request) for request in asked])

    def test_inverse_a_share_refused_by_one_program_only_is_a_difference(self):
        with self.assertRaisesRegex(SystemExit, "DIFFERENCE"):
            compare_with(StandIn("first", True), StandIn("second", False))

    def test_derived_the_same_seed_asks_the_same_requests(self):
        first_run, second_run = StandIn("first", True), StandIn("first", True)
        compare_with(first_run, StandIn("second", True))
        compare_with(second_run, StandIn("second", True))
        self.assertEqual(first_run.requests, second_run.requests)


if __name__ == "__main__":
    unittest.main()
