# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tests of what checks.py chooses to run, and counts: python3 -B -m unittest discover -s reproduce

The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.
"""

import pathlib
import re
import types
import unittest
import unittest.mock

import checks

CARGO_OUTPUT = """
test verify::passing_a_signature ... ok
test draft_vectors::passing_a_file ... ignored, reads the files that are downloaded
test keys::breaking_a_key ... FAILED
"""

BENCH_OUTPUT = """
test failing_machine::breaking_a_product_that_failed_writes_no_secret ... ignored
openssl: OpenSSL 3.5.10 1 Dec 2026
| Operation | This crate | Other | Unit |
| --- | ---: | ---: | --- |
| Verify | 96.9 | 218.3 (OpenSSL) | µs |
| Verify 256 signatures, as a batch or one by one | 17.3 | 24.8 (this crate, one by one) | ms |
"""


def chosen_checks():
    options = types.SimpleNamespace(quick=False, work=pathlib.Path("/work"), reference=pathlib.Path("/reference"),
                                    c_library="/c-library",
                                    known_compilers=True)
    with unittest.mock.patch("platform.system", return_value="Linux"):
        return checks.Lists(options).all()


def words_of(some_checks):
    return "\n".join(" ".join(map(str, command.arguments)) for check in some_checks for command in check.commands)


class ChosenTestsTests(unittest.TestCase):
    def test_passing_each_test_that_cargo_ignores_has_its_check(self):
        words = words_of(chosen_checks())
        files = [file for file in (checks.CRATE / "tests").glob("*.rs")
                 if "#[ignore" in file.read_text(encoding="utf-8")]
        self.assertNotEqual(files, [])
        for file in files:
            self.assertRegex(words, rf"--test {file.stem} -- --ignored")

    def test_breaking_a_test_that_did_not_pass_is_not_counted(self):
        self.assertEqual(len(re.findall(checks.PASSED_TESTS, CARGO_OUTPUT, re.MULTILINE)), 1)

    def test_passing_each_operation_of_the_bench_is_counted_and_shown_with_its_title(self):
        [speeds] = [check for check in chosen_checks() if check.title.startswith("speeds")]
        self.assertEqual(len(re.findall(speeds.count_pattern, BENCH_OUTPUT, re.MULTILINE)), 2)
        shown = [line for line in BENCH_OUTPUT.splitlines() if re.search(speeds.shown_pattern, line)]
        self.assertEqual([line.split(" ")[1] for line in shown], ["OpenSSL", "Operation", "Verify", "Verify"])

    def test_neutral_the_short_run_holds_nothing_that_the_long_one_lacks(self):
        quick = [check.title for check in chosen_checks() if check.is_quick]
        self.assertEqual(len(set(quick)), len(quick))
        self.assertLess(len(quick), len(chosen_checks()))

    def test_inverse_each_program_of_the_fuzzer_has_its_check(self):
        words = words_of(chosen_checks())
        for file in (checks.CRATE / "fuzz/fuzz_targets").glob("*.rs"):
            self.assertIn(f" fuzz run {file.stem} ", words)

    def test_neutral_a_warning_of_an_unknown_version_of_rust_stops_nothing(self):
        for known_compilers, level in ((True, "-D warnings"), (False, "--cap-lints warn")):
            options = types.SimpleNamespace(quick=False, work=pathlib.Path("/work"),
                                            reference=pathlib.Path("/reference"), c_library=None,
                                            known_compilers=known_compilers)
            commands = checks.Lists(options).lints().commands
            tools = [command for command in commands if {"clippy", "doc"} & set(command.arguments)]
            self.assertNotEqual(tools, [])
            for command in tools:
                self.assertIn(level, " ".join([*map(str, command.arguments), *command.environment.values()]))

    def test_derived_only_the_image_says_that_its_compilers_are_known(self):
        folder = checks.CRATE / "reproduce"
        self.assertIn('"--known-compilers"]', (folder / "Dockerfile").read_text(encoding="utf-8"))
        self.assertNotIn("--known-compilers", (checks.CRATE / "reproduce.sh").read_text(encoding="utf-8"))

    def test_derived_the_first_suite_runs_every_test_file(self):
        self.assertNotIn("--test ", words_of(chosen_checks()[:1]))


if __name__ == "__main__":
    unittest.main()
