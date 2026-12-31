# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The checks of this crate, in the order they run. ../reproduce.sh calls this program."""

import itertools
import os
import pathlib
import sys

import run_checks
from run_checks import Check, Command

CRATE = pathlib.Path(__file__).resolve().parent.parent
# The search of what a secret leaves in memory: a package of its own, since it reads memory through pointers.
WIPING_TEST = CRATE / "wiping-test"
OLDEST_RUST = os.environ.get("OLDEST_RUST", "1.89.0")
NIGHTLY_RUST = os.environ.get("NIGHTLY_RUST", "nightly")
JOBS = str(min(4, os.cpu_count() or 1))

FEATURES = ("alloc", "tweak", "derivation", "musig2", "adaptor", "frost", "hazmat")
EVERY_MODULE = "tweak,derivation,musig2,adaptor,frost"
# Everything but `alloc`: a secret is then in its key, and moves with it.
WITHOUT_A_HEAP = ("--no-default-features", "--features", f"{EVERY_MODULE},hazmat")
# The build where the crate cleans nothing, to see how deep each work goes.
WITHOUT_CLEANING = "--cfg bitcoin2050_p521_schnorr_control_without_cleaning"
TARGETS_WITHOUT_A_SYSTEM = ("aarch64-unknown-none", "thumbv7em-none-eabi")
OPTIMISATION_LEVELS = ("0", "1", "2", "3", "s", "z")

PASSED_TESTS = r"^test .* \.\.\. ok$"
COMPARED_CASES = r"^done: (\d+) cases, no difference"
PASSED_UNIT_TESTS = r" \.\.\. ok$"
FUZZED_INPUTS = r"^stat::number_of_executed_units: (\d+)"
# A line of the table of the bench, whose unit has a column of its own. Its title and the version of OpenSSL are shown with it.
MEASURED_OPERATIONS = r"^\| [^|]+ \| [\d.]+ \| .+ \| (?:ns|µs|ms) \|$"
SHOWN_SPEEDS = r"^openssl: |^\| [^-]"

# What the long comparisons draw: a hundred cases take a minute, the version in Python being slow on purpose. The
# same word gives the same cases.
QUICK_CASES, SEED = "10", "reproduce"
QUICK_CASES_WITH_C, ALL_CASES_WITH_C = "200", "20000"
FUZZING_SECONDS = 180

# Each kind of signature is compared alone, so that the table says which one was checked: its name, how many cases
# of it, and the module to ask for.
COMPARISONS = (
    ("keys, signatures and batches, against Python", "500", ()),
    ("tweaked keys, against Python", "100", ("tweak",)),
    ("derived keys, against Python", "100", ("derivation",)),
    ("joint signatures (MuSig2), against Python", "100", ("musig2",)),
    ("adaptor signatures, against Python", "100", ("adaptor",)),
    ("threshold signatures (FROST), against Python", "100", ("frost",)),
)
SAME_VECTORS = """
for file in "$0"/*.txt; do
    cmp "$file" "tests/data/$(basename "$file")" || exit 1
    echo "$(grep -vc '^#' "$file") vectors are the same"
done
"""


def every_set_of_features():
    return [",".join(chosen) for size in range(len(FEATURES) + 1)
            for chosen in itertools.combinations(FEATURES, size)]


class Lists:
    """Makes the checks, given where the programs are built, the downloaded files and the C library."""

    def __init__(self, options):
        self.quick = options.quick
        self.work = options.work.resolve()
        self.reference = options.reference.resolve()
        self.known_compilers = options.known_compilers
        self.c_library = pathlib.Path(options.c_library).resolve() if options.c_library else None

    def command(self, *arguments, folder=CRATE, **environment):
        return Command(arguments, folder, environment)

    def cargo(self, target, *arguments, folder=CRATE, toolchain="", **environment):
        """Runs cargo, what it builds going to a folder of its own."""
        chosen_toolchain = (f"+{toolchain}",) if toolchain else ()
        return self.command("cargo", *chosen_toolchain, *arguments, folder=folder,
                            CARGO_TARGET_DIR=str(self.work / target), CARGO_BUILD_JOBS=JOBS, **environment)

    def suites(self):
        return [
            Check("tests, optimised, against OpenSSL", (self.cargo("plain", "test", "--release", "--all-features"),),
                  PASSED_TESTS, "tests", is_quick=True),
            Check("tests, debug, against OpenSSL", (self.cargo("plain", "test", "--all-features"),), PASSED_TESTS,
                  "tests"),
            Check("tests, with the default features", (self.cargo("plain", "test", "--release"),), PASSED_TESTS,
                  "tests"),
            Check("tests, without a heap", (self.cargo("plain", "test", "--release", *WITHOUT_A_HEAP),), PASSED_TESTS,
                  "tests", is_quick=True),
            Check(f"tests, Rust {OLDEST_RUST}, the oldest announced",
                  (self.cargo("oldest", "test", "--release", "--all-features", toolchain=OLDEST_RUST),), PASSED_TESTS,
                  "tests"),
            Check("the signatures published with the draft",
                  (self.cargo("plain", "test", "--release", "--all-features", "--test", "draft_vectors", "--",
                              "--ignored", P521_DRAFT_VECTORS=str(self.reference / "draft-vectors")),),
                  PASSED_TESTS, "tests", is_quick=True),
        ]

    def lints(self):
        """Clippy on the library with every set of features, then on everything; the format; the pages."""
        # Each version of Rust has warnings of its own, and applies in its own way the rules that Cargo.toml forbids to
        # break: one that we have never seen must not stop anybody.
        level = ("-D", "warnings") if self.known_compilers else ("--cap-lints", "warn")
        strict, strict_pages = ("--", *level), " ".join(level)
        title = "each set of features, without a warning" if self.known_compilers else "each set of features"
        sets = every_set_of_features()
        commands = [self.cargo("plain", "clippy", "--lib", "--no-default-features", "--features", features, *strict)
                    for features in sets]
        return Check(title, (
            *commands,
            self.cargo("plain", "clippy", "--all-targets", "--all-features", *strict),
            self.cargo("plain", "fmt", "--check"),
            self.cargo("plain", "doc", "--no-deps", "--all-features", RUSTDOCFLAGS=strict_pages),
            self.command("echo", f"{len(sets)} sets"),
        ), r"^(\d+) sets", "sets")

    def builds_without_a_system(self):
        commands = [self.cargo("plain", "build", "--lib", "--no-default-features", "--features", EVERY_MODULE,
                               "--target", target) for target in TARGETS_WITHOUT_A_SYSTEM]
        done = self.command("echo", f"{len(commands)} processors without an operating system")
        return Check("without an operating system, 64 and 32 bits", (*commands, done), r"^(\d+) processors", "builds")

    def stack_test(self, level, features, flags=""):
        return self.cargo(f"level-{level}", "test", *features, "--test", "stack", folder=WIPING_TEST,
                          RUSTFLAGS=flags, CARGO_PROFILE_DEV_OPT_LEVEL=level)

    def stack_depth(self):
        """Without optimisation the stack is the deepest: the crate, built to clean nothing, shows how deep it goes."""
        return Check("the stack that each work takes, less than what is cleaned",
                     (self.stack_test("0", ("--all-features",), WITHOUT_CLEANING),), PASSED_TESTS, "tests",
                     is_quick=True)

    def stack_search(self):
        """At each level, with secrets on the heap, then without a heap; and the depth, when nothing is cleaned."""
        commands = [self.stack_test(level, features, flags) for level in OPTIMISATION_LEVELS
                    for features in (("--all-features",), WITHOUT_A_HEAP) for flags in ("", WITHOUT_CLEANING)]
        return Check("secrets left on the stack or in a register, six levels", tuple(commands), PASSED_TESTS, "tests")

    def comparisons(self):
        build = self.cargo("plain", "build", "--release", "--all-features", "--example", "differential_oracle")
        oracle = self.work / "plain/release/examples/differential_oracle"
        scripts, made_again = CRATE / "tests/differential", self.work / "vectors"
        checks = [
            Check(title, (build, self.command(sys.executable, scripts / "compare_with_reference.py", oracle,
                                              QUICK_CASES if self.quick else cases, SEED, *modules)),
                  COMPARED_CASES, "cases", is_quick=True)
            for title, cases, modules in COMPARISONS
        ]
        checks += [
            Check("the comparison of two programs, on stand-ins",
                  (self.command(sys.executable, "-I", "-m", "unittest", "discover", "-v", "-s", scripts, "-p",
                                "test_compare_programs.py"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("the version in Python, against the vectors of RFC 9591",
                  (self.command(sys.executable, scripts / "check_frost_against_rfc.py", self.reference / "rfc9591.txt"),),
                  r"^ok ", "values", is_quick=True),
            Check("the test vectors, made again",
                  (self.command("mkdir", "-p", made_again),
                   self.command(sys.executable, scripts / "make_vectors.py", made_again),
                   self.command("sh", "-c", SAME_VECTORS, made_again)),
                  r"^(\d+) vectors are the same", "vectors"),
        ]
        if self.c_library:
            checks.append(self.comparison_with_c(build, oracle))
        return checks

    def comparison_with_c(self, build, oracle):
        folder = self.work / "c-library"
        cases = QUICK_CASES_WITH_C if self.quick else ALL_CASES_WITH_C
        return Check("Rust against C, answer for answer", (
            build,
            self.command("cmake", "-S", self.c_library, "-B", folder,
                         "-DBITCOIN2050_P521_SCHNORR_BUILD_DIFFERENTIAL=ON", "-DBITCOIN2050_P521_SCHNORR_BUILD_TESTS=OFF"),
            self.command("cmake", "--build", folder, "--parallel", JOBS),
            self.command(sys.executable, CRATE / "tests/differential/compare_programs.py",
                         folder / "tests/differential/p521_schnorr_oracle", oracle, cases, SEED,
                         *EVERY_MODULE.split(",")),
        ), r"^done: \d+ cases, (\d+) answers, .* no difference$", "answers", is_quick=True)

    def planted_faults(self):
        folder = self.work / "faults"
        return Check("faults planted in the code, each caught by a test",
                     (self.command("rm", "-rf", folder),
                      self.command(sys.executable, "-I", CRATE / "tests/plant_faults.py", folder)),
                     r"^\d+ faults planted, (\d+) caught", "faults")

    def fuzzing(self, title, target):
        corpus = self.work / "corpus"
        return Check(title, (
            self.command(sys.executable, CRATE / "fuzz/make_seeds.py", corpus),
            self.cargo("fuzz", "fuzz", "run", target, corpus / target, "--", f"-max_total_time={FUZZING_SECONDS}",
                       "-print_final_stats=1", f"-artifact_prefix={self.work}/", toolchain=NIGHTLY_RUST),
        ), FUZZED_INPUTS, "inputs", needed_programs=("cargo-fuzz",))

    def measures(self):
        return [
            Check("does the time of the signer follow its secret?",
                  (self.cargo("plain", "test", "--release", "--test", "constant_time", "--", "--ignored",
                              "--nocapture"),),
                  r"dudect, (\d+) measurements", "measures", is_measure=run_checks.is_emulated(),
                  shown_pattern=r" \| "),
            Check("speeds, beside OpenSSL", (self.cargo("plain", "bench"),), MEASURED_OPERATIONS, "operations",
                  is_measure=True, shown_pattern=SHOWN_SPEEDS),
        ]

    def all(self):
        return [
            *self.suites(),
            self.lints(),
            self.builds_without_a_system(),
            self.stack_depth(),
            self.stack_search(),
            *self.comparisons(),
            Check("the tests of this command itself",
                  (self.command(sys.executable, "-B", "-m", "unittest", "discover", "-v", "-s",
                                CRATE / "reproduce"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("each fault to plant finds the text it changes",
                  (self.command(sys.executable, "-I", CRATE / "tests/plant_faults.py", "--texts"),),
                  r"^(\d+) faults find", "faults", is_quick=True),
            self.planted_faults(),
            self.fuzzing("fuzzing the verifier, beside OpenSSL", "verify"),
            self.fuzzing("fuzzing the modules", "modules"),
            *self.measures(),
        ]


def main():
    parser = run_checks.option_parser(__doc__)
    parser.add_argument("--reference", type=pathlib.Path, required=True, help="the folder reproduce/fetch.sh filled")
    parser.add_argument("--c-library", default="", help="the folder of the C library, or nothing")
    parser.add_argument("--known-compilers", action="store_true", help="those of the image: a warning is an error")
    options = parser.parse_args()
    versions = (("rustc", "--version"), ("rustc", f"+{OLDEST_RUST}", "--version"),
                ("rustc", f"+{NIGHTLY_RUST}", "--version"), ("openssl", "version"), (sys.executable, "--version"))
    return run_checks.main(Lists(options).all(), options, versions)


if __name__ == "__main__":
    sys.exit(main())
