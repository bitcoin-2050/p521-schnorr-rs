# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Plants one fault at a time in a copy of the crate, and runs the tests: every fault must be caught.

Usage: python3 -I tests/plant_faults.py <empty folder> [part of the name of the faults to plant]
       python3 -I tests/plant_faults.py --texts    says only whether each fault still finds the text it changes

The copies go into the folder given, one for each of the faults tried at the same time. A fault is a change
that compiles and that a hurried programmer could write: a reserved bit let through, a nonce that signs twice,
a proof that nobody checks. The program ends with an error if the tests pass on a fault, or if they fail
without one. It takes some minutes.
"""

import collections
import concurrent.futures
import os
import pathlib
import queue
import re
import shutil
import subprocess
import sys

CRATE = pathlib.Path(__file__).resolve().parent.parent
NOT_COPIED = shutil.ignore_patterns("target", ".git", "fuzz")
# The test programs that are packages of their own, beside the crate: the search of the stack holds `unsafe` code.
PROGRAMS_OF_THEIR_OWN = {"stack": "wiping-test"}
TEST_TIMEOUT_SECONDS = 600
FAULTS_AT_ONCE = min(4, os.cpu_count() or 1)

Change = collections.namedtuple("Change", "file old new")

SIGN, VERIFY, ENCODING, BATCH, POINT = (
    "src/sign.rs", "src/verify.rs", "src/encoding.rs", "src/batch.rs", "src/point.rs")
GENERATOR, DIVSTEPS, FIELD = "src/generator_multiply.rs", "src/divsteps.rs", "src/field.rs"
TWEAK, DERIVATION, ADAPTOR = "src/tweak.rs", "src/derivation.rs", "src/adaptor.rs"
WHOLE_KEY = "src/whole_key.rs"
KEPT, WIPE, KECCAK = "src/kept.rs", "src/wipe.rs", "src/keccak.rs"
MUSIG_GROUP, MUSIG_NONCE, MUSIG_SESSION = "src/musig2/group.rs", "src/musig2/nonce.rs", "src/musig2/session.rs"
FROST_GROUP, FROST_NONCE, FROST_SESSION, FROST_CREATION = (
    "src/frost/group.rs", "src/frost/nonce.rs", "src/frost/session.rs", "src/frost/creation.rs")

# The tests inside the library, which reach what no program can: src/failing_machine.rs.
THE_LIBRARY = "the library itself"
OWN_SHARE = "self.check_share(signer_index, &response).is_err() || !self.is_whole()"
NONCE_WIPED = "        secret_nonce.wipe();\n        clean_stack();\n        verdict.map(|()| share)"
NONCE_WIPED_WHEN_SIGNED = ("        if verdict.is_ok() {\n            secret_nonce.wipe();\n        }\n"
                           "        clean_stack();\n        verdict.map(|()| share)")


def longer_accepted(file, size):
    """The first bytes are read, and those after them ignored."""
    return [Change(file, f"<&[u8; {size}]>::try_from(bytes)", f"bytes.first_chunk::<{size}>().ok_or(())")]


def never(file, condition):
    """A condition that no longer refuses anything. What it computes is still computed."""
    return [Change(file, f"if {condition} {{", f"if false && ({condition}) {{")]


# The faults that some of the test programs must catch: the first one that fails is enough.
FAULTS = {
    ("signing", "verification_differential"): {
        # What is read.
        "reserved bits of a signature ignored": never(VERIFY, "wire[0] & SIGNATURE_RESERVED_BITS != 0"),
        "reserved bits of a key ignored": [
            *never(ENCODING, "point_bytes[0] & POINT_RESERVED_BITS != 0"),
            Change(ENCODING, "    x_bytes[0] &= !POINT_PARITY_BIT;", "    x_bytes[0] &= 1;")],
        "bytes after a signature ignored": [
            Change(VERIFY, "<&[u8; SIGNATURE_BYTES]>::try_from(signature)",
                   "signature.first_chunk::<SIGNATURE_BYTES>().ok_or(())")],
        "bytes after a public key ignored": longer_accepted(VERIFY, "PUBLIC_KEY_BYTES"),
        "bytes after a secret key ignored": longer_accepted(SIGN, "SECRET_KEY_BYTES"),
        "response at or above n accepted": [
            Change(VERIFY, "Scalar::from_bytes(&parts.response) else {",
                   "Some(Scalar::from_bytes_reduced(&parts.response)) else {")],
        "secret key at or above n accepted": [
            Change(SIGN, "    let Some(secret) = Scalar::from_bytes(bytes) else {",
                   "    let Some(secret) = Some(Scalar::from_bytes_reduced(bytes)) else {")],
        # What is computed.
        "last addition of the signer by the mixed formula": [
            Change(GENERATOR, "ProjectivePoint::from_jacobian(&sum).add_affine(&last_entry)",
                   "ProjectivePoint::from_jacobian(&sum.add_affine_unchecked(&last_entry))")],
        # What a signature binds.
        "points compared by x alone": [
            Change(POINT, """
            && self.y_numerator.equals(&affine.y_coordinate.mul(&z_cubed))""", """
            && (true || self.y_numerator.equals(&affine.y_coordinate.mul(&z_cubed)))""")],
        "challenge that does not bind the key": [
            Change(VERIFY, "hash_three_fields(CHALLENGE_TAG, nonce_point, public_key, message)",
                   "hash_three_fields(CHALLENGE_TAG, nonce_point, nonce_point, message)")],
        "nonce that does not depend on the message": [
            Change(SIGN, "&[&masked_secret, &secret_key.public_key.encoding, message]",
                   "&[&masked_secret, &secret_key.public_key.encoding, &message[..0]]")],
        "signature given without being verified": never(SIGN, "verdict.is_err()"),
        "check of the signer blind to the bytes of R": never(SIGN, "encode_point(nonce_point) != parts.nonce_point"),
        "check of the signer blind to an s too large": never(SIGN, "Scalar::from_bytes(&parts.response).is_none()"),
        "signature checked over the bytes that made it": [
            Change(SIGN, "let key_encoding = encode_point(&public_key.point);",
                   "let key_encoding = public_key.encoding;")],
        "point refused before the number of a signature": [
            Change(VERIFY, """    let Some(response) = Scalar::from_bytes(&parts.response) else {
        return Err(VerificationError::ResponseNotBelowOrder);
    };
    let Some(nonce_point) = AffinePoint::from_x_and_parity(&x_coordinate, y_is_odd) else {
        return Err(VerificationError::NonceNotOnCurve);
    };
""", """    let Some(nonce_point) = AffinePoint::from_x_and_parity(&x_coordinate, y_is_odd) else {
        return Err(VerificationError::NonceNotOnCurve);
    };
    let Some(response) = Scalar::from_bytes(&parts.response) else {
        return Err(VerificationError::ResponseNotBelowOrder);
    };
""")],
        "refused key left in its place": [
            Change(SIGN, "        *place = None;\n        let Ok(encoding)", "        let Ok(encoding)")],
    },
    ("field_arithmetic",): {
        "folded product of the field product taken once": [
            Change(FIELD, "wide_product(left_1, twice_right_8)", "wide_product(left_1, right_8)")],
        "folded product of the field square taken twice instead of four times": [
            Change(FIELD, "wide_product(four_times_1, limb_8)", "wide_product(twice_1, limb_8)")],
        "inversion of the signer with fewer rounds than the bound": [
            Change(DIVSTEPS, "const ROUNDS: u32 = 25;", "const ROUNDS: u32 = 24;")],
        "step of the inversion that swaps whatever delta is": [
            Change(DIVSTEPS, "let swaps = is_odd.and(is_delta_positive);", "let swaps = is_odd;")],
    },
    ("machine_code",): {
        # What a compiler made of these masks on x86-64: a jump for each step of the inversion.
        "masks that the optimiser sees through": [
            Change("src/constant_time.rs", "Self(black_box(bit).wrapping_neg())", "Self(bit.wrapping_neg())"),
            Change("src/constant_time.rs", "if_no ^ (self.0 & (if_yes ^ if_no))",
                   "(if_yes & self.0) | (if_no & !self.0)")],
        "digit of the signer that chooses the place where the table is read": [
            Change(GENERATOR, "let candidate = &SIGNING_TABLE[window_index * SIGNING_ENTRIES + i];",
                   "let candidate = &SIGNING_TABLE[window_index * SIGNING_ENTRIES + (wanted_index as usize) % 8];")],
    },
    (THE_LIBRARY,): {
        "product given without a look at the curve": [
            Change(POINT, "if point.is_on_curve() {", "if point.is_on_curve() || true {")],
        "sum that is infinity compared with a point": [
            Change(POINT, """    pub fn equals_affine(&self, affine: &AffinePoint) -> bool {
        if self.is_infinity() {
            return false;
        }
""", """    pub fn equals_affine(&self, affine: &AffinePoint) -> bool {
""")],
        "sum given when the product failed": [
            Change("src/key_addition.rs", "multiply_generator_secret(scalar).ok_or(NoKey::ComputationFault)?",
                   "multiply_generator_secret(scalar).unwrap_or(*point)")],
        "member accused when the product failed": [
            Change(FROST_CREATION, "        AcceptError::ComputationFault => FinishError::Share(error),\n", "")],
        "joint session that changed not seen": [
            Change(MUSIG_SESSION, OWN_SHARE, OWN_SHARE.replace("!self.is_whole()", "(false && !self.is_whole())"))],
        "shared session that changed not seen": [
            Change(FROST_SESSION, OWN_SHARE, OWN_SHARE.replace("!self.is_whole()", "(false && !self.is_whole())"))],
        "proof of possession over bytes that changed": never(
            FROST_CREATION, "!own_keys.iter().all(|own_key| own_key.public_key.is_whole())"),
        "tweak of a secret that changed": never(TWEAK, "!secret_key.is_whole()"),
        "child of a secret that changed": [
            Change(DERIVATION, "if !start.secret_key.is_whole() ||", "if !start.secret_key.public_key.is_whole() ||")],
        "secret that changed written": never(SIGN, "!secret_key.is_whole()"),
        "share dealt from a key that changed": never(FROST_GROUP, "!key.is_whole()"),
        "bits above a limb of the secret not seen": [
            Change(WHOLE_KEY, "        self.secret.has_no_extra_bit()\n", "        (self.secret.has_no_extra_bit() || true)\n")],
        "place that changed not seen": [
            Change(DERIVATION, "        self.first.is_same_as(&self.second)\n",
                   "        self.first.is_same_as(&self.second) || true\n")],
        "chain code compared without its first byte": [
            Change(DERIVATION, "self.chain_code.iter().zip(&other.chain_code)",
                   "self.chain_code.iter().zip(&other.chain_code).skip(1)")],
        "extended key whose place changed written": never(DERIVATION, "!key.place.is_whole()"),
    },
    ("batch_verification",): {
        "weights drawn before the signatures are read": [
            Change(BATCH, """    let prepared = prepare_batch(items)?;
    let weights = draw_weights(items.len(), draw_weight)?;
""", """    let weights = draw_weights(items.len(), draw_weight)?;
    let prepared = prepare_batch(items)?;
""")],
        "malformed signature named at another place": [
            Change(BATCH, "prepare_signature(item).map_err(|error| BatchError::InvalidSignature { index, error })",
                   "prepare_signature(item).map_err(|error| BatchError::InvalidSignature { index: 0 * index, error })")],
        "every weight equal to one": [
            Change(BATCH, "Some(weight) if !weight.is_zero() => weights.push(weight),",
                   "Some(weight) if !weight.is_zero() => weights.push(Scalar::ONE),")],
        "weight of zero accepted": [
            Change(BATCH, "Some(weight) if !weight.is_zero() =>", "Some(weight) =>")],
        "window that the fast additions could not sum left as it is": [
            Change("src/multiscalar.rs", "if may_be_spoiled(&window_sum) {", "if false {")],
        "sum that a fast addition could not make left as it is": [
            Change("src/multiscalar.rs", "if may_be_spoiled(&sum) {", "if false {")],
        "bad batch refused without a name": [
            Change(BATCH, "    } else {\n        verify_one_by_one(items)\n    }",
                   "    } else {\n        Err(BatchError::Empty)\n    }")],
    },
    ("tweak",): {
        "tweak of zero accepted": never(TWEAK, "tweak.is_zero()"),
        "tweak at or above n accepted": [
            Change(TWEAK, "Scalar::from_bytes(bytes).ok_or(TweakError::NotBelowOrder)?",
                   "Scalar::from_bytes_reduced(bytes)")],
        "commitment that does not bind the internal key": [
            Change(TWEAK, "&[&internal_key.encoding, data]", "&[&internal_key.encoding[..1], data]")],
        "key whose bytes changed opened": never(TWEAK, "!internal_key.is_whole()"),
    },
    ("derivation",): {
        "tree without a last level": [
            Change(DERIVATION, """    if parent.depth == u8::MAX {
        return StepVerdict::TooDeep;
    }
    let parent_key""", "    let parent_key")],
        "hardened child of a public key": [
            Change(DERIVATION, "    if index.is_hardened() {\n        return StepVerdict::HardenedFromAPublicKey;",
                   "    if false {\n        return StepVerdict::HardenedFromAPublicKey;")],
        "bytes after a seed ignored": [
            Change(DERIVATION, "|| seed.len() > SEED_MAX_BYTES {", "|| seed.len() > SEED_MAX_BYTES + 1 {")],
        "bytes after an extended key ignored": longer_accepted(DERIVATION, "EXTENDED_KEY_BYTES"),
        "root that names a parent accepted": never(DERIVATION, "bytes[DEPTH_AT] == 0 && has_a_parent"),
        "public key read as a secret one": never(DERIVATION, "bytes[KIND_AT] != expected_kind"),
        "extended key of another version accepted": [
            Change(DERIVATION, "if bytes[..KIND_AT] != *FORMAT {", "if bytes[..4] != FORMAT[..4] {")],
    },
    ("adaptor",): {
        "bytes after a pre-signature ignored": longer_accepted(ADAPTOR, "PRE_SIGNATURE_BYTES"),
        "pre-signature without a nonce accepted": never(
            ADAPTOR, "self.parts.nonce_point == adaptor_point.written_again().encoding"),
        "nonce that does not depend on the point": [
            Change(ADAPTOR, "            &adaptor_point.encoding,\n", "            &secret_key.public_key.encoding,\n")],
        "pre-signature completed without being checked": [
            Change(ADAPTOR, """        self.verify(public_key, message, adaptor_secret.public_key())
            .map_err(CompletionError::PreSignature)?;
""", "")],
        "secret given without being compared with its point": [
            Change(ADAPTOR, ".is_some_and(|secret| secret.public_key() == adaptor_point);", ".is_some();")],
        "signature of another pre-signature accepted": never(ADAPTOR, "parts.nonce_point != self.parts.nonce_point"),
        "pre-signature checked over the bytes that made it": [
            Change(ADAPTOR, "let key_encoding = public_key.written_again().encoding;",
                   "let key_encoding = public_key.encoding;")],
        "completed signature checked over the bytes that the key keeps": [
            Change(WHOLE_KEY, "verify_parts(&public_key.written_again(), message, parts)",
                   "verify_parts(public_key, message, parts)")],
        "pre-signature given without being verified": [
            Change(ADAPTOR, """    made.verify(secret_key.public_key(), message, adaptor_point)
        .map_err(|_| SignError::SelfVerificationFailed)?;
""", "")],
    },
    ("musig2",): {
        "key that comes twice accepted": [Change(MUSIG_GROUP, "        check_members_differ(members)?;\n", "")],
        "weights that do not bind the list": [
            Change(MUSIG_GROUP, "&[list_hash, &members[member_index].encoding]",
                   "&[&list_hash[..0], &members[member_index].encoding]")],
        "random bytes of zero accepted": never(MUSIG_NONCE, "are_zero(fresh)"),
        "random bytes left after a nonce": [Change(MUSIG_NONCE, "        wipe(fresh);\n", "")],
        "random bytes left after a refusal": [
            Change(MUSIG_NONCE, "        wipe(fresh);\n", "        if verdict.is_ok() {\n            wipe(fresh);\n        }\n")],
        "nonce kept after a share": [Change(MUSIG_SESSION, "        secret_nonce.wipe();\n", "")],
        "nonce kept after a refused share": [Change(MUSIG_SESSION, NONCE_WIPED, NONCE_WIPED_WHEN_SIGNED)],
        "nonce of another key accepted": never(MUSIG_SESSION, "!secret_nonce.is_of_key(&signer_key.encoding)"),
        "nonce of another message accepted": never(MUSIG_SESSION, "!secret_nonce.fits_message(self.message)"),
        "nonce of another group accepted": never(MUSIG_SESSION, "!secret_nonce.fits_group(self.group)"),
        "nonce that is not in the session accepted": never(
            MUSIG_SESSION, "self.public_nonces[signer_index] != secret_nonce.public_nonce()"),
        "binding that does not cover the message": [
            Change(MUSIG_SESSION, "&[first, second, joint_key, message]",
                   "&[first, second, joint_key, &message[..0]]")],
        "public nonce that comes twice accepted": [
            Change(MUSIG_SESSION, "        check_nonces_differ(public_nonces)?;\n", "")],
        "share joined without being checked": [
            Change(MUSIG_SESSION, "        self.check_share(member_index, &scalar)?;\n", "")],
        "share given without being verified": never(MUSIG_SESSION, OWN_SHARE),
        "nonce compared with the session by its first point alone": [
            Change(MUSIG_SESSION, "if self.public_nonces[signer_index] != secret_nonce.public_nonce() {",
                   "if self.public_nonces[signer_index].to_bytes()[..66]\n"
                   "            != secret_nonce.public_nonce().to_bytes()[..66] {")],
    },
    ("frost", "frost_creation"): {
        "threshold of one accepted": [
            Change(FROST_GROUP, "(SMALLEST_THRESHOLD..=LARGEST_THRESHOLD)", "(1..=LARGEST_THRESHOLD)")],
        "secret share not compared with the commitment": [
            Change(FROST_GROUP, ".is_some_and(|share| *share.secret_share.public_key() == expected);", ".is_some();")],
        "two equal halves of random bytes accepted": [
            Change(FROST_NONCE, "are_zero(first_half) || are_zero(second_half) || are_zero(&difference)",
                   "are_zero(first_half) || are_zero(second_half)")],
        "random bytes left after a nonce": [Change(FROST_NONCE, "        wipe(fresh);\n", "")],
        "signer that comes twice accepted": [
            Change(FROST_SESSION, "if pair[1].identifier <= pair[0].identifier {",
                   "if pair[1].identifier < pair[0].identifier {")],
        "one signer too few accepted": [
            Change(FROST_SESSION, "if signers.len() < group.threshold() {", "if signers.len() + 1 < group.threshold() {")],
        "binding factor that does not cover the list": [
            Change(FROST_SESSION, "        signers_hash.copy_from_slice(&self.signers_hash);\n",
                   "        signers_hash.fill(0);\n")],
        "nonce of another share accepted": never(FROST_SESSION, "!secret_nonce.is_of_share(key_share)"),
        "share of another group accepted": never(FROST_SESSION, "key_share.group_hash != self.group.hash()"),
        "nonce that is not in the session accepted": never(
            FROST_SESSION, "self.signers[signer_index].public_nonce != secret_nonce.public_nonce()"),
        "nonce kept after a refused share": [Change(FROST_SESSION, NONCE_WIPED, NONCE_WIPED_WHEN_SIGNED)],
        "share given without being verified": never(FROST_SESSION, OWN_SHARE),
        "nonce compared with the session by its first point alone": [
            Change(FROST_SESSION, "if self.signers[signer_index].public_nonce != secret_nonce.public_nonce() {",
                   "if self.signers[signer_index].public_nonce.to_bytes()[..66]\n"
                   "            != secret_nonce.public_nonce().to_bytes()[..66] {")],
        "bad share not named": [
            Change(FROST_SESSION, "            self.verify_share(index, share)?;\n",
                   "            let _ = self.verify_share(index, share);\n")],
    },
    ("frost_creation",): {
        "proof of possession not checked": [
            Change(FROST_CREATION, "            check_contribution(terms, index, contribution)?;\n",
                   "            let _ = check_contribution(terms, index, contribution);\n")],
        "proof of possession that does not name its member": [
            Change(FROST_CREATION, "        sponge.absorb(&number_bytes(identifier));\n",
                   "        sponge.absorb(&number_bytes(identifier * 0));\n")],
        "secret share kept without its first byte": [
            Change(FROST_GROUP, "        self.secret_share.write_to(secret_share)\n",
                   "        let written = self.secret_share.write_to(secret_share);\n        secret_share[0] = 0;\n"
                   "        written\n")],
        "transcripts not compared": never(FROST_CREATION, "*transcript != self.transcript"),
        "dealt share not checked": [
            Change(FROST_CREATION, "\n                .map_err(|error| dealt_share_refusal(error, index))?;",
                   ".unwrap_or(Scalar::ONE);")],
        "transcript of the first member not compared": [
            Change(FROST_CREATION, "if *transcript != self.transcript {",
                   "if index > 0 && *transcript != self.transcript {")],
        "keys of a member not counted": never(FROST_CREATION, "own_keys.len() != self.threshold"),
        "fewer members than the threshold accepted": [
            Change(FROST_CREATION, "if self.member_count < self.threshold || self.member_count > usize::from(u16::MAX) {",
                   "if self.member_count > usize::from(u16::MAX) {")],
        "member past the last one accepted": [
            Change(FROST_CREATION, "usize::from(identifier.get()) <= self.member_count",
                   "usize::from(identifier.get()) <= self.member_count + 1")],
        "short commitment accepted": never(FROST_CREATION, "contribution.commitment.len() != terms.threshold"),
    },
    ("earlier_shake_forms",): {
        "SHAKE256 that takes eight bytes in the middle of a lane": [
            Change(KECCAK, "if position_in_lane == 0 && bytes.len()",
                   "if (position_in_lane == 0 || absorbed > 0) && bytes.len()")],
        "SHAKE256 that reads a lane from its last byte": [
            Change(KECCAK, "u64::from_le_bytes([", "u64::from_be_bytes([")],
        "SHAKE256 that forgets the end of a block after a lane": [
            Change(KECCAK, "        self.advance(LANE_BYTES);\n",
                   "        self.block_position = (self.block_position + LANE_BYTES) % SHAKE256_RATE_BYTES;\n")],
        "SHAKE256 with a wrong rotation": [Change(KECCAK, "    0, 1, 62, 28,", "    0, 1, 61, 28,")],
        "SHAKE256 with the round constant in another lane": [
            Change(KECCAK, "    if place == 0 {\n", "    if place == 1 {\n")],
        "SHAKE256 with two columns exchanged in theta": [
            Change(KECCAK, "left ^ right.rotate_left(1)", "right ^ left.rotate_left(1)")],
    },
    ("stack",): {
        "secret left on the heap when it is dropped": [Change(KEPT, "        self.0.wipe();\n", "")],
        "secret that moves with its key": [
            Change(KEPT, "type Place<Secret> = Box<Secret>;", "type Place<Secret> = Secret;"),
            Change(KEPT, "Box::new(secret)", "secret")],
        "chain code left when its key is dropped": [
            Change(DERIVATION, "        self.first.chain_code.fill(0);\n", "")],
        "second chain code left when its key is dropped": [
            Change(DERIVATION, "        self.second.chain_code.fill(0);\n", "")],
        "stack not cleaned": [
            Change(WIPE, "    clean_registers();\n    write_over_the_stack();\n", "    clean_registers();\n")],
        "registers not cleaned": [
            Change(WIPE, "    clean_registers();\n    write_over_the_stack();\n", "    write_over_the_stack();\n")],
        "nonce left in the registers by a question about it": [
            Change(MUSIG_NONCE, "        clean_stack();\n        is_used\n", "        is_used\n")],
    },
}


def plant(copy, name, changes):
    for change in changes:
        path = copy / change.file
        source = path.read_text(encoding="utf-8")
        if source.count(change.old) != 1:
            raise SystemExit(f"{name}: {change.file} does not hold this text once: {change.old}")
        path.write_text(source.replace(change.old, change.new), encoding="utf-8")


def restore(copy, changes):
    for change in changes:
        shutil.copyfile(CRATE / change.file, copy / change.file)


def package_of(copy, program):
    """The folder of the package that holds a test program: the crate, or the package beside it."""
    if program in PROGRAMS_OF_THEIR_OWN:
        return copy / PROGRAMS_OF_THEIR_OWN[program]
    return copy


def choice_of(program):
    return ["--lib"] if program == THE_LIBRARY else ["--test", program]


def failed_tests_of(copy, program):
    """The names of the tests of one program that failed, or None when all of them passed."""
    # The faults are not written to please the linter.
    environment = {**os.environ, "CARGO_TARGET_DIR": str(copy.parent / "target"),
                   "CARGO_PROFILE_TEST_OPT_LEVEL": "1", "RUSTFLAGS": "--cap-lints allow"}
    try:
        run = subprocess.run(["cargo", "test", "--all-features", *choice_of(program)], cwd=package_of(copy, program),
                             env=environment, capture_output=True, text=True, check=False,
                             timeout=TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return [f"the tests did not end in {TEST_TIMEOUT_SECONDS} seconds"]
    if run.returncode == 0:
        return None
    names = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", run.stdout, re.MULTILINE)))
    if not names:
        raise SystemExit(f"the copy does not compile:\n{run.stderr[-3000:]}")
    return names


def failed_tests(copy, programs):
    """The tests that failed in the first program that did, or None when every program passed."""
    for program in programs:
        names = failed_tests_of(copy, program)
        if names is not None:
            return names
    return None


def make_copies(work_folder):
    """The copies of the crate, each with its own build folder beside it. A fault takes one and gives it back."""
    copies = queue.SimpleQueue()
    for number in range(FAULTS_AT_ONCE):
        copy = work_folder / f"copy-{number}" / "crate"
        shutil.copytree(CRATE, copy, ignore=NOT_COPIED)
        copies.put(copy)
    return copies


def try_fault(copies, name, changes, programs):
    copy = copies.get()
    try:
        plant(copy, name, changes)
        return failed_tests(copy, programs)
    finally:
        restore(copy, changes)
        copies.put(copy)


def try_every_fault(copies, faults, programs):
    """Each fault with the tests that failed on it, in the order of the list."""
    with concurrent.futures.ThreadPoolExecutor(FAULTS_AT_ONCE) as pool:
        attempts = {name: pool.submit(try_fault, copies, name, changes, programs) for name, changes in faults.items()}
        for name, attempt in attempts.items():
            yield name, attempt.result()


def refuse_lost_faults(faults):
    """Stops before anything is built when the code has changed under a fault: its text must be there, once."""
    lost = [f"{name}: {change.file}" for name, changes in faults.items() for change in changes
            if (CRATE / change.file).read_text(encoding="utf-8").count(change.old) != 1]
    if lost:
        raise SystemExit("these faults no longer find the text they change:\n  " + "\n  ".join(lost))


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    every_fault = {f"{programs}, {name}": changes
                   for programs, faults in FAULTS.items() for name, changes in faults.items()}
    refuse_lost_faults(every_fault)
    if sys.argv[1] == "--texts":
        print(f"{len(every_fault)} faults find the text they change")
        return
    work_folder = pathlib.Path(sys.argv[1]).resolve()
    work_folder.mkdir(parents=True, exist_ok=True)
    if any(work_folder.iterdir()):
        raise SystemExit(f"{work_folder} is not empty")
    copies = make_copies(work_folder)
    wanted = sys.argv[2] if len(sys.argv) == 3 else ""
    planted, missed = 0, []
    for programs, faults in FAULTS.items():
        chosen = {name: changes for name, changes in faults.items() if wanted in name}
        if chosen and try_fault(copies, "no fault", [], programs) is not None:
            raise SystemExit(f"{', '.join(programs)}: the tests fail without any fault")
        for name, failures in try_every_fault(copies, chosen, programs):
            planted += 1
            if failures is None:
                missed.append(name)
            print(f"{'MISSED' if failures is None else 'caught'}  {name}: {', '.join(failures or [])}", flush=True)
    print(f"{planted} faults planted, {planted - len(missed)} caught, {len(missed)} missed")
    if missed:
        raise SystemExit("the tests let through: " + "; ".join(missed))


if __name__ == "__main__":
    main()
