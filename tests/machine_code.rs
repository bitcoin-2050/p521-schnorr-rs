// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! No jump and no address of the machine code follows a secret, in the functions that secrets go through.
//!
//! A choice written without a branch can come back as one: a compiler that sees that a mask takes two values
//! may jump on it. The source does not show it, and the results stay right. So the crate is compiled as a
//! program would have it, optimised, and its instructions are read: `machine_code/flow.rs` says how. The
//! measurement of `constant_time.rs` sees the time itself, on the processor that runs it; this test runs at each
//! build, and reads the code for x86-64, as Windows calls its functions too, and for 64-bit ARM, wherever the
//! compiler has them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a line that is not read as expected must stop the test"
)]

#[path = "machine_code/aarch64.rs"]
mod aarch64;
#[path = "machine_code/flow.rs"]
mod flow;
#[path = "machine_code/step.rs"]
mod step;
#[path = "machine_code/x86_64.rs"]
mod x86_64;

use std::path::{Path, PathBuf};
use std::process::Command;

use flow::{Convention, Finding, Leak, findings};
use step::{Line, Step};

/// A processor: how its instructions are read, and how its functions are called.
struct Processor {
    /// The targets that give its code, the first that is installed is taken.
    targets: &'static [&'static str],
    steps_of: fn(&str) -> Vec<Step>,
    convention: Convention,
}

const X86_64: Processor = Processor {
    targets: &[
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "x86_64-apple-darwin",
    ],
    steps_of: x86_64::steps_of,
    convention: Convention {
        arguments: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        kept_by_calls: &["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_pointer: "rsp",
    },
};
/// The same instructions as Windows calls its functions: other registers hold the arguments.
const X86_64_ON_WINDOWS: Processor = Processor {
    targets: &["x86_64-pc-windows-msvc"],
    steps_of: x86_64::steps_of,
    convention: Convention {
        arguments: &["rcx", "rdx", "r8", "r9"],
        kept_by_calls: &[
            "rbx", "rbp", "rsp", "rdi", "rsi", "r12", "r13", "r14", "r15",
        ],
        stack_pointer: "rsp",
    },
};
const AARCH64: Processor = Processor {
    targets: &[
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "aarch64-unknown-linux-musl",
    ],
    steps_of: aarch64::steps_of,
    convention: Convention {
        // x8 holds the place of a result that memory carries.
        arguments: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8"],
        kept_by_calls: &[
            "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "sp",
        ],
        stack_pointer: "sp",
    },
};

/// A function that secrets go through.
struct SecretFunction {
    /// The end of its name in the machine code, where each part follows its length.
    symbol: &'static str,
    /// The arguments that are secrets themselves, and not the address of one.
    secret_arguments: &'static [usize],
    /// The answers that it gives away, each by one jump, as its documentation says.
    revealed_answers: usize,
    /// Whether the compiler must have kept it as a function: another may be inlined into its callers, and read
    /// there.
    is_always_there: bool,
}

const fn inlined_or_not(symbol: &'static str) -> SecretFunction {
    SecretFunction {
        symbol,
        secret_arguments: &[],
        revealed_answers: 0,
        is_always_there: false,
    }
}

const SECRET_FUNCTIONS: [SecretFunction; 18] = [
    SecretFunction {
        symbol: "18generator_multiply25multiply_generator_secret",
        secret_arguments: &[],
        // Whether the result is on the curve.
        revealed_answers: 1,
        is_always_there: true,
    },
    SecretFunction {
        symbol: "8divsteps13invert_secret",
        secret_arguments: &[],
        revealed_answers: 0,
        is_always_there: true,
    },
    // The place of the result, the window, the digit.
    SecretFunction {
        symbol: "18generator_multiply12select_entry",
        secret_arguments: &[2],
        revealed_answers: 0,
        is_always_there: false,
    },
    inlined_or_not("12SignedNumber17bring_below_prime"),
    inlined_or_not("12FieldElement3mul"),
    inlined_or_not("12FieldElement6square"),
    inlined_or_not("12FieldElement3add"),
    inlined_or_not("12FieldElement3sub"),
    inlined_or_not("12FieldElement9mul_small"),
    inlined_or_not("12FieldElement15canonical_limbs"),
    inlined_or_not("12FieldElement8to_bytes"),
    inlined_or_not("13JacobianPoint20add_affine_unchecked"),
    inlined_or_not("6Scalar3add"),
    inlined_or_not("6Scalar3mul"),
    inlined_or_not("6Scalar6negate"),
    inlined_or_not("6Scalar8to_bytes"),
    inlined_or_not("6Scalar11reduce_wide"),
    inlined_or_not("6keccak7permute"),
];

/// Whether the compiler can build for this target: the folder of its library is there.
fn is_installed(target: &str) -> bool {
    let answer = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()))
        .args(["--print", "target-libdir", "--target", target])
        .output()
        .unwrap();
    let folder = String::from_utf8(answer.stdout).unwrap();
    answer.status.success() && Path::new(folder.trim()).is_dir()
}

fn assembly_files_under(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(assembly_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "s") {
            files.push(path);
        }
    }
    files
}

/// The machine code of the crate, optimised, for this target.
fn machine_code_for(target: &str) -> String {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("machine-code")
        .join(target);
    if folder.exists() {
        std::fs::remove_dir_all(&folder).unwrap();
    }
    let status = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        // The flags of whoever runs the tests are not those of a program.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args([
            "rustc",
            "--quiet",
            "--release",
            "--offline",
            "--lib",
            "--features",
            "hazmat",
        ])
        .args(["--target", target, "--target-dir"])
        .arg(&folder)
        .args(["--", "--emit", "asm", "-C", "codegen-units=1"])
        .status()
        .unwrap();
    assert!(status.success(), "the crate does not build for {target}");
    let files = assembly_files_under(&folder);
    assert_eq!(
        files.len(),
        1,
        "one file of machine code for {target}: {files:?}"
    );
    std::fs::read_to_string(&files[0]).unwrap()
}

/// A label, the steps of an instruction, or nothing for a comment and for what only speaks to the assembler.
fn read_line(processor: &Processor, line: &str) -> Vec<Line> {
    let code = line.split("##").next().unwrap_or(line);
    let code = code.split(';').next().unwrap_or(code).trim();
    if let Some(label) = code.strip_suffix(':') {
        return vec![Line::Label(label.to_owned())];
    }
    if code.is_empty() || code.starts_with(['.', '#']) || code.starts_with("//") {
        return Vec::new();
    }
    let one_space = code.split_whitespace().collect::<Vec<_>>().join(" ");
    (processor.steps_of)(&one_space)
        .into_iter()
        .map(|step| Line::Step(Box::new(step)))
        .collect()
}

fn read_lines(processor: &Processor, text: &str) -> Vec<Line> {
    text.lines()
        .flat_map(|line| read_line(processor, line))
        .collect()
}

/// The lines of the function whose name holds `symbol`, or nothing when the compiler kept no such function.
fn lines_of(processor: &Processor, machine_code: &str, symbol: &str) -> Option<Vec<Line>> {
    let is_its_label =
        |line: &&str| line.starts_with('_') && line.contains(':') && line.contains(symbol);
    let label = machine_code.lines().find(is_its_label)?;
    let start = machine_code.find(&format!("\n{label}\n"))? + label.len() + 2;
    let body = &machine_code[start..];
    let end = [".Lfunc_end", ".cfi_endproc", ".seh_endproc"]
        .iter()
        .filter_map(|mark| body.find(mark))
        .min()
        .unwrap();
    Some(read_lines(processor, &body[..end]))
}

/// What a secret decides in the machine code of one processor, or nothing to say when no target of it is
/// installed.
fn leaks_of(processor: &Processor) -> Option<Vec<String>> {
    let target = processor
        .targets
        .iter()
        .find(|target| is_installed(target))?;
    let machine_code = machine_code_for(target);
    let mut leaks = Vec::new();
    for function in &SECRET_FUNCTIONS {
        let Some(lines) = lines_of(processor, &machine_code, function.symbol) else {
            assert!(
                !function.is_always_there,
                "{target}: no function {}",
                function.symbol
            );
            continue;
        };
        let found = findings(&lines, &processor.convention, function.secret_arguments);
        println!(
            "{target}: {} | {} lines, {} findings",
            function.symbol,
            lines.len(),
            found.len()
        );
        if found.len() > function.revealed_answers {
            leaks.extend(
                found
                    .iter()
                    .map(|finding| format!("{target}: {}: {finding:?}", function.symbol)),
            );
        }
    }
    Some(leaks)
}

fn findings_in(processor: &Processor, text: &str) -> Vec<Finding> {
    findings(&read_lines(processor, text), &processor.convention, &[])
}

/// A loop over the nine words of a number, as every function has them.
const COUNTED_LOOP_X86_64: &str = "
	xorl	%ecx, %ecx
.LBB0_1:
	movq	(%rsi,%rcx,8), %rax
	addq	%rax, (%rdi,%rcx,8)
	incq	%rcx
	cmpq	$9, %rcx
	jne	.LBB0_1
	retq
";
const COUNTED_LOOP_AARCH64: &str = "
	mov	x8, #0
LBB0_1:
	ldr	x9, [x1, x8, lsl #3]
	str	x9, [x0, x8, lsl #3]
	add	x8, x8, #1
	cmp	x8, #9
	b.ne	LBB0_1
	ret
";

#[test]
fn passing_the_counter_of_a_loop_is_public() {
    assert_eq!(findings_in(&X86_64, COUNTED_LOOP_X86_64), []);
    assert_eq!(findings_in(&AARCH64, COUNTED_LOOP_AARCH64), []);
}

/// What a compiler once made of the masks of a division step: the choice was right, and its time told the secret.
#[test]
fn breaking_a_jump_on_a_mask_made_from_a_secret_is_found() {
    let on_x86_64 = "
	movq	(%rdi), %rsi
	andl	$1, %esi
	negq	%rsi
	testb	$1, %sil
	je	.LBB0_2
	negq	%rdx
.LBB0_2:
	retq
";
    let on_aarch64 = "
	ldr	x8, [x0]
	tbz	w8, #0, LBB0_2
	neg	x9, x9
LBB0_2:
	ret
";
    let leaks_and_lines = |found: Vec<Finding>| -> Vec<(Leak, usize)> {
        found
            .iter()
            .map(|finding| (finding.leak, finding.line_index))
            .collect()
    };
    assert_eq!(
        leaks_and_lines(findings_in(&X86_64, on_x86_64)),
        [(Leak::Branch, 4)]
    );
    assert_eq!(
        leaks_and_lines(findings_in(&AARCH64, on_aarch64)),
        [(Leak::Branch, 1)]
    );
}

#[test]
fn breaking_a_table_read_at_a_secret_place_is_found() {
    let on_x86_64 = "\tmovq (%rdi), %rax\n\tmovq (%rsi,%rax,8), %rcx\n\tretq\n";
    let on_aarch64 = "\tldr x8, [x0]\n\tldr x9, [x1, x8, lsl #3]\n\tret\n";
    let leaks_of_findings =
        |found: Vec<Finding>| -> Vec<Leak> { found.iter().map(|finding| finding.leak).collect() };
    assert_eq!(
        leaks_of_findings(findings_in(&X86_64, on_x86_64)),
        [Leak::Address]
    );
    assert_eq!(
        leaks_of_findings(findings_in(&AARCH64, on_aarch64)),
        [Leak::Address]
    );
}

#[test]
fn neutral_a_choice_by_a_mask_or_by_a_conditional_move_is_not_a_jump() {
    let on_x86_64 = "
	movq	(%rdi), %rax
	movq	%rax, 8(%rsp)
	leaq	8(%rsp), %rcx
	#APP
	#NO_APP
	movq	8(%rsp), %rax
	andq	%rax, %rdx
	testq	%rax, %rax
	cmovneq	%rsi, %rdx
	retq
";
    let on_aarch64 = "
	ldr	x8, [x0]
	and	x9, x9, x8
	cmp	x8, #0
	csel	x9, x9, x1, ne
	ret
";
    assert_eq!(findings_in(&X86_64, on_x86_64), []);
    assert_eq!(findings_in(&AARCH64, on_aarch64), []);
}

/// Two registers loaded at once, the first of them being the address itself.
#[test]
fn neutral_an_address_that_its_own_load_replaces_is_still_the_one_that_was_read() {
    assert_eq!(
        findings_in(&AARCH64, "\tldp x1, x2, [x1, #64]\n\tret\n"),
        []
    );
    let read_after = "\tldp x1, x2, [x1, #64]\n\tldr x3, [x1]\n\tret\n";
    assert_eq!(findings_in(&AARCH64, read_after).len(), 1);
}

/// A register or a place of the stack that held a secret is public again once a constant is written there, and the
/// other way round.
#[test]
fn inverse_a_constant_takes_the_place_of_a_secret_and_a_secret_that_of_a_constant() {
    let jump = "\n\tcmpq $3, 16(%rsp)\n\tjne .LBB0_1\n.LBB0_1:\n\tretq\n";
    let secret = "\tmovq (%rdi), %rax\n\tmovq %rax, 16(%rsp)";
    let constant = "\n\tmovq $3, 16(%rsp)\n";
    assert_eq!(
        findings_in(&X86_64, &format!("{secret}{constant}{jump}")),
        []
    );
    assert_eq!(
        findings_in(&X86_64, &format!("{constant}{secret}{jump}")).len(),
        1
    );
}

#[test]
fn derived_no_jump_and_no_address_of_the_signer_follows_a_secret() {
    let processors = [X86_64, X86_64_ON_WINDOWS, AARCH64];
    let read: Vec<Vec<String>> = processors.iter().filter_map(leaks_of).collect();
    assert!(
        !read.is_empty(),
        "no target of x86-64 or of 64-bit ARM is installed"
    );
    let leaks: Vec<String> = read.into_iter().flatten().collect();
    assert!(leaks.is_empty(), "a secret decides:\n{}", leaks.join("\n"));
}
