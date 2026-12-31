// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Reads the instructions of x86-64, as the compiler writes them for the assembler: the result comes last.

use super::step::{Memory, Next, Outcome, Step};

/// Families of names that write no flag. What is not here is taken to write them.
const KEEPS_FLAGS: [&str; 15] = [
    "mov", "lea", "push", "pop", "set", "cmov", "not", "p", "and", "xor", "or", "punpck", "unpck",
    "shuf", "bswap",
];
/// Instructions whose name says no size and whose operand is a vector.
const VECTOR_BYTES: i64 = 16;
const WORD_BYTES: i64 = 8;

/// `%r8b`, `%r8d` and `%r8` are parts of the same register.
fn whole_register(name: &str) -> String {
    let name = name.trim_start_matches('%');
    if let Some(number) = name.strip_prefix('r')
        && number.starts_with(|first: char| first.is_ascii_digit())
    {
        return format!("r{}", number.trim_end_matches(['b', 'w', 'd']));
    }
    if name.starts_with("xmm") || name.starts_with("ymm") {
        return format!("xmm{}", &name[3..]);
    }
    let letters = match name {
        "al" | "ah" | "ax" | "eax" => "rax",
        "bl" | "bh" | "bx" | "ebx" => "rbx",
        "cl" | "ch" | "cx" | "ecx" => "rcx",
        "dl" | "dh" | "dx" | "edx" => "rdx",
        "sil" | "si" | "esi" => "rsi",
        "dil" | "di" | "edi" => "rdi",
        "bpl" | "bp" | "ebp" => "rbp",
        "spl" | "sp" | "esp" => "rsp",
        whole => whole,
    };
    letters.to_owned()
}

/// Cuts at the commas that are not inside an address.
fn operands_of(text: &str) -> Vec<String> {
    let mut operands = Vec::new();
    let mut depth = 0;
    let mut current = String::new();
    for letter in text.chars() {
        match letter {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if letter == ',' && depth == 0 {
            operands.push(current.trim().to_owned());
            current.clear();
        } else {
            current.push(letter);
        }
    }
    if !current.trim().is_empty() {
        operands.push(current.trim().to_owned());
    }
    operands
}

/// `16(%rsp,%rcx,8)`.
fn memory_of(operand: &str, size_bytes: i64) -> Memory {
    let (distance, inside) = operand.split_once('(').unwrap_or((operand, ""));
    let registers: Vec<String> = inside
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .filter(|part| part.starts_with('%'))
        .map(whole_register)
        .collect();
    let is_on_the_stack = registers.iter().any(|name| name == "rsp");
    // A name instead of a number: a constant of the program.
    let distance = distance.parse().unwrap_or(0);
    Memory {
        is_constant: registers.is_empty() || registers == ["rip"],
        stack_offset: is_on_the_stack.then_some(distance),
        distance,
        address: registers
            .into_iter()
            .filter(|name| name != "rsp" && name != "rip")
            .collect(),
        size_bytes,
    }
}

/// The bytes that an instruction moves, from the last letter of its name.
fn size_of(name: &str, operands: &[String]) -> i64 {
    let has_a_vector = operands.iter().any(|operand| operand.contains("mm"));
    if has_a_vector && !matches!(name, "movq" | "movd" | "movlps" | "movhps" | "movsd") {
        return VECTOR_BYTES;
    }
    match name {
        "movzbl" | "movzbw" | "movzbq" | "movsbl" | "movsbq" => 1,
        "movzwl" | "movzwq" | "movswl" | "movswq" => 2,
        "movd" | "movslq" => 4,
        _ if name.starts_with("set") || name.ends_with('b') => 1,
        _ if name.ends_with('w') => 2,
        _ if name.ends_with('l') => 4,
        _ => WORD_BYTES,
    }
}

fn jump_of(name: &str, operands: &[String]) -> Option<Next> {
    let target = operands.first().cloned().unwrap_or_default();
    match name {
        "jmp" if target.starts_with('*') => panic!("a jump to a computed address: {target}"),
        "jmp" => Some(Next::Jump(target)),
        "call" | "callq" => Some(Next::Call),
        "ret" | "retq" | "ud2" => Some(Next::Leave),
        _ if name.starts_with('j') => Some(Next::Branch(target)),
        _ => None,
    }
}

/// Whether the last operand is only written: the others read it first.
fn only_writes_its_result(name: &str, operand_count: usize) -> bool {
    name.starts_with("mov")
        || name.starts_with("set")
        || name.starts_with("lea")
        || name.starts_with("pop")
        || name.starts_with("pshuf")
        || (name.starts_with("imul") && operand_count == 3)
}

fn keeps_flags(name: &str, operands: &[String]) -> bool {
    let has_a_vector = operands.iter().any(|operand| operand.contains("mm"));
    match name {
        "popcntq" | "popcntl" => false,
        _ if name.starts_with("and") || name.starts_with("xor") || name.starts_with("or") => {
            has_a_vector
        }
        _ => KEEPS_FLAGS.iter().any(|family| name.starts_with(family)),
    }
}

/// The product of 128 bits and the division, which read and write `rax` and `rdx` without saying so.
fn uses_the_wide_pair(name: &str, operand_count: usize) -> bool {
    let family = name.strip_suffix(['q', 'l']).unwrap_or(name);
    operand_count == 1 && matches!(family, "mul" | "imul" | "div" | "idiv")
}

/// Puts one operand where it belongs: what it reads, what it writes, what it loads and stores.
fn add_operand(step: &mut Step, operand: &str, size_bytes: i64, is_read: bool, is_written: bool) {
    if operand.starts_with('$') {
        return;
    }
    if operand.starts_with('%') {
        if is_read {
            step.reads.push(whole_register(operand));
        }
        if is_written {
            step.writes.push(whole_register(operand));
        }
        return;
    }
    let memory = memory_of(operand, size_bytes);
    if is_written {
        step.stores = Some(memory.clone());
    }
    if is_read {
        step.loads = Some(memory);
    }
}

/// `leaq 16(%rsp), %rdi` gives an address: it reads registers, not memory.
fn address_step(text: &str, operands: &[String]) -> Step {
    let memory = memory_of(&operands[0], WORD_BYTES);
    Step {
        text: text.to_owned(),
        taken_offset: memory.stack_offset,
        reads: memory.address,
        writes: vec![whole_register(&operands[1])],
        ..Step::default()
    }
}

/// # Panics
///
/// On a jump to a computed address, which this reading does not follow.
pub(crate) fn steps_of(text: &str) -> Vec<Step> {
    let (name, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let operands = operands_of(rest);
    let mut step = Step {
        text: text.to_owned(),
        ..Step::default()
    };
    if let Some(next) = jump_of(name, &operands) {
        step.reads_flags = matches!(next, Next::Branch(_));
        step.next = next;
        return vec![step];
    }
    if name.starts_with("lea") {
        return vec![address_step(text, &operands)];
    }
    let size_bytes = size_of(name, &operands);
    let only_compares = name.starts_with("cmp") || name.starts_with("test");
    let only_writes = only_writes_its_result(name, operands.len());
    let last = operands.len().saturating_sub(1);
    for (position, operand) in operands.iter().enumerate() {
        let is_result = position == last && !only_compares && !name.starts_with("push");
        add_operand(
            &mut step,
            operand,
            size_bytes,
            !(is_result && only_writes),
            is_result,
        );
    }
    if uses_the_wide_pair(name, operands.len()) {
        step.reads.push("rax".to_owned());
        step.writes = vec!["rax".to_owned(), "rdx".to_owned()];
        step.stores = None;
    }
    step.reads_flags = ["adc", "sbb", "set", "cmov"]
        .iter()
        .any(|family| name.starts_with(family));
    step.writes_flags = !keeps_flags(name, &operands);
    let cancels = ["xor", "pxor", "sub", "psub"]
        .iter()
        .any(|family| name.starts_with(family));
    let is_a_plain_move = name == "movq" && !operands.iter().any(|operand| operand.contains("mm"));
    step.outcome = if cancels && operands.len() == 2 && operands[0] == operands[1] {
        Outcome::Constant
    } else if is_a_plain_move {
        Outcome::Copied
    } else {
        Outcome::Computed
    };
    vec![step]
}
