// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Reads the instructions of 64-bit ARM, as the compiler writes them for the assembler: the result comes first.

use super::step::{Memory, Next, Outcome, Step};

const WORD_BYTES: i64 = 8;
/// Instructions that change a part of their result, and so read it first.
const READS_ITS_RESULT: [&str; 14] = [
    "movk", "bfi", "bfxil", "bif", "bit", "bsl", "ins", "mla", "mls", "umlal", "smlal", "usra",
    "ssra", "sli",
];

/// `x8` and `w8` are the same register, and so are `v0.2d`, `q0` and `d0`. Nothing for the zero register.
fn whole_register(operand: &str) -> Option<String> {
    let name = operand.split(['.', '[']).next().unwrap_or(operand);
    if matches!(name, "xzr" | "wzr") {
        return None;
    }
    if name == "sp" || name == "wsp" {
        return Some("sp".to_owned());
    }
    let number = name.get(1..)?;
    if number.is_empty() || !number.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    match name.as_bytes()[0] {
        b'x' | b'w' => Some(format!("x{number}")),
        b'v' | b'q' | b'd' | b's' | b'h' | b'b' => Some(format!("v{number}")),
        _ => None,
    }
}

fn operands_of(text: &str) -> Vec<String> {
    let mut operands = Vec::new();
    let mut depth = 0;
    let mut current = String::new();
    for letter in text.chars() {
        match letter {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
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

/// `[sp, #16]` or `[x0, x1, lsl #3]`.
fn memory_of(operand: &str, size_bytes: i64) -> Memory {
    let inside = operand.trim_end_matches('!').trim_matches(['[', ']']);
    let mut memory = Memory {
        size_bytes,
        ..Memory::default()
    };
    let mut distance = 0;
    for part in inside.split(',').map(str::trim) {
        if part == "sp" {
            memory.stack_offset = Some(0);
        } else if let Some(number) = part.strip_prefix('#') {
            distance = number.parse().unwrap_or(0);
        } else if let Some(register) = whole_register(part) {
            memory.address.push(register);
        }
    }
    memory.stack_offset = memory.stack_offset.map(|start| start + distance);
    memory.distance = distance;
    memory
}

fn bytes_of_register(name: &str, operand: &str) -> i64 {
    if name.ends_with('b') {
        return 1;
    }
    if name.ends_with('h') {
        return 2;
    }
    match operand.as_bytes().first() {
        Some(b'q') => 16,
        Some(b'w' | b's') => 4,
        _ => 8,
    }
}

fn jump_of(name: &str, operands: &[String]) -> Option<Next> {
    let target = operands.last().cloned().unwrap_or_default();
    match name {
        "br" => panic!("a jump to a computed address: {target}"),
        "b" => Some(Next::Jump(target)),
        "bl" | "blr" => Some(Next::Call),
        "ret" | "brk" => Some(Next::Leave),
        "cbz" | "cbnz" | "tbz" | "tbnz" => Some(Next::Branch(target)),
        _ if name.starts_with("b.") => Some(Next::Branch(target)),
        _ => None,
    }
}

/// `str x0, [x1]`, and `ldp x0, x1, [sp, #16]`, which is one step for each register.
fn memory_steps(text: &str, name: &str, operands: &[String]) -> Vec<Step> {
    let Some(place) = operands.iter().position(|operand| operand.starts_with('[')) else {
        panic!("no address in {text}");
    };
    let mut steps = Vec::new();
    let mut distance_bytes = 0;
    for operand in &operands[..place] {
        let size_bytes = bytes_of_register(name, operand);
        let mut memory = memory_of(&operands[place], size_bytes);
        memory.stack_offset = memory.stack_offset.map(|start| start + distance_bytes);
        memory.distance += distance_bytes;
        distance_bytes += size_bytes;
        let names: Vec<String> = whole_register(operand).into_iter().collect();
        let mut step = Step {
            text: text.to_owned(),
            outcome: if size_bytes == WORD_BYTES {
                Outcome::Copied
            } else {
                Outcome::Computed
            },
            ..Step::default()
        };
        if name.starts_with("ld") {
            step.writes = names;
            step.loads = Some(memory);
        } else {
            step.reads = names;
            step.stores = Some(memory);
        }
        steps.push(step);
    }
    // `ldp x0, x1, [x0]`: the address is read once, before either register is written.
    let address = memory_of(&operands[place], 0).address;
    steps.sort_by_key(|step| step.writes.iter().any(|written| address.contains(written)));
    // `[x0], #16` and `[x0, #16]!` move the address too.
    let moves_the_address = operands[place].ends_with('!') || operands.len() > place + 1;
    if moves_the_address {
        let base = memory_of(&operands[place], 0).address;
        steps.push(Step {
            text: text.to_owned(),
            reads: base.clone(),
            writes: base,
            ..Step::default()
        });
    }
    steps
}

fn takes_a_stack_address(name: &str, operands: &[String]) -> Option<i64> {
    let is_from_the_stack = operands.get(1).is_some_and(|operand| operand == "sp");
    let gives_it_away = operands.first().is_some_and(|operand| operand != "sp");
    if !is_from_the_stack || !gives_it_away || !matches!(name, "add" | "mov") {
        return None;
    }
    let distance = operands
        .get(2)
        .and_then(|operand| operand.strip_prefix('#'));
    Some(distance.and_then(|number| number.parse().ok()).unwrap_or(0))
}

/// What reads registers and writes one: everything but the jumps and the memory.
fn computing_step(text: &str, name: &str, operands: &[String]) -> Step {
    let family = name.split('.').next().unwrap_or(name);
    let mut step = Step {
        text: text.to_owned(),
        ..Step::default()
    };
    let only_compares = matches!(family, "cmp" | "cmn" | "tst" | "ccmp" | "ccmn");
    let names: Vec<Option<String>> = operands
        .iter()
        .map(|operand| whole_register(operand))
        .collect();
    let changes_one_lane = operands
        .first()
        .is_some_and(|operand| operand.contains('['));
    let reads_all = only_compares || changes_one_lane || READS_ITS_RESULT.contains(&family);
    step.reads = names
        .iter()
        .skip(usize::from(!reads_all))
        .flatten()
        .cloned()
        .collect();
    if !only_compares {
        step.writes = names.iter().take(1).flatten().cloned().collect();
    }
    step.taken_offset = takes_a_stack_address(name, operands);
    step.reads_flags = matches!(
        family,
        "adc" | "adcs" | "sbc" | "sbcs" | "ccmp" | "ccmn" | "ngc" | "ngcs"
    ) || family.starts_with("cs")
        || family.starts_with("cin")
        || family.starts_with("cneg");
    step.writes_flags = only_compares
        || matches!(
            family,
            "adds" | "subs" | "ands" | "adcs" | "sbcs" | "negs" | "bics"
        );
    let cancels = matches!(family, "eor" | "sub");
    let is_a_plain_move = name == "mov" && operands.iter().all(|operand| operand.starts_with('x'));
    step.outcome = if cancels && operands.len() == 3 && operands[1] == operands[2] {
        Outcome::Constant
    } else if is_a_plain_move {
        Outcome::Copied
    } else {
        Outcome::Computed
    };
    step
}

/// # Panics
///
/// On a jump to a computed address, which this reading does not follow.
pub(crate) fn steps_of(text: &str) -> Vec<Step> {
    let (name, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let family = name.split('.').next().unwrap_or(name);
    let operands = operands_of(rest);
    let mut step = Step {
        text: text.to_owned(),
        ..Step::default()
    };
    if let Some(next) = jump_of(name, &operands) {
        if name.starts_with("b.") {
            step.reads_flags = true;
        } else if matches!(next, Next::Branch(_)) {
            step.reads = operands
                .iter()
                .take(1)
                .filter_map(|operand| whole_register(operand))
                .collect();
        }
        step.next = next;
        return vec![step];
    }
    if family.starts_with("ld") || family.starts_with("st") {
        return memory_steps(text, family, &operands);
    }
    vec![computing_step(text, name, &operands)]
}
