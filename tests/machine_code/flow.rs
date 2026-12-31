// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Follows what is public through a function, line by line, until nothing changes.
//!
//! Public: the constants, the addresses that the function was given, and what is computed from public values
//! alone, such as the counter of a loop. Secret: everything that comes from memory, unless this function put a
//! public value there, what another function answers, and what is computed from it. A jump or an address that
//! comes from a secret is a finding. When in doubt, a value is secret: a finding can be a false alarm, and has
//! to be read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use super::step::{Line, Memory, Next, Outcome, Place, Step};

/// What is public at one line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Knowledge {
    public: HashSet<Place>,
    /// Among them, where the addresses that the function was given are. The compiler puts them aside in places
    /// of its own, which no address of the program reaches: only a direct store there replaces them.
    given: HashSet<Place>,
    /// The registers that hold an address of the stack.
    stack_addresses: BTreeMap<String, StackAddress>,
    /// The lowest of these addresses that was put in memory, where any function may find it.
    lowest_put_away: Option<i64>,
    are_flags_public: bool,
}

/// An address of the stack, by its distance from the stack pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StackAddress {
    offset: i64,
    /// It is this one, and not one that a loop has moved from there.
    is_exact: bool,
}

impl StackAddress {
    /// The lower one, which is exact only when both are the same.
    fn joined(self, other: Self) -> Self {
        Self {
            offset: self.offset.min(other.offset),
            is_exact: self == other && self.is_exact,
        }
    }
}

/// The largest value that a function on the way of a secret writes where it is told: a point of three numbers, and
/// the word that says whether there is one.
const LARGEST_VALUE_BYTES: i64 = 3 * NUMBER_BYTES + 8;
/// A number: nine limbs.
const NUMBER_BYTES: i64 = 72;
/// The types whose functions write one number at most.
const TYPES_OF_ONE_NUMBER: [&str; 3] = ["12SignedNumber", "12FieldElement", "6Scalar"];

/// How far a call may write from an address that it is given.
fn written_bytes(call: &str) -> i64 {
    if TYPES_OF_ONE_NUMBER.iter().any(|name| call.contains(name)) {
        NUMBER_BYTES
    } else {
        LARGEST_VALUE_BYTES
    }
}

/// What a function is given, and the registers that a call leaves as they were.
pub(crate) struct Convention {
    pub(crate) arguments: &'static [&'static str],
    pub(crate) kept_by_calls: &'static [&'static str],
    pub(crate) stack_pointer: &'static str,
}

/// How a secret shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leak {
    /// The program goes one way or the other.
    Branch,
    /// The program reads or writes one place or another.
    Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) leak: Leak,
    pub(crate) line_index: usize,
    pub(crate) text: String,
}

fn register(name: &str) -> Place {
    Place::Register(name.to_owned())
}

impl Knowledge {
    fn at_the_start(convention: &Convention, secret_arguments: &[usize]) -> Self {
        let mut public = HashSet::from([register(convention.stack_pointer)]);
        for (position, name) in convention.arguments.iter().enumerate() {
            if !secret_arguments.contains(&position) {
                public.insert(register(name));
            }
        }
        Self {
            given: public.clone(),
            public,
            stack_addresses: BTreeMap::new(),
            lowest_put_away: None,
            are_flags_public: false,
        }
    }

    fn are_public(&self, registers: &[String]) -> bool {
        registers
            .iter()
            .all(|name| self.public.contains(&register(name)))
    }

    fn is_loaded_public(&self, memory: &Memory) -> bool {
        let is_known_public = memory
            .places()
            .is_some_and(|places| places.iter().all(|place| self.public.contains(place)));
        memory.is_constant || is_known_public
    }

    fn is_result_public(&self, step: &Step) -> bool {
        let are_flags_fine = !step.reads_flags || self.are_flags_public;
        let is_load_fine = step
            .loads
            .as_ref()
            .is_none_or(|memory| self.is_loaded_public(memory));
        step.outcome == Outcome::Constant
            || (self.are_public(&step.reads) && are_flags_fine && is_load_fine)
    }

    /// Whether a step moves an address that the function was given.
    fn is_result_given(&self, step: &Step) -> bool {
        let are_registers_given = step
            .reads
            .iter()
            .all(|name| self.given.contains(&register(name)));
        let is_load_given = step.loads.as_ref().is_none_or(|memory| {
            memory
                .places()
                .is_some_and(|places| places.iter().all(|place| self.given.contains(place)))
        });
        let reads_something = !step.reads.is_empty() || step.loads.is_some();
        step.outcome == Outcome::Copied && reads_something && are_registers_given && is_load_given
    }

    fn set(&mut self, place: Place, is_public: bool, is_given: bool) {
        if is_given {
            self.given.insert(place.clone());
        } else {
            self.given.remove(&place);
        }
        if is_public {
            self.public.insert(place);
        } else {
            self.public.remove(&place);
        }
    }

    /// Everything on the stack between these distances may have been written.
    fn forget_the_stack(&mut self, written: &Range<i64>) {
        let given = &self.given;
        self.public.retain(|place| {
            given.contains(place)
                || !matches!(place, Place::Stack(start) if written.contains(start))
        });
    }

    fn store(&mut self, memory: &Memory, is_public: bool, is_given: bool) {
        if let Some(places) = memory.places().or_else(|| self.places_behind(memory)) {
            // A part of a place: it is public only if the rest of it was.
            let covers_whole_places = memory.size_bytes >= super::step::BYTES_OF_A_PLACE;
            for place in places {
                let is_rest_public = covers_whole_places || self.public.contains(&place);
                self.set(place, is_public && is_rest_public, is_given);
            }
        } else if !is_public {
            // A secret written at an address that moves: it can be anywhere in what the program keeps there.
            self.forget_the_stack(&(i64::MIN..i64::MAX));
        }
    }

    /// The places of the stack behind an address that a register holds.
    fn places_behind(&self, memory: &Memory) -> Option<Vec<Place>> {
        let [base] = memory.address.as_slice() else {
            return None;
        };
        let address = self.stack_addresses.get(base)?;
        address
            .is_exact
            .then(|| memory.places_from(address.offset + memory.distance))
    }

    /// The address of the stack that a step gives, or moves along.
    fn stack_address_of(&self, step: &Step) -> Option<StackAddress> {
        if let Some(offset) = step.taken_offset {
            let is_exact = step.reads.iter().all(|name| name == "sp");
            return Some(StackAddress { offset, is_exact });
        }
        let carried = step
            .reads
            .iter()
            .filter_map(|name| self.stack_addresses.get(name).copied());
        let lowest = carried.reduce(StackAddress::joined)?;
        Some(StackAddress {
            is_exact: lowest.is_exact && step.outcome == Outcome::Copied,
            ..lowest
        })
    }

    /// What a function may have written: where it was given an address, and where it can find one.
    fn after_a_call(&self, step: &Step, convention: &Convention) -> Self {
        let mut after = self.clone();
        let is_kept = |place: &Place| match place {
            Place::Register(name) => convention.kept_by_calls.contains(&name.as_str()),
            Place::Stack(_) => true,
        };
        after.public.retain(is_kept);
        after.given.retain(is_kept);
        after.are_flags_public = false;
        for name in convention.arguments {
            if let Some(address) = self.stack_addresses.get(*name) {
                let end = address.offset + written_bytes(&step.text);
                after.forget_the_stack(&(address.offset..end));
            }
        }
        if let Some(start) = self.lowest_put_away {
            after.forget_the_stack(&(start..i64::MAX));
        }
        after
            .stack_addresses
            .retain(|name, _| convention.kept_by_calls.contains(&name.as_str()));
        after
    }

    fn after(&self, step: &Step, convention: &Convention) -> Self {
        if step.next == Next::Call {
            return self.after_a_call(step, convention);
        }
        let mut after = self.clone();
        let is_public = self.is_result_public(step);
        let is_given = is_public && self.is_result_given(step);
        let stack_address = self.stack_address_of(step);
        for name in &step.writes {
            after.set(register(name), is_public, is_given);
            after.stack_addresses.remove(name);
            if let Some(address) = stack_address {
                after.stack_addresses.insert(name.clone(), address);
            }
        }
        if let Some(memory) = &step.stores {
            after.store(memory, is_public, is_given);
            if let Some(StackAddress { offset, .. }) = stack_address {
                let lowest = self
                    .lowest_put_away
                    .map_or(offset, |lowest| lowest.min(offset));
                after.lowest_put_away = Some(lowest);
            }
        }
        if step.writes_flags {
            after.are_flags_public = is_public;
        }
        after.set(register(convention.stack_pointer), true, false);
        after
    }

    /// What both ways agree on, and every address that either knows; says whether this changed.
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        self.public.retain(|place| other.public.contains(place));
        self.given.retain(|place| other.given.contains(place));
        for (name, address) in &other.stack_addresses {
            let known = self.stack_addresses.entry(name.clone()).or_insert(*address);
            *known = known.joined(*address);
        }
        let put_away = [self.lowest_put_away, other.lowest_put_away];
        self.lowest_put_away = put_away.into_iter().flatten().min();
        self.are_flags_public &= other.are_flags_public;
        *self != before
    }
}

fn following_lines(lines: &[Line], line_index: usize, labels: &HashMap<&str, usize>) -> Vec<usize> {
    let next_line = line_index + 1;
    let Line::Step(step) = &lines[line_index] else {
        return vec![next_line];
    };
    // A label that is not in the function is another function: the work ends there.
    match &step.next {
        Next::Line | Next::Call => vec![next_line],
        Next::Jump(label) => labels.get(label.as_str()).copied().into_iter().collect(),
        Next::Branch(label) => {
            let mut following = vec![next_line];
            following.extend(labels.get(label.as_str()));
            following
        }
        Next::Leave => Vec::new(),
    }
}

/// What is known before each line that can be reached.
fn knowledge_of(
    lines: &[Line],
    start: Knowledge,
    convention: &Convention,
) -> Vec<Option<Knowledge>> {
    let mut labels = HashMap::new();
    for (line_index, line) in lines.iter().enumerate() {
        if let Line::Label(name) = line {
            labels.insert(name.as_str(), line_index);
        }
    }
    let mut known: Vec<Option<Knowledge>> = vec![None; lines.len()];
    known[0] = Some(start);
    let mut waiting = vec![0];
    while let Some(line_index) = waiting.pop() {
        let Some(before) = &known[line_index] else {
            continue;
        };
        let after = match &lines[line_index] {
            Line::Label(_) => before.clone(),
            Line::Step(step) => before.after(step, convention),
        };
        for next in following_lines(lines, line_index, &labels) {
            if next >= lines.len() {
                continue;
            }
            let has_changed = if let Some(there) = &mut known[next] {
                there.join(&after)
            } else {
                known[next] = Some(after.clone());
                true
            };
            if has_changed {
                waiting.push(next);
            }
        }
    }
    known
}

/// The jumps and the addresses of a function that a secret decides.
pub(crate) fn findings(
    lines: &[Line],
    convention: &Convention,
    secret_arguments: &[usize],
) -> Vec<Finding> {
    let start = Knowledge::at_the_start(convention, secret_arguments);
    let known = knowledge_of(lines, start, convention);
    let mut found = Vec::new();
    for (line_index, line) in lines.iter().enumerate() {
        let (Line::Step(step), Some(before)) = (line, &known[line_index]) else {
            continue;
        };
        let mut add = |leak| {
            found.push(Finding {
                leak,
                line_index,
                text: step.text.clone(),
            });
        };
        if matches!(step.next, Next::Branch(_)) && !before.is_result_public(step) {
            add(Leak::Branch);
        }
        let memories = [step.loads.as_ref(), step.stores.as_ref()];
        if memories
            .into_iter()
            .flatten()
            .any(|memory| !before.are_public(&memory.address))
        {
            add(Leak::Address);
        }
    }
    found
}
