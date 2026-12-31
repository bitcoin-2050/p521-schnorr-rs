// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the heap gets back. While a test watches, each block that its thread frees is searched for given words
//! before the system takes it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::mem::size_of;

/// Words looked for at once: the limbs of two numbers, or of a number and a chain code.
pub(crate) const WATCHED_WORDS: usize = 18;

thread_local! {
    static WATCHED: Cell<Option<[u64; WATCHED_WORDS]>> = const { Cell::new(None) };
    static FOUND: Cell<usize> = const { Cell::new(0) };
}

struct WatchedHeap;

#[global_allocator]
static HEAP: WatchedHeap = WatchedHeap;

// SAFETY: the system does all the work; a freed block is only read, before it is given back.
unsafe impl GlobalAlloc for WatchedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller follows the contract of `alloc`, the same here.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if let Ok(Some(words)) = WATCHED.try_with(Cell::get) {
            // SAFETY: the block belongs to the caller until it is given back, on the next line.
            let count = unsafe { count_words(block, layout, &words) };
            FOUND.set(FOUND.get() + count);
        }
        // SAFETY: the caller follows the contract of `dealloc`, the same here.
        unsafe { System.dealloc(block, layout) }
    }
}

/// How many times the block holds one of the words, wherever it starts.
///
/// # Safety
///
/// The block is allocated, with this layout.
unsafe fn count_words(block: *mut u8, layout: Layout, words: &[u64; WATCHED_WORDS]) -> usize {
    let mut count = 0;
    for start in 0..(layout.size() + 1).saturating_sub(size_of::<u64>()) {
        // SAFETY: the word is inside the block. It is read where it is, aligned or not; that nothing wrote
        // some of its bytes is no matter for the machine this test looks at.
        let word = unsafe { block.add(start).cast::<u64>().read_unaligned() };
        count += usize::from(words.contains(&word));
    }
    count
}

/// How many times the blocks that `work` frees hold one of the words.
pub(crate) fn count_in_freed_blocks(words: [u64; WATCHED_WORDS], work: impl FnOnce()) -> usize {
    FOUND.set(0);
    WATCHED.set(Some(words));
    work();
    WATCHED.set(None);
    FOUND.get()
}
