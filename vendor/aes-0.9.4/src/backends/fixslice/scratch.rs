//! Fixed, internal workspace for the AES boolean circuits.
use super::Word;
use core::{
    ptr,
    sync::atomic::{Ordering, compiler_fence},
};

pub(in crate::backends::soft) struct Scratch<W: Word, const N: usize>([W; N]);

impl<W: Word, const N: usize> Scratch<W, N> {
    pub(in crate::backends::soft) fn new() -> Self {
        Self([W::default(); N])
    }

    #[inline(always)]
    pub(in crate::backends::soft) fn set<const SLOT: usize>(&mut self, value: W) -> usize {
        self.put(SLOT, value);
        SLOT
    }

    #[inline(always)]
    pub(in crate::backends::soft) fn put(&mut self, slot: usize, value: W) {
        // SAFETY: indexing selects an aligned, initialized word owned exclusively by self.
        unsafe { ptr::write_volatile(&mut self.0[slot], value) };
    }

    pub(in crate::backends::soft) fn words(&self) -> &[W; N] {
        &self.0
    }

    pub(in crate::backends::soft) fn words_mut(&mut self) -> &mut [W; N] {
        &mut self.0
    }

    #[inline(always)]
    pub(in crate::backends::soft) fn get(&self, slot: usize) -> W {
        // SAFETY: indexing selects an aligned, initialized word; Word is Copy.
        unsafe { ptr::read_volatile(&self.0[slot]) }
    }
}

impl<W: Word, const N: usize> Drop for Scratch<W, N> {
    fn drop(&mut self) {
        for word in &mut self.0 {
            // SAFETY: each word is initialized, aligned and exclusively borrowed.
            unsafe { ptr::write_volatile(word, W::default()) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}
