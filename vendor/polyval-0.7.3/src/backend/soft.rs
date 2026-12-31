//! Portable software implementation written in terms of [`FieldElement`].
//!
//! This implementation is deliberately compact and simple, avoiding a large powers-of-H key state
//! in favor of reducing the memory footprint.

use crate::{Block, Key, ParBlocks, Tag, field_element::FieldElement};

/// State of a POLYVAL hash operation.
#[derive(Clone)]
#[allow(missing_copy_implementations)]
pub(crate) struct State {
    /// Hash key: fixed element of GF(2^128) that parameterizes the POLYVAL universal hash function.
    ///
    /// This is the multiplier that advances POLYVAL's state. Each message block is XORed into the
    /// accumulator and then multiplied by `H`.
    h: FieldElement,

    /// Accumulator for POLYVAL computation.
    y: FieldElement,
}

impl State {
    pub(crate) fn unkeyed() -> Self {
        Self {
            h: FieldElement::default(),
            y: FieldElement::default(),
        }
    }

    pub(crate) fn copy_state_from(&mut self, source: &Self) {
        self.h = source.h;
        self.y = source.y;
    }

    pub(crate) fn finalize_into(&self, output: &mut Tag) {
        self.y.write_into(output);
    }

    pub(crate) fn hardware_accelerated() -> bool {
        false
    }

    pub(crate) fn reset_key(&mut self, h: &Key) {
        self.h = FieldElement::from(h);
        self.y = FieldElement::default();
    }

    pub(crate) fn proc_block(&mut self, block: &Block) {
        self.y.update_portable(block, &self.h);
    }

    pub(crate) fn proc_par_blocks(&mut self, par_blocks: &ParBlocks) {
        // Just process them in sequence since we don't support anything fancy
        for block in par_blocks {
            self.proc_block(block);
        }
    }

    pub(crate) fn finalize(&self) -> Tag {
        self.y.into()
    }

    pub(crate) fn reset(&mut self) {
        self.y = FieldElement::default();
    }
}
