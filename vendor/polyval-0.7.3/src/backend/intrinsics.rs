//! Support for CPU feature autodetection with a portable pure Rust fallback.

use crate::{Block, Key, ParBlocks, Tag, field_element::FieldElement};

#[cfg_attr(target_arch = "aarch64", path = "intrinsics/armv8.rs")]
#[cfg_attr(
    any(target_arch = "x86", target_arch = "x86_64"),
    path = "intrinsics/x86.rs"
)]
mod intrinsics_impl;
use intrinsics_impl::InitToken;

/// State of a POLYVAL hash operation.
#[derive(Clone)]
pub(crate) struct State {
    /// Expanded key.
    expanded_key: ExpandedKey,

    /// Accumulator for the POLYVAL computation in progress (a.k.a. `y`).
    acc: FieldElement,

    /// CPU feature detection initialization token.
    init_token: InitToken,
}

impl State {
    pub(crate) fn unkeyed() -> Self {
        let (init_token, _) = InitToken::init_get();
        Self {
            expanded_key: ExpandedKey::default(),
            acc: FieldElement::default(),
            init_token,
        }
    }

    pub(crate) fn copy_state_from(&mut self, source: &Self) {
        self.expanded_key.h1 = source.expanded_key.h1;
        self.expanded_key.d1 = source.expanded_key.d1;
        self.expanded_key.h2 = source.expanded_key.h2;
        self.expanded_key.d2 = source.expanded_key.d2;
        self.expanded_key.h3 = source.expanded_key.h3;
        self.expanded_key.d3 = source.expanded_key.d3;
        self.expanded_key.h4 = source.expanded_key.h4;
        self.expanded_key.d4 = source.expanded_key.d4;
        self.acc = source.acc;
        self.init_token = source.init_token;
    }

    pub(crate) fn finalize_into(&self, output: &mut Tag) {
        self.acc.write_into(output);
    }

    pub(crate) fn reset_key(&mut self, h: &Key) {
        self.acc = FieldElement::default();
        if self.has_intrinsics() {
            // SAFETY: the initialization token confirms that intrinsics are available.
            unsafe { intrinsics_impl::expand_key(&h.0, &mut self.expanded_key) };
        } else {
            self.expanded_key.h1 = FieldElement::from(h);
        }
    }

    pub(crate) fn proc_block(&mut self, block: &Block) {
        if self.has_intrinsics() {
            // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
            unsafe { intrinsics_impl::proc_block(&self.expanded_key, &mut self.acc, block) };
        } else {
            self.acc.update_portable(block, &self.expanded_key.h1);
        }
    }

    pub(crate) fn proc_par_blocks(&mut self, par_blocks: &ParBlocks) {
        if self.has_intrinsics() {
            // SAFETY: we have just used CPU feature detection to ensure intrinsics are available
            unsafe {
                intrinsics_impl::proc_par_blocks(&self.expanded_key, &mut self.acc, par_blocks);
            }
        } else {
            // TODO(tarcieri): use powers-of-H since we have the space in `ExpandedKey`
            for block in par_blocks {
                self.proc_block(block);
            }
        }
    }

    pub(crate) fn finalize(&self) -> Tag {
        self.acc.into()
    }

    pub(crate) fn reset(&mut self) {
        self.acc = FieldElement::default();
    }

    pub(crate) fn hardware_accelerated() -> bool {
        InitToken::init_get().1
    }

    #[inline]
    fn has_intrinsics(&self) -> bool {
        self.init_token.get()
    }
}

/// Precomputed key material for POLYVAL using R/F algorithm
///
/// Stores H and D values for each power, where D = swap(H) ⊕ (H0 × P1)
#[derive(Clone, Default)]
pub(crate) struct ExpandedKey {
    /// H^1 packed as [h1_hi : h1_lo]
    h1: FieldElement,
    /// D^1 = computed from H^1
    d1: FieldElement,
    /// H^2
    h2: FieldElement,
    /// D^2
    d2: FieldElement,
    /// H^3
    h3: FieldElement,
    /// D^3
    d3: FieldElement,
    /// H^4
    h4: FieldElement,
    /// D^4
    d4: FieldElement,
}
