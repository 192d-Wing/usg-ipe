//! Software implementation of the Poly1305 state machine.

// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//
// This code originates from the rust-crypto project:
// <https://github.com/DaGenix/rust-crypto>
//
// ...and was originally a port of Andrew Moons poly1305-donna
// https://github.com/floodyberry/poly1305-donna

use universal_hash::{
    UhfBackend, UhfClosure,
    common::{BlockSizeUser, ParBlocksSizeUser},
    consts::{U1, U16},
};

use crate::{Block, Key, Tag};

const LIMB_MASK: u32 = (1 << 26) - 1;

#[derive(Clone, Default)]
pub(crate) struct State {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
}

impl State {
    pub(crate) fn unkeyed() -> Self {
        Self::default()
    }

    #[cfg(all(target_feature = "avx2", any(fuzzing, test)))]
    pub(crate) fn new(key: &Key) -> Self {
        let mut state = Self::unkeyed();
        state.reset_key(key);
        state
    }

    /// Initialize Poly1305 [`State`] with the given key
    pub(crate) fn reset_key(&mut self, key: &Key) {
        self.h.fill(0);

        // r &= 0x0ffffffc_0ffffffc_0ffffffc_0fffffff
        self.r[0] = (u32::from_le_bytes(key[0..4].try_into().unwrap())) & 0x3ff_ffff;
        self.r[1] = (u32::from_le_bytes(key[3..7].try_into().unwrap()) >> 2) & 0x3ff_ff03;
        self.r[2] = (u32::from_le_bytes(key[6..10].try_into().unwrap()) >> 4) & 0x3ff_c0ff;
        self.r[3] = (u32::from_le_bytes(key[9..13].try_into().unwrap()) >> 6) & 0x3f0_3fff;
        self.r[4] = (u32::from_le_bytes(key[12..16].try_into().unwrap()) >> 8) & 0x00f_ffff;

        self.pad[0] = u32::from_le_bytes(key[16..20].try_into().unwrap());
        self.pad[1] = u32::from_le_bytes(key[20..24].try_into().unwrap());
        self.pad[2] = u32::from_le_bytes(key[24..28].try_into().unwrap());
        self.pad[3] = u32::from_le_bytes(key[28..32].try_into().unwrap());
    }

    /// Compute a Poly1305 block.
    #[inline(never)]
    pub(crate) fn compute_block(&mut self, block: &Block, partial: bool) {
        let hibit = if partial { 0 } else { 1 << 24 };
        self.h[0] += u32::from_le_bytes(block[0..4].try_into().unwrap()) & LIMB_MASK;
        self.h[1] += (u32::from_le_bytes(block[3..7].try_into().unwrap()) >> 2) & LIMB_MASK;
        self.h[2] += (u32::from_le_bytes(block[6..10].try_into().unwrap()) >> 4) & LIMB_MASK;
        self.h[3] += (u32::from_le_bytes(block[9..13].try_into().unwrap()) >> 6) & LIMB_MASK;
        self.h[4] += (u32::from_le_bytes(block[12..16].try_into().unwrap()) >> 8) | hibit;

        #[cfg(feature = "zeroize")]
        let mut products = zeroize::Zeroizing::new([0u64; 5]);
        #[cfg(not(feature = "zeroize"))]
        let mut products = [0u64; 5];
        self.product::<0>(&mut products[0]);
        self.product::<1>(&mut products[1]);
        self.product::<2>(&mut products[2]);
        self.product::<3>(&mut products[3]);
        self.product::<4>(&mut products[4]);
        self.reduce_products(&products);
    }

    // Fold terms beyond the fifth limb with a factor of five (2^130 mod p).
    // Compute each coefficient directly into the guarded product array.
    #[inline(never)]
    fn product<const K: usize>(&self, output: &mut u64) {
        let mut sum = 0;
        for i in 0..5 {
            let j = (K + 5 - i) % 5;
            let factor = if i > K { 5 } else { 1 };
            sum += u64::from(self.h[i]) * u64::from(self.r[j] * factor);
        }
        *output = sum;
    }

    #[inline(never)]
    fn reduce_products(&mut self, products: &[u64; 5]) {
        let mut carry = 0;
        for (limb, product) in self.h.iter_mut().zip(products) {
            let sum = product + carry;
            *limb = (sum as u32) & LIMB_MASK;
            carry = sum >> 26;
        }
        let low = self.h[0] + 5 * carry as u32;
        self.h[0] = low & LIMB_MASK;
        self.h[1] += low >> 26;
    }

    #[allow(unused, reason = "this method is used by some targets")]
    pub(crate) fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = U16>) {
        f.call(self);
    }

    /// Finalize output producing a tag.
    pub(crate) fn finalize(&mut self) -> Tag {
        let mut tag = Tag::default();
        self.finalize_into(&mut tag);
        tag
    }

    pub(crate) fn finalize_into(&mut self, tag: &mut Tag) {
        self.canonicalize();
        self.write_tag(tag);
    }

    #[inline(never)]
    fn canonicalize(&mut self) {
        let mut carry = 0;
        for limb in &mut self.h[1..] {
            let sum = *limb + carry;
            *limb = sum & LIMB_MASK;
            carry = sum >> 26;
        }
        let low = self.h[0] + 5 * carry;
        self.h[0] = low & LIMB_MASK;
        self.h[1] += low >> 26;

        // h is in [0, 2p). A carry out from h + 5 identifies h >= p.
        // Add five only in that case and discard the carry at bit 130.
        let mut carry = 5;
        for limb in &self.h {
            carry = (*limb + carry) >> 26;
        }
        carry *= 5;
        for limb in &mut self.h {
            let sum = *limb + carry;
            *limb = sum & LIMB_MASK;
            carry = sum >> 26;
        }
    }

    #[inline(never)]
    fn write_tag(&self, tag: &mut Tag) {
        let h0 = self.h[0] | (self.h[1] << 26);
        let h1 = (self.h[1] >> 6) | (self.h[2] << 20);
        let h2 = (self.h[2] >> 12) | (self.h[3] << 14);
        let h3 = (self.h[3] >> 18) | (self.h[4] << 8);

        let mut sum = u64::from(h0) + u64::from(self.pad[0]);
        tag[0..4].copy_from_slice(&(sum as u32).to_le_bytes());
        sum = u64::from(h1) + u64::from(self.pad[1]) + (sum >> 32);
        tag[4..8].copy_from_slice(&(sum as u32).to_le_bytes());
        sum = u64::from(h2) + u64::from(self.pad[2]) + (sum >> 32);
        tag[8..12].copy_from_slice(&(sum as u32).to_le_bytes());
        sum = u64::from(h3) + u64::from(self.pad[3]) + (sum >> 32);
        tag[12..16].copy_from_slice(&(sum as u32).to_le_bytes());
    }
}

impl BlockSizeUser for State {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for State {
    type ParBlocksSize = U1;
}

impl UhfBackend for State {
    fn proc_block(&mut self, block: &Block) {
        self.compute_block(block, false);
    }
}
