//! Poly1305 with one scalar accumulator for the provider's packet path.

use crate::{Key, Tag, backend::soft::State};
use core::fmt;
use universal_hash::{UhfClosure, UniversalHash, common::BlockSizeUser, consts::U16};
use zeroize::Zeroizing;

/// Packet-scoped Poly1305 with an in-place scalar state.
#[doc(hidden)]
pub struct PacketPoly1305(State);

impl PacketPoly1305 {
    /// Generate the one-time key and authenticate in the original state.
    #[inline(never)]
    pub fn with_generated_key<T, R>(
        fill: impl FnOnce(&mut Key) -> T,
        run: impl FnOnce(&mut Self, T) -> R,
    ) -> R {
        let mut mac = Self(State::unkeyed());
        let context = {
            let mut key = Zeroizing::new(Key::default());
            let context = fill(&mut key);
            mac.0.reset_key(&key);
            context
        };
        run(&mut mac, context)
    }

    /// Finalize the original state directly into the caller's tag buffer.
    pub fn finalize_into(&mut self, tag: &mut Tag) {
        self.0.finalize_into(tag);
    }
}

impl BlockSizeUser for PacketPoly1305 {
    type BlockSize = U16;
}

impl UniversalHash for PacketPoly1305 {
    fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = U16>) {
        self.0.update_with_backend(f);
    }

    fn finalize(mut self) -> Tag {
        self.0.finalize()
    }
}

impl fmt::Debug for PacketPoly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketPoly1305").finish_non_exhaustive()
    }
}

impl Drop for PacketPoly1305 {
    fn drop(&mut self) {
        // SAFETY: State contains only arrays of integers. Zero is valid.
        unsafe { zeroize::zeroize_flat_type(&mut self.0) };
    }
}

impl zeroize::ZeroizeOnDrop for PacketPoly1305 {}
