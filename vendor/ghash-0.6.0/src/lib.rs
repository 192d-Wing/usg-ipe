#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/8f1a9894/logo.svg"
)]
#![warn(missing_docs)]

pub use polyval::universal_hash;

use polyval::Polyval;
#[cfg(not(all(
    feature = "zeroize",
    target_os = "linux",
    target_arch = "aarch64",
    target_endian = "little"
)))]
use polyval::hazmat::FieldElement;
use universal_hash::{
    KeyInit, UhfBackend, UhfClosure, UniversalHash,
    common::{BlockSizeUser, KeySizeUser, ParBlocksSizeUser},
    consts::U16,
};

#[cfg(feature = "zeroize")]
use zeroize::Zeroizing;

/// GHASH keys (16-bytes)
pub type Key = universal_hash::Key<GHash>;

/// GHASH blocks (16-bytes)
pub type Block = universal_hash::Block<GHash>;

/// GHASH tags (16-bytes)
pub type Tag = universal_hash::Block<GHash>;

/// **GHASH**: universal hash over GF(2^128) used by AES-GCM.
///
/// GHASH is a universal hash function used for message authentication in the AES-GCM authenticated
/// encryption cipher.
#[derive(Clone, Default)]
pub struct GHash(Polyval);

impl KeySizeUser for GHash {
    type KeySize = U16;
}

impl GHash {
    /// Initialize GHASH with the given `H` field element as the key.
    #[inline]
    pub fn new(h: &Key) -> Self {
        let mut hash = Self::default();
        hash.reset_key(h);
        hash
    }

    /// Reset the accumulator and initialize the key in the original state.
    pub fn reset_key(&mut self, h: &Key) {
        #[cfg(feature = "zeroize")]
        {
            let mut encoded = Zeroizing::new(polyval::Key::default());
            encode_key(h, &mut encoded);
            self.0.reset_key(&encoded);
        }
        #[cfg(not(feature = "zeroize"))]
        self.0
            .reset_key(&FieldElement::from(h).reverse().mulx().into());
    }
}

#[cfg(all(
    feature = "zeroize",
    target_os = "linux",
    target_arch = "aarch64",
    target_endian = "little"
))]
#[inline(never)]
fn encode_key(input: &Key, output: &mut polyval::Key) {
    // RFC 8452 Appendix A: reverse H, then multiply by x in POLYVAL.
    // SAFETY: the references each span 16 bytes and cannot alias.
    unsafe {
        core::arch::asm!(
            "ldp x9, x10, [{input}]",
            "rev x9, x9",
            "rev x10, x10",
            "asr x11, x9, #63",
            "extr x9, x9, x10, #63",
            "lsl x10, x10, #1",
            "and x12, x11, #1",
            "eor x10, x10, x12",
            "movz x12, #0xc200, lsl #48",
            "and x11, x11, x12",
            "eor x9, x9, x11",
            "stp x10, x9, [{output}]",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            input = in(reg) input.as_ptr(),
            output = in(reg) output.as_mut_ptr(),
            out("x9") _, out("x10") _, out("x11") _, out("x12") _,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(all(
    feature = "zeroize",
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))
))]
fn encode_key(input: &Key, output: &mut polyval::Key) {
    let element = Zeroizing::new(FieldElement::from(input).reverse().mulx());
    *output = polyval::Key::from(&*element);
}

impl KeyInit for GHash {
    /// Initialize GHASH with the given `H` field element
    #[inline]
    fn new(h: &Key) -> Self {
        Self::new(h)
    }
}

struct GHashBackend<'b, B: UhfBackend>(&'b mut B);

impl<B: UhfBackend> BlockSizeUser for GHashBackend<'_, B> {
    type BlockSize = B::BlockSize;
}

impl<B: UhfBackend> ParBlocksSizeUser for GHashBackend<'_, B> {
    type ParBlocksSize = B::ParBlocksSize;
}

impl<B: UhfBackend> UhfBackend for GHashBackend<'_, B> {
    fn proc_block(&mut self, x: &universal_hash::Block<B>) {
        let mut x = x.clone();
        x.reverse();
        self.0.proc_block(&x);
    }

    fn proc_par_blocks(&mut self, par_blocks: &universal_hash::ParBlocks<B>) {
        let mut par_blocks = par_blocks.clone();
        for block in &mut par_blocks {
            block.reverse();
        }
        self.0.proc_par_blocks(&par_blocks);
    }
}

impl BlockSizeUser for GHash {
    type BlockSize = U16;
}

impl UniversalHash for GHash {
    fn update_with_backend(&mut self, f: impl UhfClosure<BlockSize = Self::BlockSize>) {
        struct GHashClosure<C: UhfClosure>(C);

        impl<C: UhfClosure> BlockSizeUser for GHashClosure<C> {
            type BlockSize = C::BlockSize;
        }

        impl<C: UhfClosure> UhfClosure for GHashClosure<C> {
            fn call<B: UhfBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B) {
                self.0.call(&mut GHashBackend(backend));
            }
        }

        self.0.update_with_backend(GHashClosure(f));
    }

    /// Get GHASH output
    #[inline]
    fn finalize(self) -> Tag {
        self.finalize_ref()
    }
}

impl GHash {
    /// Whether this build dispatches to the hardware backend on this host.
    #[doc(hidden)]
    pub fn hardware_accelerated() -> bool {
        Polyval::hardware_accelerated()
    }

    /// Copy state directly between initialized owners.
    #[doc(hidden)]
    pub fn copy_state_from(&mut self, source: &Self) {
        self.0.copy_state_from(&source.0);
    }

    /// Write the accumulator into caller-owned storage in GHASH byte order.
    #[doc(hidden)]
    pub fn finalize_into(&self, output: &mut Tag) {
        self.0.finalize_into(output);
        output.reverse();
    }

    /// Read the tag while retaining ownership of the original state.
    #[must_use]
    pub fn finalize_ref(&self) -> Tag {
        let mut output = self.0.finalize_ref();
        output.reverse();
        output
    }
}

impl core::fmt::Debug for GHash {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        f.debug_tuple("GHash").finish_non_exhaustive()
    }
}
