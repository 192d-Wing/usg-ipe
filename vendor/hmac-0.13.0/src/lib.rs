// Overwrite intra-crate links
//! [`Reset`]: digest::Reset
//! [`Digest`]: digest::Digest
//! [`FixedOutputReset`]: digest::FixedOutputReset
//! [`Hmac`]: Hmac
//! [`HmacReset`]: HmacReset
//! [`SimpleHmac`]: SimpleHmac
//! [`SimpleHmacReset`]: SimpleHmacReset
//! [`block_api::HmacCore`]: block_api::HmacCore
//! [`block_api::HmacResetCore`]: block_api::HmacResetCore

#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub use digest::{self, KeyInit, Mac, block_api::EagerHash};

/// Block-level implementation.
pub mod block_api;
mod simple;
mod simple_reset;
mod utils;

pub use simple::SimpleHmac;
pub use simple_reset::SimpleHmacReset;

use core::fmt;
use digest::{
    Output, Update,
    block_api::{AlgorithmName, CoreProxy, FixedOutputCore, OutputSizeUser},
};

digest::buffer_fixed!(
    /// Generic HMAC instance.
    #[derive(Clone)]
    pub struct Hmac<D: EagerHash>(block_api::HmacCore<D>);
    impl: MacTraits KeyInit;
);

impl<D: EagerHash> Hmac<D> {
    /// Compute a tag without moving the keyed context into a consuming finalizer.
    /// The original context is dropped on return or unwind.
    pub fn compute_into(
        key: &[u8],
        parts: &mut dyn Iterator<Item = &[u8]>,
        output: &mut Output<Self>,
    ) where
        D::Core: OutputSizeUser<OutputSize = D::OutputSize>,
    {
        Self::compute_with_checkpoint(key, parts, output, None);
    }

    /// Audit the original live owner after consuming the message and before finalization.
    #[doc(hidden)]
    #[inline(never)]
    pub fn compute_with_checkpoint(
        key: &[u8],
        parts: &mut dyn Iterator<Item = &[u8]>,
        output: &mut Output<Self>,
        checkpoint: Option<&mut dyn FnMut(usize, usize)>,
    ) where
        D::Core: OutputSizeUser<OutputSize = D::OutputSize>,
    {
        let mut hmac = Self {
            core: block_api::HmacCore::unkeyed(),
            buffer: Default::default(),
        };
        hmac.core.init_key(key, |key, block| {
            utils::fill_key_block_with::<D>(key, block, utils::hash_key_in_place::<D>);
        });
        for part in parts {
            Update::update(&mut hmac, part);
        }
        if let Some(checkpoint) = checkpoint {
            checkpoint(core::ptr::from_ref(&hmac).addr(), size_of::<Self>());
        }
        hmac.core.finalize_fixed_core(&mut hmac.buffer, output);
    }
}

impl<D: EagerHash + AlgorithmName> AlgorithmName for Hmac<D> {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        <Self as CoreProxy>::Core::write_alg_name(f)
    }
}

digest::buffer_fixed!(
    /// Generic HMAC instance with reset support.
    #[derive(Clone)]
    pub struct HmacReset<D: EagerHash>(block_api::HmacResetCore<D>);
    impl: ResetMacTraits KeyInit;
);

impl<D: EagerHash + AlgorithmName> AlgorithmName for HmacReset<D> {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        <Self as CoreProxy>::Core::write_alg_name(f)
    }
}
