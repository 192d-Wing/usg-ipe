#![deny(unsafe_code)]
use crate::{Block, backends::soft::fixslice::BatchBlocks};
use cipher::{
    BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherEncBackend, BlockCipherEncClosure,
    BlockSizeUser, ParBlocks, ParBlocksSizeUser, consts::U16, inout::InOut,
};

#[path = "fixslice/mod.rs"]
pub(crate) mod fixslice;

#[cfg(feature = "hazmat")]
pub(crate) use fixslice::hazmat;

use fixslice::{MinWord, NativeBatchSize, NativeWord, Scratch, Word};

macro_rules! encrypt_single {
    (aes256, $rk:expr, $block:expr) => {
        fixslice::aes256::encrypt_block($rk, $block)
    };
    ($module:ident, $rk:expr, $block:expr) => {{
        let mut block = $block;
        let mut blocks = BatchBlocks::<MinWord>::default();
        blocks[0] = block.clone_in();
        let res = fixslice::$module::encrypt($rk, &blocks);
        *block.get_out() = res[0];
    }};
}

macro_rules! encrypt_parallel {
    (aes256, $rk:expr, $blocks:expr) => {
        fixslice::aes256::encrypt_parallel::<NativeWord>($rk, $blocks)
    };
    ($module:ident, $rk:expr, $blocks:expr) => {{
        let mut blocks = $blocks;
        let res = fixslice::$module::encrypt($rk, blocks.get_in());
        *blocks.get_out() = res;
    }};
}

macro_rules! impl_backend {
    (
        name = $name:tt,
        backend = $backend:tt,
        key_size = $key_size:literal,
        round_keys = $round_keys:literal,
        module = $module:ident,
        doc = $doc:expr,
    ) => {
        #[doc=$doc]
        #[doc = "block cipher"]
        #[derive(Clone, Copy)]
        pub(crate) struct $name {
            rk: fixslice::$module::RoundKeys<MinWord>,
        }

        impl $name {
            #[inline]
            pub(crate) fn new(key: &[u8; $key_size]) -> Self {
                let rk = fixslice::$module::key_schedule(key);
                Self { rk }
            }

            #[inline]
            pub(crate) fn encrypt(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
                let rk = &self.rk;
                let mut widened = Scratch::<NativeWord, $round_keys>::new();
                for (index, &word) in rk.iter().enumerate() {
                    widened.put(index, NativeWord::broadcast(word));
                }
                let backend = $backend {
                    rk,
                    rk_native: widened.words(),
                };
                f.call(&backend)
            }

            #[inline]
            pub(crate) fn decrypt(&self, f: impl BlockCipherDecClosure<BlockSize = U16>) {
                let rk = &self.rk;
                let mut widened = Scratch::<NativeWord, $round_keys>::new();
                for (index, &word) in rk.iter().enumerate() {
                    widened.put(index, NativeWord::broadcast(word));
                }
                let backend = $backend {
                    rk,
                    rk_native: widened.words(),
                };
                f.call(&backend)
            }
        }

        #[doc=$doc]
        #[doc = "block cipher"]
        #[derive(Clone, Copy)]
        pub(crate) struct $backend<'a> {
            rk: &'a fixslice::$module::RoundKeys<MinWord>,
            rk_native: &'a fixslice::$module::RoundKeys<NativeWord>,
        }

        impl BlockSizeUser for $backend<'_> {
            type BlockSize = U16;
        }

        impl ParBlocksSizeUser for $backend<'_> {
            type ParBlocksSize = NativeBatchSize;
        }

        impl BlockCipherEncBackend for $backend<'_> {
            #[inline(always)]
            fn encrypt_block(&self, block: InOut<'_, '_, Block>) {
                encrypt_single!($module, self.rk, block)
            }

            #[inline(always)]
            fn encrypt_par_blocks(&self, blocks: InOut<'_, '_, ParBlocks<Self>>) {
                encrypt_parallel!($module, self.rk_native, blocks);
            }
        }

        impl BlockCipherDecBackend for $backend<'_> {
            #[inline(always)]
            fn decrypt_block(&self, mut block: InOut<'_, '_, Block>) {
                let mut blocks = BatchBlocks::<MinWord>::default();
                blocks[0] = block.clone_in();
                let res = fixslice::$module::decrypt(&self.rk, &blocks);
                *block.get_out() = res[0];
            }

            #[inline(always)]
            fn decrypt_par_blocks(&self, mut blocks: InOut<'_, '_, ParBlocks<Self>>) {
                let res = fixslice::$module::decrypt(self.rk_native, blocks.get_in());
                *blocks.get_out() = res;
            }
        }
    };
}

impl_backend!(
    name = Aes128,
    backend = Aes128Backend,
    key_size = 16,
    round_keys = 88,
    module = aes128,
    doc = "AES-128",
);
impl_backend!(
    name = Aes192,
    backend = Aes192Backend,
    key_size = 24,
    round_keys = 104,
    module = aes192,
    doc = "AES-192",
);
impl_backend!(
    name = Aes256,
    backend = Aes256Backend,
    key_size = 32,
    round_keys = 120,
    module = aes256,
    doc = "AES-256",
);

impl Aes256 {
    pub(crate) fn encrypt_zero_block(&self, output: &mut Block) {
        fixslice::aes256::encrypt_zero_block(&self.rk, output);
    }

    pub(crate) fn unkeyed() -> Self {
        Self {
            rk: [MinWord::default(); 120],
        }
    }

    pub(crate) fn reset_key(&mut self, key: &[u8; 32]) {
        fixslice::aes256::key_schedule_into(key, &mut self.rk);
    }
}
