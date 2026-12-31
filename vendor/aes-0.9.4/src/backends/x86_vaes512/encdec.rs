use super::RoundKeys;
use crate::Block;
use cipher::{Array, array::ArraySize, consts::U4, inout::InOut, typenum::Quot};
use core::ops::Div;

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

type BatchBlocks<ParBlocks> = Array<__m512i, Quot<ParBlocks, U4>>;

#[inline]
#[target_feature(enable = "avx512f,vaes")]
pub(super) fn batch_encrypt<const RK: usize, ParBlocks>(
    keys: &RoundKeys<RK>,
    mut blocks: InOut<'_, '_, Array<Block, ParBlocks>>,
) where
    ParBlocks: ArraySize + Div<U4>,
    Quot<ParBlocks, U4>: ArraySize,
{
    const {
        assert!(matches!(RK, 11 | 13 | 15));
        assert!(ParBlocks::USIZE % 4 == 0);
    }

    let mut blocks4 = load(blocks.get_in());

    for block4 in &mut blocks4 {
        *block4 = _mm512_xor_si512(*block4, _mm512_broadcast_i32x4(keys[0]));
    }
    // Broadcast directly from the original schedule, one round at a time.
    for key in &keys[1..RK - 1] {
        let key = _mm512_broadcast_i32x4(*key);
        for block4 in &mut blocks4 {
            *block4 = _mm512_aesenc_epi128(*block4, key);
        }
    }
    let output: *mut __m512i = blocks.get_out().as_mut_ptr().cast();
    let key = _mm512_broadcast_i32x4(keys[RK - 1]);
    for (idx, block) in blocks4.iter().enumerate() {
        let result = _mm512_aesenclast_epi128(*block, key);
        // SAFETY: each vector covers exactly 4 output blocks. Write
        // directly to avoid a second batch containing the results.
        unsafe { _mm512_storeu_si512(output.add(idx), result) };
    }
}

#[inline]
#[target_feature(enable = "avx512f,vaes")]
pub(super) fn batch_decrypt<const RK: usize, ParBlocks>(
    keys: &RoundKeys<RK>,
    mut blocks: InOut<'_, '_, Array<Block, ParBlocks>>,
) where
    ParBlocks: ArraySize + Div<U4>,
    Quot<ParBlocks, U4>: ArraySize,
{
    const {
        assert!(matches!(RK, 11 | 13 | 15));
        assert!(ParBlocks::USIZE % 4 == 0);
    }

    let mut blocks4 = load(blocks.get_in());

    for block4 in &mut blocks4 {
        *block4 = _mm512_xor_si512(*block4, _mm512_broadcast_i32x4(keys[0]));
    }
    // Broadcast directly from the original schedule, one round at a time.
    for key in &keys[1..RK - 1] {
        let key = _mm512_broadcast_i32x4(*key);
        for block4 in &mut blocks4 {
            *block4 = _mm512_aesdec_epi128(*block4, key);
        }
    }
    let output: *mut __m512i = blocks.get_out().as_mut_ptr().cast();
    let key = _mm512_broadcast_i32x4(keys[RK - 1]);
    for (idx, block) in blocks4.iter().enumerate() {
        let result = _mm512_aesdeclast_epi128(*block, key);
        // SAFETY: each vector covers exactly 4 output blocks. Write
        // directly to avoid a second batch containing the results.
        unsafe { _mm512_storeu_si512(output.add(idx), result) };
    }
}

#[inline]
#[target_feature(enable = "avx512f")]
fn load<ParBlocks>(blocks: &Array<Block, ParBlocks>) -> BatchBlocks<ParBlocks>
where
    ParBlocks: ArraySize + Div<U4>,
    Quot<ParBlocks, U4>: ArraySize,
{
    const { assert!(ParBlocks::USIZE % 4 == 0) }

    let src_ptr: *const __m512i = blocks.as_ptr().cast();
    // SAFETY: we use unaligned load instruction
    Array::from_fn(|i| unsafe { _mm512_loadu_si512(src_ptr.add(i)) })
}
