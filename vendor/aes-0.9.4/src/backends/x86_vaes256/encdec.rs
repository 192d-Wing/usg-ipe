use super::RoundKeys;
use crate::Block;
use cipher::{Array, array::ArraySize, consts::U2, inout::InOut, typenum::Quot};
use core::ops::Div;

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

type BatchBlocks<ParBlocks> = Array<__m256i, Quot<ParBlocks, U2>>;

#[inline]
#[target_feature(enable = "vaes")]
pub(super) fn batch_encrypt<const RK: usize, ParBlocks>(
    keys: &RoundKeys<RK>,
    mut blocks: InOut<'_, '_, Array<Block, ParBlocks>>,
) where
    ParBlocks: ArraySize + Div<U2>,
    Quot<ParBlocks, U2>: ArraySize,
{
    const {
        assert!(matches!(RK, 11 | 13 | 15));
        assert!(ParBlocks::USIZE % 2 == 0);
    }

    let mut blocks2 = batch_load(blocks.get_in());

    for block2 in &mut blocks2 {
        *block2 = _mm256_xor_si256(*block2, _mm256_broadcastsi128_si256(keys[0]));
    }
    // Broadcast directly from the original schedule, one round at a time.
    for key in &keys[1..RK - 1] {
        let key = _mm256_broadcastsi128_si256(*key);
        for block2 in &mut blocks2 {
            *block2 = _mm256_aesenc_epi128(*block2, key);
        }
    }
    let output: *mut __m256i = blocks.get_out().as_mut_ptr().cast();
    let key = _mm256_broadcastsi128_si256(keys[RK - 1]);
    for (idx, block) in blocks2.iter().enumerate() {
        let result = _mm256_aesenclast_epi128(*block, key);
        // SAFETY: each vector covers exactly 2 output blocks. Write
        // directly to avoid a second batch containing the results.
        unsafe { _mm256_storeu_si256(output.add(idx), result) };
    }
}

#[inline]
#[target_feature(enable = "vaes")]
pub(super) fn batch_decrypt<const RK: usize, ParBlocks>(
    keys: &RoundKeys<RK>,
    mut blocks: InOut<'_, '_, Array<Block, ParBlocks>>,
) where
    ParBlocks: ArraySize + Div<U2>,
    Quot<ParBlocks, U2>: ArraySize,
{
    const {
        assert!(matches!(RK, 11 | 13 | 15));
        assert!(ParBlocks::USIZE % 2 == 0);
    }

    let mut blocks2 = batch_load(blocks.get_in());

    for block2 in &mut blocks2 {
        *block2 = _mm256_xor_si256(*block2, _mm256_broadcastsi128_si256(keys[0]));
    }
    // Broadcast directly from the original schedule, one round at a time.
    for key in &keys[1..RK - 1] {
        let key = _mm256_broadcastsi128_si256(*key);
        for block2 in &mut blocks2 {
            *block2 = _mm256_aesdec_epi128(*block2, key);
        }
    }
    let output: *mut __m256i = blocks.get_out().as_mut_ptr().cast();
    let key = _mm256_broadcastsi128_si256(keys[RK - 1]);
    for (idx, block) in blocks2.iter().enumerate() {
        let result = _mm256_aesdeclast_epi128(*block, key);
        // SAFETY: each vector covers exactly 2 output blocks. Write
        // directly to avoid a second batch containing the results.
        unsafe { _mm256_storeu_si256(output.add(idx), result) };
    }
}

#[inline]
#[target_feature(enable = "avx")]
fn batch_load<ParBlocks>(blocks: &Array<Block, ParBlocks>) -> BatchBlocks<ParBlocks>
where
    ParBlocks: ArraySize + Div<U2>,
    Quot<ParBlocks, U2>: ArraySize,
{
    const { assert!(ParBlocks::USIZE % 2 == 0) }

    let in_ptr: *const __m256i = blocks.as_ptr().cast();
    // SAFETY: we use unaligned load instruction
    Array::from_fn(|i| unsafe { _mm256_loadu_si256(in_ptr.add(i)) })
}
