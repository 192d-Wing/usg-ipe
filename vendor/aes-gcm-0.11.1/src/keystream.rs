use aead::inout::InOutBuf;
use cipher::{
    BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, ParBlocks,
    consts::U16, typenum::Unsigned,
};
use digest::block_api::secret_bytes;
use zeroize::Zeroizing;

use super::Block;

pub(super) fn apply(
    cipher: &impl BlockCipherEncrypt<BlockSize = U16>,
    counter: &mut Block,
    buffer: InOutBuf<'_, '_, u8>,
) -> Result<(), aead::Error> {
    // Include the partial block in the SP 800-38D payload limit.
    if buffer.len().div_ceil(U16::USIZE) as u64 > u64::from(u32::MAX) - 1 {
        return Err(aead::Error);
    }
    cipher.encrypt_with_backend(Apply { buffer, counter });
    Ok(())
}

struct Apply<'in_, 'out, 'counter> {
    buffer: InOutBuf<'in_, 'out, u8>,
    counter: &'counter mut Block,
}

// Increment before making the payload block. The original block is J0 and
// was already used for the tag mask. Only the last four bytes are incremented.
#[inline(never)]
fn next_block(counter: &mut Block, output: &mut Block) {
    let tail = counter.last_chunk_mut::<4>().expect("16-byte counter");
    let next = u32::from_be_bytes(*tail).wrapping_add(1);
    *tail = next.to_be_bytes();
    secret_bytes::copy(output, counter);
}

impl BlockSizeUser for Apply<'_, '_, '_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for Apply<'_, '_, '_> {
    #[inline(never)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        #[cfg(feature = "aes")]
        let _registers = aes::ExitRegisters::new();
        let (blocks, mut partial) = self.buffer.into_chunks::<U16>();
        let (batches, remaining) = blocks.into_chunks::<B::ParBlocksSize>();

        if !batches.is_empty() {
            let mut scratch = Zeroizing::new(ParBlocks::<B>::default());
            for batch in batches {
                for block in scratch.iter_mut() {
                    next_block(self.counter, block);
                }
                backend.encrypt_par_blocks_inplace(&mut scratch);
                // The array XOR helper materializes packet-sized input and
                // output copies. XOR through borrowed byte buffers instead.
                for (block, keystream) in batch.into_buf().into_iter().zip(scratch.iter()) {
                    block.into_buf().xor_in2out(keystream);
                }
            }
        }

        let mut scratch = Zeroizing::new(Block::default());
        for block in remaining {
            next_block(self.counter, &mut scratch);
            backend.encrypt_block_inplace(&mut scratch);
            block.into_buf().xor_in2out(&scratch[..]);
        }
        if !partial.is_empty() {
            next_block(self.counter, &mut scratch);
            backend.encrypt_block_inplace(&mut scratch);
            partial.xor_in2out(&scratch[..partial.len()]);
        }
    }
}
