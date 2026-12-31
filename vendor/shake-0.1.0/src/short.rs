//! Single-block SHAKE256 absorption with borrowed secret byte transfers.

use super::{Keccak, State1600};
use digest::{block_api::secret_bytes, zeroize::Zeroizing};

const RATE: usize = 136;

/// Borrowed SHAKE256 reader for input shorter than one rate block.
pub struct ShortShake256 {
    state: Zeroizing<State1600>,
    position: Zeroizing<usize>,
    keccak: Keccak,
}

impl core::fmt::Debug for ShortShake256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShortShake256").finish_non_exhaustive()
    }
}

/// Read SHAKE256 output in a callback while its state stays in one owner.
///
/// # Panics
/// Panics if the input does not fit in one padded rate block.
#[inline(never)]
pub fn with_short_shake256<R>(input: &[u8], read: impl FnOnce(&mut ShortShake256) -> R) -> R {
    assert!(input.len() < RATE);
    let mut reader = ShortShake256 {
        state: Zeroizing::new(State1600::default()),
        position: Zeroizing::new(RATE),
        keccak: Keccak::new(),
    };
    secret_bytes::copy_to_le_words(&mut reader.state[..], 0, input);
    if input.len() == RATE - 1 {
        secret_bytes::copy_to_le_words(&mut reader.state[..], input.len(), &[0x9f]);
    } else {
        secret_bytes::copy_to_le_words(&mut reader.state[..], input.len(), &[0x1f]);
        secret_bytes::copy_to_le_words(&mut reader.state[..], RATE - 1, &[0x80]);
    }
    read(&mut reader)
}

impl ShortShake256 {
    /// Squeeze bytes directly into the borrowed output.
    #[inline(never)]
    pub fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if *self.position == RATE {
                self.keccak.with_f1600(|permute| permute(&mut self.state));
                *self.position = 0;
            }
            let count = out.len().min(RATE - *self.position);
            let (head, tail) = out.split_at_mut(count);
            secret_bytes::copy_from_le_words(head, &self.state[..], *self.position);
            *self.position += count;
            out = tail;
        }
    }
}
