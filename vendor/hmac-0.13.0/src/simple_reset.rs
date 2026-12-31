use crate::utils::{IPAD, OPAD, Scratch, fill_key_block, scratch};
use core::fmt;
use digest::{
    Digest, FixedOutput, KeyInit, MacMarker, Output, OutputSizeUser, Update,
    common::{Block, BlockSizeUser, InvalidLength, Key, KeySizeUser},
};
use digest::{FixedOutputReset, Reset};

/// Simplified HMAC instance with reset support able to operate
/// over hash functions which do not expose block-level API and
/// hash functions which process blocks lazily (e.g. BLAKE2).
#[derive(Clone)]
pub struct SimpleHmacReset<D: Digest + BlockSizeUser> {
    digest: D,
    opad_key: Scratch<Block<D>>,
    ipad_key: Scratch<Block<D>>,
}

impl<D: Digest + BlockSizeUser> KeySizeUser for SimpleHmacReset<D> {
    type KeySize = D::BlockSize;
}

impl<D: Digest + BlockSizeUser> MacMarker for SimpleHmacReset<D> {}

impl<D: Digest + BlockSizeUser> KeyInit for SimpleHmacReset<D> {
    fn new(key: &Key<Self>) -> Self {
        Self::new_from_slice(key.as_slice()).expect("HMAC accepts keys of any length")
    }

    #[inline]
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        let mut der_key = scratch(Block::<D>::default());
        fill_key_block::<D>(key, &mut der_key);

        let mut ipad_key = der_key.clone();
        ipad_key.iter_mut().for_each(|b: &mut u8| *b ^= IPAD);

        let mut digest = D::new();
        digest.update(ipad_key.as_slice());

        let mut opad_key = der_key;
        opad_key.iter_mut().for_each(|b: &mut u8| *b ^= OPAD);

        Ok(Self {
            digest,
            opad_key,
            ipad_key,
        })
    }
}

impl<D: Digest + BlockSizeUser> Update for SimpleHmacReset<D> {
    #[inline(always)]
    fn update(&mut self, data: &[u8]) {
        self.digest.update(data);
    }
}

impl<D: Digest + BlockSizeUser> OutputSizeUser for SimpleHmacReset<D> {
    type OutputSize = D::OutputSize;
}

impl<D: Digest + BlockSizeUser> FixedOutput for SimpleHmacReset<D> {
    fn finalize_into(self, out: &mut Output<Self>) {
        let mut h = D::new();
        h.update(self.opad_key.as_slice());
        let mut hash = scratch(Output::<D>::default());
        self.digest.finalize_into(&mut hash);
        h.update(hash.as_slice());
        h.finalize_into(out);
    }
}

impl<D: Digest + BlockSizeUser + fmt::Debug> fmt::Debug for SimpleHmacReset<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SimpleResetHmac")
    }
}

impl<D: Digest + BlockSizeUser + Reset> Reset for SimpleHmacReset<D> {
    fn reset(&mut self) {
        Reset::reset(&mut self.digest);
        self.digest.update(self.ipad_key.as_slice());
    }
}

impl<D: Digest + BlockSizeUser + FixedOutputReset> FixedOutputReset for SimpleHmacReset<D> {
    fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
        let mut h = D::new();
        Update::update(&mut h, self.opad_key.as_slice());
        let mut hash = scratch(Output::<D>::default());
        FixedOutputReset::finalize_into_reset(&mut self.digest, &mut hash);
        Update::update(&mut h, hash.as_slice());
        Update::update(&mut self.digest, self.ipad_key.as_slice());
        Digest::finalize_into(h, out);
    }
}
