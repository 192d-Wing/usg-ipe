use digest::{
    Digest, Output,
    block_api::{
        Block, BlockSizeUser, Buffer, EagerHash, FixedOutputCore, OutputSizeUser, UpdateCore,
    },
};

pub(crate) const IPAD: u8 = 0x36;
pub(crate) const OPAD: u8 = 0x5C;

#[cfg(feature = "zeroize")]
pub(crate) use digest::zeroize::Zeroizing as Scratch;
#[cfg(not(feature = "zeroize"))]
pub(crate) type Scratch<T> = T;

#[cfg(feature = "zeroize")]
pub(crate) fn scratch<T: digest::zeroize::Zeroize>(value: T) -> Scratch<T> {
    Scratch::new(value)
}

#[cfg(not(feature = "zeroize"))]
pub(crate) fn scratch<T>(value: T) -> T {
    value
}

pub(crate) fn fill_key_block<D: Digest + BlockSizeUser>(key: &[u8], der_key: &mut Block<D>) {
    fill_key_block_with::<D>(key, der_key, |key, hash| {
        let mut digest = D::new();
        digest.update(key);
        digest.finalize_into(hash);
    });
}

pub(crate) fn fill_key_block_with<D: Digest + BlockSizeUser>(
    key: &[u8],
    der_key: &mut Block<D>,
    hash_key: impl FnOnce(&[u8], &mut Output<D>),
) {
    // The key that HMAC processes must be the same as the block size of the
    // underlying hash function. If the provided key is smaller than that,
    // we just pad it with zeros. If its larger, we hash it and then pad it
    // with zeros.
    if key.len() <= der_key.len() {
        digest::block_api::secret_bytes::copy(&mut der_key[..key.len()], key);
    } else {
        let mut hash = scratch(Output::<D>::default());
        hash_key(key, &mut hash);
        // All commonly used hash functions have block size bigger
        // than output hash size, but to be extra rigorous we
        // handle the potential uncommon cases as well.
        // The condition is calculated at compile time, so this
        // branch gets removed from the final binary.
        if hash.len() <= der_key.len() {
            digest::block_api::secret_bytes::copy(&mut der_key[..hash.len()], &hash);
        } else {
            let n = der_key.len();
            digest::block_api::secret_bytes::copy(der_key, &hash[..n]);
        }
    }
}

/// Keep the digest state and buffer in their original frame through finalization.
#[inline(never)]
pub(crate) fn hash_key_in_place<D: EagerHash>(key: &[u8], output: &mut Output<D>)
where
    D::Core: OutputSizeUser<OutputSize = D::OutputSize>,
{
    let mut core = D::Core::default();
    let mut buffer = Buffer::<D::Core>::default();
    buffer.digest_blocks(key, |blocks| core.update_blocks(blocks));
    core.finalize_fixed_core(&mut buffer, output);
}
