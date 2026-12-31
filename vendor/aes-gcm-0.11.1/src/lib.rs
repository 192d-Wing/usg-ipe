#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]

//! # Usage
//!
//! Simple usage (allocating, no associated data):
//!
#![cfg_attr(feature = "getrandom", doc = "```")]
#![cfg_attr(not(feature = "getrandom"), doc = "```ignore")]
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! // NOTE: requires the `getrandom` feature is enabled
//!
//! use aes_gcm::{
//!     aead::{Aead, AeadCore, Generate, Key, KeyInit},
//!     Aes256Gcm, Nonce, // Or `Aes128Gcm`
//! };
//!
//! let key = Key::<Aes256Gcm>::generate();
//! let cipher = Aes256Gcm::new(&key);
//!
//! let nonce = Nonce::generate(); // MUST be unique per message
//! let ciphertext = cipher.encrypt(&nonce, b"plaintext message".as_ref())?;
//!
//! let plaintext = cipher.decrypt(&nonce, ciphertext.as_ref())?;
//! assert_eq!(&plaintext, b"plaintext message");
//! # Ok(())
//! # }
//! ```
//!
//! ## In-place Usage (eliminates `alloc` requirement)
//!
//! This crate has an optional `alloc` feature which can be disabled in e.g.
//! microcontroller environments that don't have a heap.
//!
//! The [`AeadInOut::encrypt_in_place`] and [`AeadInOut::decrypt_in_place`]
//! methods accept any type that impls the [`aead::Buffer`] trait which
//! contains the plaintext for encryption or ciphertext for decryption.
//!
//! Enabling the `arrayvec` feature of this crate will provide an impl of
//! [`aead::Buffer`] for `arrayvec::ArrayVec` (re-exported from the [`aead`] crate as
//! [`aead::arrayvec::ArrayVec`]), and enabling the `bytes` feature of this crate will
//! provide an impl of [`aead::Buffer`] for `bytes::BytesMut` (re-exported from the
//! [`aead`] crate as [`aead::bytes::BytesMut`]).
//!
//! It can then be passed as the `buffer` parameter to the in-place encrypt
//! and decrypt methods:
//!
#![cfg_attr(all(feature = "getrandom", feature = "arrayvec"), doc = "```")]
#![cfg_attr(
    not(all(feature = "getrandom", feature = "arrayvec")),
    doc = "```ignore"
)]
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! // NOTE: requires the `arrayvec` and `getrandom` features are enabled
//!
//! use aes_gcm::{
//!     aead::{AeadCore, AeadInOut, Generate, Key, KeyInit, arrayvec::ArrayVec},
//!     Aes256Gcm, Nonce, // Or `Aes128Gcm`
//! };
//!
//! let key = Key::<Aes256Gcm>::generate();
//! let cipher = Aes256Gcm::new(&key);
//!
//! let nonce = Nonce::generate(); // MUST be unique per message
//! let mut buffer: ArrayVec<u8, 128> = ArrayVec::new(); // Note: buffer needs 16-bytes overhead for auth tag
//! buffer.try_extend_from_slice(b"plaintext message").unwrap();
//!
//! // Encrypt `buffer` in-place, replacing the plaintext contents with ciphertext
//! cipher.encrypt_in_place(&nonce, b"", &mut buffer)?;
//!
//! // `buffer` now contains the message ciphertext
//! assert_ne!(buffer.as_ref(), b"plaintext message");
//!
//! // Decrypt `buffer` in-place, replacing its ciphertext context with the original plaintext
//! cipher.decrypt_in_place(&nonce, b"", &mut buffer)?;
//! assert_eq!(buffer.as_ref(), b"plaintext message");
//! # Ok(())
//! # }

pub use aead::{self, AeadCore, AeadInOut, Error, Key, KeyInit, KeySizeUser};

#[cfg(feature = "aes")]
pub use aes;

use aead::{TagPosition, inout::InOutBuf};

use cipher::{
    BlockCipherEncrypt, BlockSizeUser,
    array::{Array, ArraySize},
    consts::U16,
};
#[cfg(not(feature = "zeroize"))]
use cipher::{InnerIvInit, StreamCipherCore};
use core::{fmt, marker::PhantomData};
use ghash::{GHash, universal_hash::UniversalHash};

#[cfg(feature = "zeroize")]
use zeroize::Zeroizing;

#[cfg(feature = "zeroize")]
mod keystream;

#[cfg(feature = "aes")]
use aes::{Aes128, Aes256, cipher::consts::U12};

/// Maximum length of associated data in bytes.
pub const A_MAX: u64 = (1 << 61) - 1;

/// Maximum length of plaintext in bytes.
pub const P_MAX: u64 = (1 << 36) - 32;

/// AES-GCM nonces.
pub type Nonce<NonceSize> = Array<u8, NonceSize>;

/// AES-GCM tags.
pub type Tag<TagSize = U16> = Array<u8, TagSize>;

/// Trait implemented for valid tag sizes, i.e.
/// [`U12`][consts::U12], [`U13`][consts::U13], [`U14`][consts::U14],
/// [`U15`][consts::U15] and [`U16`][consts::U16].
/// When the crate feature `hazmat` is enabled, [`U4`][consts::U4] and
/// [`U8`][consts::U8] are also supported.
pub trait TagSize: private::SealedTagSize {}

impl<T: private::SealedTagSize> TagSize for T {}

mod private {
    use cipher::{array::ArraySize, consts, typenum::Unsigned};

    // Sealed traits stop other crates from implementing any traits that use it.
    pub trait SealedTagSize: ArraySize + Unsigned {}

    #[cfg(feature = "hazmat")]
    impl SealedTagSize for consts::U4 {}
    #[cfg(feature = "hazmat")]
    impl SealedTagSize for consts::U8 {}

    impl SealedTagSize for consts::U12 {}
    impl SealedTagSize for consts::U13 {}
    impl SealedTagSize for consts::U14 {}
    impl SealedTagSize for consts::U15 {}
    impl SealedTagSize for consts::U16 {}
}

/// AES-GCM with a 128-bit key and 96-bit nonce.
#[cfg(feature = "aes")]
#[cfg_attr(docsrs, doc(cfg(feature = "aes")))]
pub type Aes128Gcm = AesGcm<Aes128, U12>;

/// AES-GCM with a 256-bit key and 96-bit nonce.
#[cfg(feature = "aes")]
#[cfg_attr(docsrs, doc(cfg(feature = "aes")))]
pub type Aes256Gcm = AesGcm<Aes256, U12>;

/// AES-256-GCM with an encryption-only schedule created in a scoped owner.
#[cfg(feature = "aes")]
pub type ScopedAes256Gcm<'a> = AesGcm<&'a aes::Aes256Enc, U12>;

#[cfg(feature = "aes")]
impl ScopedAes256Gcm<'_> {
    /// Whether GHASH dispatches to its hardware backend on this host.
    #[doc(hidden)]
    pub fn ghash_hardware_accelerated() -> bool {
        GHash::hardware_accelerated()
    }

    /// Initialize the AES and GHASH keys in their owning locals and borrow the cipher.
    // Keep the scoped working state out of protocol frames when software AES is selected.
    #[inline(never)]
    pub fn with_key<R>(
        key: &Key<aes::Aes256Enc>,
        use_cipher: impl FnOnce(&ScopedAes256Gcm<'_>) -> R,
    ) -> R {
        #[cfg(feature = "zeroize")]
        let _registers = aes::ExitRegisters::new();
        aes::Aes256Enc::with_key(key, |cipher| {
            let mut gcm = AesGcm {
                cipher,
                ghash: GHash::default(),
                nonce_size: PhantomData,
                tag_size: PhantomData,
            };
            set_ghash_key(|block| cipher.encrypt_zero_block(block), &mut gcm.ghash);
            use_cipher(&gcm)
        })
    }
}

/// AES block.
type Block = Array<u8, U16>;

/// Counter mode with a 32-bit big endian counter.
#[cfg(not(feature = "zeroize"))]
type Ctr32BE<Aes> = ctr::CtrCore<Aes, ctr::flavors::Ctr32BE>;

/// AES-GCM: generic over an underlying AES implementation and nonce size.
///
/// This type is generic to support substituting alternative AES implementations
/// (e.g. embedded hardware implementations)
///
/// It is NOT intended to be instantiated with any block cipher besides AES!
/// Doing so runs the risk of unintended cryptographic properties!
///
/// The `NonceSize` generic parameter can be used to instantiate AES-GCM with other
/// nonce sizes, however it's recommended to use it with `typenum::U12`,
/// the default of 96-bits.
///
/// The `TagSize` generic parameter can be used to instantiate AES-GCM with other
/// authorization tag sizes, however it's recommended to use it with `typenum::U16`,
/// the default of 128-bits.
///
/// If in doubt, use the built-in [`Aes128Gcm`] and [`Aes256Gcm`] type aliases.
///
/// # ⚠️ WARNING: Hazmat!
///
/// When using short authentication tags, namely 32-bit tags with `typenum::U4` or
/// 64-bit tags with `typenum::U8` (which require the crate feature `hazmat`), it is
/// **RECOMMENDED** that a key not be used for more than the maximum invocations of
/// authenticated decryption specified in Table 1 or Table 2 of NIST SP 800-38D,
/// respectively.
#[derive(Clone)]
pub struct AesGcm<Aes, NonceSize, TagSize = U16>
where
    TagSize: crate::TagSize,
{
    /// Encryption cipher.
    cipher: Aes,

    /// GHASH authenticator.
    ghash: GHash,

    /// Length of the nonce.
    nonce_size: PhantomData<NonceSize>,

    /// Length of the tag.
    tag_size: PhantomData<TagSize>,
}

impl<Aes, NonceSize, TagSize> KeySizeUser for AesGcm<Aes, NonceSize, TagSize>
where
    Aes: KeySizeUser,
    TagSize: crate::TagSize,
{
    type KeySize = Aes::KeySize;
}

impl<Aes, NonceSize, TagSize> KeyInit for AesGcm<Aes, NonceSize, TagSize>
where
    Aes: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + KeyInit,
    TagSize: crate::TagSize,
{
    fn new(key: &Key<Self>) -> Self {
        Aes::new(key).into()
    }
}

impl<Aes, NonceSize, TagSize> From<Aes> for AesGcm<Aes, NonceSize, TagSize>
where
    Aes: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt,
    TagSize: crate::TagSize,
{
    fn from(cipher: Aes) -> Self {
        let mut gcm = Self {
            cipher,
            ghash: GHash::default(),
            nonce_size: PhantomData,
            tag_size: PhantomData,
        };
        set_ghash_key(|block| gcm.cipher.encrypt_block(block), &mut gcm.ghash);
        gcm
    }
}

fn set_ghash_key(encrypt_zero: impl FnOnce(&mut Block), ghash: &mut GHash) {
    #[cfg(feature = "zeroize")]
    let mut ghash_key = Zeroizing::new(ghash::Key::default());
    #[cfg(not(feature = "zeroize"))]
    let mut ghash_key = ghash::Key::default();
    encrypt_zero(&mut ghash_key);
    ghash.reset_key(&ghash_key);
}

impl<Aes, NonceSize, TagSize> AeadCore for AesGcm<Aes, NonceSize, TagSize>
where
    NonceSize: ArraySize,
    TagSize: crate::TagSize,
{
    type NonceSize = NonceSize;
    type TagSize = TagSize;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl<Aes, NonceSize, TagSize> AeadInOut for AesGcm<Aes, NonceSize, TagSize>
where
    Aes: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt,
    NonceSize: ArraySize,
    TagSize: crate::TagSize,
{
    fn encrypt_inout_detached(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> Result<Tag<TagSize>, Error> {
        self.encrypt_with_checkpoint(nonce, associated_data, buffer, None)
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag<TagSize>,
    ) -> Result<(), Error> {
        self.decrypt_with_checkpoint(nonce, associated_data, buffer, tag, None)
    }
}

impl<Aes, NonceSize, TagSize> AesGcm<Aes, NonceSize, TagSize>
where
    Aes: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt,
    NonceSize: ArraySize,
    TagSize: crate::TagSize,
{
    #[cfg(feature = "zeroize")]
    #[inline(never)]
    fn init_counter(&self, nonce: &Nonce<NonceSize>, counter: &mut Block) {
        if NonceSize::to_usize() == 12 {
            digest::block_api::secret_bytes::copy(&mut counter[..12], nonce);
            counter[15] = 1;
        } else {
            let mut ghash = GHash::default();
            ghash.copy_state_from(&self.ghash);
            ghash.update_padded(nonce);
            let mut lengths = Block::default();
            lengths[8..].copy_from_slice(&((NonceSize::to_usize() as u64) * 8).to_be_bytes());
            ghash.update(&[lengths]);
            ghash.finalize_into(counter);
        }
    }

    /// Initialize counter mode.
    ///
    /// See algorithm described in Section 7.2 of NIST SP800-38D:
    /// <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf>
    ///
    /// > Define a block, J0, as follows:
    /// > If len(IV)=96, then J0 = IV || 0{31} || 1.
    /// > If len(IV) ≠ 96, then let s = 128 ⎡len(IV)/128⎤-len(IV), and
    /// >     J0=GHASH(IV||0s+64||[len(IV)]64).
    #[cfg(not(feature = "zeroize"))]
    fn init_ctr(&self, nonce: &Nonce<NonceSize>, tag_mask: &mut Block) -> Ctr32BE<&Aes> {
        let j0 = if NonceSize::to_usize() == 12 {
            let mut block = ghash::Block::default();
            block[..12].copy_from_slice(nonce);
            block[15] = 1;
            block
        } else {
            let mut ghash = self.ghash.clone();
            ghash.update_padded(nonce);

            let mut block = ghash::Block::default();
            let nonce_bits = (NonceSize::to_usize() as u64) * 8;
            block[8..].copy_from_slice(&nonce_bits.to_be_bytes());
            ghash.update(&[block]);
            ghash.finalize_ref()
        };

        let mut ctr = Ctr32BE::inner_iv_init(&self.cipher, &j0);
        ctr.write_keystream_block(tag_mask);
        ctr
    }

    /// Seal and optionally observe the live authentication owner before finalization.
    #[doc(hidden)]
    #[inline(never)]
    pub fn encrypt_with_checkpoint(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        mut buffer: InOutBuf<'_, '_, u8>,
        checkpoint: Option<&mut dyn FnMut(usize, usize, usize, usize)>,
    ) -> Result<Tag<TagSize>, Error> {
        if buffer.len() as u64 > P_MAX || associated_data.len() as u64 > A_MAX {
            return Err(Error);
        }

        #[cfg(all(feature = "zeroize", feature = "aes"))]
        let _registers = aes::ExitRegisters::new();
        #[cfg(feature = "zeroize")]
        let mut mask = Zeroizing::new(Block::default());
        #[cfg(not(feature = "zeroize"))]
        let mut mask = Block::default();
        #[cfg(feature = "zeroize")]
        let mut counter = Zeroizing::new(Block::default());
        #[cfg(feature = "zeroize")]
        {
            self.init_counter(nonce, &mut counter);
            self.cipher.encrypt_block_b2b(&counter, &mut mask);
        }
        #[cfg(not(feature = "zeroize"))]
        let ctr = self.init_ctr(nonce, &mut mask);

        // TODO(tarcieri): interleave encryption with GHASH
        // See: <https://github.com/RustCrypto/AEADs/issues/74>
        #[cfg(feature = "zeroize")]
        keystream::apply(&self.cipher, &mut counter, buffer.reborrow())?;
        #[cfg(not(feature = "zeroize"))]
        ctr.apply_keystream_partial(buffer.reborrow());

        #[cfg(feature = "zeroize")]
        let mut full_tag = Zeroizing::new(Block::default());
        #[cfg(not(feature = "zeroize"))]
        let mut full_tag = Block::default();
        self.compute_tag(&mask, associated_data, buffer.get_out(), &mut full_tag, checkpoint);
        full_tag[..TagSize::to_usize()]
            .try_into()
            .map_err(|_| Error)
    }

    /// Open and optionally observe the live authentication owner before tag comparison.
    #[doc(hidden)]
    #[inline(never)]
    pub fn decrypt_with_checkpoint(
        &self,
        nonce: &Nonce<NonceSize>,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag<TagSize>,
        checkpoint: Option<&mut dyn FnMut(usize, usize, usize, usize)>,
    ) -> Result<(), Error> {
        if buffer.len() as u64 > P_MAX || associated_data.len() as u64 > A_MAX {
            return Err(Error);
        }

        #[cfg(all(feature = "zeroize", feature = "aes"))]
        let _registers = aes::ExitRegisters::new();
        #[cfg(feature = "zeroize")]
        let mut mask = Zeroizing::new(Block::default());
        #[cfg(not(feature = "zeroize"))]
        let mut mask = Block::default();
        #[cfg(feature = "zeroize")]
        let mut counter = Zeroizing::new(Block::default());
        #[cfg(feature = "zeroize")]
        {
            self.init_counter(nonce, &mut counter);
            self.cipher.encrypt_block_b2b(&counter, &mut mask);
        }
        #[cfg(not(feature = "zeroize"))]
        let ctr = self.init_ctr(nonce, &mut mask);

        // TODO(tarcieri): interleave encryption with GHASH
        // See: <https://github.com/RustCrypto/AEADs/issues/74>
        #[cfg(feature = "zeroize")]
        let mut expected_tag = Zeroizing::new(Block::default());
        #[cfg(not(feature = "zeroize"))]
        let mut expected_tag = Block::default();
        self.compute_tag(&mask, associated_data, buffer.get_in(), &mut expected_tag, checkpoint);

        use ctutils::CtEq;
        if expected_tag[..TagSize::to_usize()].ct_eq(tag).into() {
            #[cfg(feature = "zeroize")]
            keystream::apply(&self.cipher, &mut counter, buffer)?;
            #[cfg(not(feature = "zeroize"))]
            ctr.apply_keystream_partial(buffer);
            Ok(())
        } else {
            Err(Error)
        }
    }

    /// Authenticate the given plaintext and associated data using GHASH.
    #[inline(never)]
    fn compute_tag(&self, mask: &Block, associated_data: &[u8], buffer: &[u8], tag: &mut Block,
        checkpoint: Option<&mut dyn FnMut(usize, usize, usize, usize)>,
    ) {
        let mut ghash = GHash::default();
        ghash.copy_state_from(&self.ghash);
        ghash.update_padded(associated_data);
        ghash.update_padded(buffer);

        let associated_data_bits = (associated_data.len() as u64) * 8;
        let buffer_bits = (buffer.len() as u64) * 8;

        let mut block = ghash::Block::default();
        block[..8].copy_from_slice(&associated_data_bits.to_be_bytes());
        block[8..].copy_from_slice(&buffer_bits.to_be_bytes());
        ghash.update(&[block]);

        if let Some(checkpoint) = checkpoint {
            checkpoint(core::ptr::from_ref(&ghash).addr(), size_of::<GHash>(), mask.as_ptr().addr(), mask.len());
        }
        ghash.finalize_into(tag);
        for (a, b) in tag.as_mut_slice().iter_mut().zip(mask.as_slice()) {
            *a ^= *b;
        }
    }
}

impl<Aes, NonceSize, TagSize> fmt::Debug for AesGcm<Aes, NonceSize, TagSize>
where
    TagSize: crate::TagSize,
{
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("AesGcm").finish_non_exhaustive()
    }
}

// `AesGcm` intentionally has no custom `Drop`.
// With the `zeroize` feature enabled, sensitive state is cleared by member drops
// (`cipher` via `Aes`, `ghash` via internal `Polyval`) after this marker impl.
#[cfg(feature = "zeroize")]
impl<Aes, NonceSize, TagSize> zeroize::ZeroizeOnDrop for AesGcm<Aes, NonceSize, TagSize>
where
    Aes: zeroize::ZeroizeOnDrop,
    TagSize: self::TagSize,
{
}
