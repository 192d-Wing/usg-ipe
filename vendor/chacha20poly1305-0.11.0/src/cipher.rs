//! Core AEAD cipher implementation for (X)ChaCha20Poly1305.

use ::cipher::{StreamCipher, StreamCipherSeek};
use aead::Error;
use aead::{array::Array, inout::InOutBuf};
use poly1305::{Poly1305, universal_hash::UniversalHash};

use subtle::ConstantTimeEq;

use super::Tag;

/// Size of a ChaCha20 block in bytes
const BLOCK_SIZE: usize = 64;

/// Maximum number of blocks that can be encrypted with ChaCha20 before the
/// counter overflows.
const MAX_BLOCKS: usize = u32::MAX as usize;

/// ChaCha20Poly1305 instantiated with a particular nonce
pub(crate) struct Cipher<'a, 'b, C, M = Poly1305> {
    pub(crate) cipher: &'a mut C,
    pub(crate) mac: &'b mut M,
}

impl<C> Cipher<'_, '_, C>
where
    C: StreamCipher + StreamCipherSeek,
{
    /// Instantiate the underlying cipher with a particular nonce
    pub(crate) fn with_nonce<R>(
        cipher: &mut C,
        run: impl FnOnce(&mut Cipher<'_, '_, C>) -> R,
    ) -> R {
        Poly1305::with_generated_key(
            |key| {
                cipher.apply_keystream(key);
                cipher.seek(BLOCK_SIZE as u64);
                cipher
            },
            |mac, cipher| {
                let mut context = Cipher { cipher, mac };
                run(&mut context)
            },
        )
    }
}

pub(crate) trait ApplyPacket {
    fn apply_packet(&mut self, buffer: InOutBuf<'_, '_, u8>) -> Result<(), Error>;
}

impl<C: StreamCipher> ApplyPacket for C {
    fn apply_packet(&mut self, buffer: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        self.apply_keystream_inout(buffer);
        Ok(())
    }
}

pub(crate) trait PacketMac: UniversalHash<BlockSize = ::cipher::consts::U16> {
    fn finalize_into(&mut self, tag: &mut Tag);
}

impl PacketMac for Poly1305 {
    fn finalize_into(&mut self, tag: &mut Tag) {
        *tag = self.finalize_in_place();
    }
}

#[cfg(feature = "zeroize")]
impl PacketMac for poly1305::PacketPoly1305 {
    fn finalize_into(&mut self, tag: &mut Tag) {
        poly1305::PacketPoly1305::finalize_into(self, tag);
    }
}

impl<C: ApplyPacket, M: PacketMac> Cipher<'_, '_, C, M> {
    /// Encrypt the given message in-place, returning the authentication tag
    pub(crate) fn encrypt_inout_detached(
        &mut self,
        associated_data: &[u8],
        mut buffer: InOutBuf<'_, '_, u8>,
        checkpoint: impl FnOnce(&M),
    ) -> Result<Tag, Error> {
        if buffer.len() / BLOCK_SIZE >= MAX_BLOCKS {
            return Err(Error);
        }

        self.mac.update_padded(associated_data);

        // TODO(tarcieri): interleave encryption with Poly1305
        // See: <https://github.com/RustCrypto/AEADs/issues/74>
        self.cipher.apply_packet(buffer.reborrow())?;
        self.mac.update_padded(buffer.get_out());

        self.authenticate_lengths(associated_data, buffer.get_out())?;
        checkpoint(self.mac);
        let mut tag = Tag::default();
        self.mac.finalize_into(&mut tag);
        Ok(tag)
    }

    /// Decrypt the given message, first authenticating ciphertext integrity
    /// and returning an error if it's been tampered with.
    pub(crate) fn decrypt_inout_detached(
        &mut self,
        associated_data: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag,
        checkpoint: impl FnOnce(&M),
    ) -> Result<(), Error> {
        if buffer.len() / BLOCK_SIZE >= MAX_BLOCKS {
            return Err(Error);
        }

        self.mac.update_padded(associated_data);
        self.mac.update_padded(buffer.get_in());
        self.authenticate_lengths(associated_data, buffer.get_in())?;

        checkpoint(self.mac);
        let authentic = {
            #[cfg(feature = "zeroize")]
            let mut expected = zeroize::Zeroizing::new(Tag::default());
            #[cfg(not(feature = "zeroize"))]
            let mut expected = Tag::default();
            self.mac.finalize_into(&mut expected);
            bool::from(expected.as_slice().ct_eq(tag.as_slice()))
        };
        if authentic {
            // TODO(tarcieri): interleave decryption with Poly1305
            // See: <https://github.com/RustCrypto/AEADs/issues/74>
            self.cipher.apply_packet(buffer)
        } else {
            Err(Error)
        }
    }

    /// Authenticate the lengths of the associated data and message
    fn authenticate_lengths(&mut self, associated_data: &[u8], buffer: &[u8]) -> Result<(), Error> {
        let associated_data_len: u64 = associated_data.len().try_into().map_err(|_| Error)?;
        let buffer_len: u64 = buffer.len().try_into().map_err(|_| Error)?;

        let mut block = Array::default();
        block[..8].copy_from_slice(&associated_data_len.to_le_bytes());
        block[8..].copy_from_slice(&buffer_len.to_le_bytes());
        self.mac.update(&[block]);

        Ok(())
    }
}
