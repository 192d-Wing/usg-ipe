//! Packet-scoped keystream for RFC 8439 ChaCha20-Poly1305.

use crate::{
    Key, Nonce, Tag,
    cipher::{ApplyPacket, Cipher},
};
use aead::{AeadCore, AeadInOut, Error, TagPosition, inout::InOutBuf};
use chacha20::{ChaChaCore, R20, variants::Ietf};
use cipher::{
    Block, StreamCipherCore,
    consts::{U12, U16, U64},
};
use poly1305::PacketPoly1305;
use zeroize::Zeroizing;

type Core = ChaChaCore<R20, Ietf>;

/// Run an operation while borrowing the original ChaCha20 key.
#[doc(hidden)]
pub fn with_packet_key<R>(key: &Key, run: impl FnOnce(&PacketKey<'_>) -> R) -> R {
    run(&PacketKey(key))
}

/// A borrowed ChaCha20-Poly1305 key for packet operations.
#[doc(hidden)]
pub struct PacketKey<'a>(&'a Key);

impl core::fmt::Debug for PacketKey<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PacketKey").finish_non_exhaustive()
    }
}

impl PacketKey<'_> {
    /// Seal and optionally observe the live nonce-specific owners.
    #[doc(hidden)]
    pub fn encrypt_with_checkpoint(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        checkpoint: Option<&mut dyn FnMut(usize, usize, usize, usize)>,
    ) -> Result<Tag, Error> {
        self.with_nonce(nonce, |cipher| {
            let stream = core::ptr::from_ref(&*cipher.cipher.0).addr();
            cipher.encrypt_inout_detached(aad, buffer, |mac| {
                if let Some(checkpoint) = checkpoint {
                    checkpoint(core::ptr::from_ref(mac).addr(), size_of::<PacketPoly1305>(), stream, size_of::<Core>());
                }
            })
        })
    }

    /// Open and optionally observe the live nonce-specific owners.
    #[doc(hidden)]
    pub fn decrypt_with_checkpoint(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag,
        checkpoint: Option<&mut dyn FnMut(usize, usize, usize, usize)>,
    ) -> Result<(), Error> {
        self.with_nonce(nonce, |cipher| {
            let stream = core::ptr::from_ref(&*cipher.cipher.0).addr();
            cipher.decrypt_inout_detached(aad, buffer, tag, |mac| {
                if let Some(checkpoint) = checkpoint {
                    checkpoint(core::ptr::from_ref(mac).addr(), size_of::<PacketPoly1305>(), stream, size_of::<Core>());
                }
            })
        })
    }

    #[inline(never)]
    fn with_nonce<R>(
        &self,
        nonce: &Nonce,
        run: impl FnOnce(&mut Cipher<'_, '_, PacketStream<'_>, PacketPoly1305>) -> R,
    ) -> R {
        Core::with_packet_core(self.0, nonce, |core| {
            let mut stream = PacketStream(core);
            PacketPoly1305::with_generated_key(
                |key| {
                    let mut scratch = Zeroizing::new(Block::<Core>::default());
                    write_block(stream.0, &mut scratch);
                    key.copy_from_slice(&scratch[..32]);
                    &mut stream
                },
                |mac, cipher| run(&mut Cipher { cipher, mac }),
            )
        })
    }
}

impl AeadCore for PacketKey<'_> {
    type NonceSize = U12;
    type TagSize = U16;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl AeadInOut for PacketKey<'_> {
    fn encrypt_inout_detached(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
    ) -> Result<Tag, Error> {
        self.encrypt_with_checkpoint(nonce, aad, buffer, None)
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buffer: InOutBuf<'_, '_, u8>,
        tag: &Tag,
    ) -> Result<(), Error> {
        self.decrypt_with_checkpoint(nonce, aad, buffer, tag, None)
    }
}

struct PacketStream<'a>(&'a mut Core);

impl ApplyPacket for PacketStream<'_> {
    #[inline(never)]
    fn apply_packet(&mut self, buffer: InOutBuf<'_, '_, u8>) -> Result<(), Error> {
        if self
            .0
            .remaining_blocks()
            .is_some_and(|remaining| buffer.len().div_ceil(64) > remaining)
        {
            return Err(Error);
        }

        let mut scratch = Zeroizing::new(Block::<Core>::default());
        let (blocks, mut tail) = buffer.into_chunks::<U64>();
        for block in blocks {
            write_block(self.0, &mut scratch);
            block.into_buf().xor_in2out(&scratch[..]);
        }
        if !tail.is_empty() {
            write_block(self.0, &mut scratch);
            tail.xor_in2out(&scratch[..tail.len()]);
        }
        Ok(())
    }
}

#[inline(never)]
fn write_block(core: &mut Core, out: &mut Block<Core>) {
    core.write_keystream_block(out);
}
