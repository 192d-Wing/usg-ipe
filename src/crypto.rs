use curve25519_dalek::{MontgomeryPoint, constants::X25519_BASEPOINT};
use hmac::{
    Hmac,
    digest::{OutputSizeUser, block_api::secret_bytes, typenum::Unsigned},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, PartialEq, Eq)]
pub struct Error;
pub type Result<T> = std::result::Result<T, Error>;
type SealCheckpoint<'a> = Option<&'a mut dyn FnMut(usize, usize, usize, usize)>;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret(SecretStorage);

impl Default for Secret {
    fn default() -> Self {
        Self::empty()
    }
}

/// Drop a borrowed state slot in place on errors or unwind unless committed.
pub(crate) struct ResetOnDrop<'a, T: Default> {
    pub(crate) value: &'a mut T,
    pub(crate) committed: bool,
}
impl<'a, T: Default> ResetOnDrop<'a, T> {
    pub(crate) fn new(value: &'a mut T) -> Self {
        Self {
            value,
            committed: false,
        }
    }
}
impl<T: Default> Drop for ResetOnDrop<'_, T> {
    fn drop(&mut self) {
        if !self.committed {
            *self.value = T::default();
        }
    }
}

#[derive(Zeroize)]
enum SecretStorage {
    Inline { bytes: [u8; 128], len: usize },
    Heap(Vec<u8>),
}
impl Secret {
    /// Empty zeroizing storage for a provider output.
    pub const fn empty() -> Self {
        Self(SecretStorage::Inline {
            bytes: [0; 128],
            len: 0,
        })
    }

    pub(crate) fn inline_is_wiped(&self) -> bool {
        matches!(std::hint::black_box(&self.0), SecretStorage::Inline { bytes, len: 0 }
            if bytes.iter().fold(0, |combined, byte| combined | byte) == 0)
    }

    pub(crate) fn wipe_checked(&mut self) -> bool {
        if let SecretStorage::Heap(bytes) = &mut self.0 {
            bytes.as_mut_slice().zeroize();
            let wiped = std::hint::black_box(bytes.as_slice())
                .iter()
                .fold(0, |combined, byte| combined | byte)
                == 0;
            *self = Self::empty();
            wiped
        } else {
            self.zeroize();
            self.inline_is_wiped()
        }
    }

    /// Wipe the previous value and borrow an allocation-free output of at most 128 bytes.
    /// An unsupported length leaves the previous value unchanged.
    pub fn inline_output(&mut self, len: usize) -> Result<&mut [u8]> {
        if len > 128 {
            return Err(Error);
        }
        if matches!(self.0, SecretStorage::Heap(_)) {
            *self = Self::empty();
        }
        let SecretStorage::Inline { bytes, len: used } = &mut self.0 else {
            unreachable!();
        };
        bytes.zeroize();
        *used = len;
        Ok(&mut bytes[..len])
    }

    /// Populate a bounded key slot directly.
    #[inline(never)]
    pub(crate) fn set_inline(&mut self, src: &[u8]) -> Result<()> {
        secret_bytes::copy(self.inline_output(src.len())?, src);
        Ok(())
    }

    /// Store a by-value result using a wiping heap owner so moving the
    /// result only copies allocation metadata.
    pub(crate) fn owned_output(len: usize) -> Self {
        Self(SecretStorage::Heap(vec![0; len]))
    }

    pub(crate) fn schedule_output(&mut self, len: usize) -> Result<&mut [u8]> {
        if matches!(&self.0, SecretStorage::Heap(bytes) if bytes.len() == len) {
            let output = self.expose_mut();
            output.zeroize();
            Ok(output)
        } else {
            self.inline_output(len)
        }
    }

    /// Copy bytes into an owned secret. Use `inline_output` for bounded
    /// allocation-free storage in a caller-owned slot.
    pub fn new(bytes: &[u8]) -> Self {
        let mut secret = Self::owned_output(bytes.len());
        secret_bytes::copy(secret.expose_mut(), bytes);
        secret
    }
    pub fn expose(&self) -> &[u8] {
        match &self.0 {
            SecretStorage::Inline { bytes, len } => &bytes[..*len],
            SecretStorage::Heap(bytes) => bytes,
        }
    }
    pub(crate) fn expose_mut(&mut self) -> &mut [u8] {
        match &mut self.0 {
            SecretStorage::Inline { bytes, len } => &mut bytes[..*len],
            SecretStorage::Heap(bytes) => bytes,
        }
    }
    /// Fill an owned secret directly from system entropy.
    pub fn random(n: usize) -> Result<Self> {
        let mut secret = Self::owned_output(n);
        random_bytes(secret.expose_mut())?;
        Ok(secret)
    }
}
pub fn matches_tag(expected: &[u8], received: &[u8]) -> bool {
    !expected.is_empty() && bool::from(expected.ct_eq(received))
}
#[derive(Clone, Copy)]
pub enum Prf {
    Sha384,
    Sha512,
}
impl Prf {
    pub(crate) const fn output_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}
#[derive(Clone, Copy)]
pub enum Cipher {
    Aes256Gcm,
    ChaCha20Poly1305,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Group {
    P384 = 20,
    X25519 = 31,
    Kem768 = 36,
    Kem1024 = 37,
}
#[derive(Clone, Copy)]
pub enum Scheme {
    Ml65,
    Ml87,
    SlhSha2_256s,
}

pub trait Provider {
    /// Replace the caller's zeroizing output with the full PRF result.
    fn prf_into(&self, p: Prf, key: &[u8], parts: &[&[u8]], output: &mut Secret);
    /// Caller must ensure nonce uniqueness for each key.
    fn aead(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        input: &[u8],
    ) -> Result<Vec<u8>>;
    /// Transform the body in place. The final 16 bytes are reserved for the tag.
    /// Custom providers can override the allocating compatibility implementation.
    fn aead_in_place(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
    ) -> Result<()> {
        let body_len = body_and_tag.len().checked_sub(16).ok_or(Error)?;
        let input = if encrypt {
            &body_and_tag[..body_len]
        } else {
            &body_and_tag[..]
        };
        let output = Zeroizing::new(self.aead(c, encrypt, key, nonce, aad, input)?);
        let expected = if encrypt {
            body_and_tag.len()
        } else {
            body_len
        };
        if output.len() != expected {
            return Err(Error);
        }
        body_and_tag[..expected].copy_from_slice(&output);
        Ok(())
    }
    /// In-place AEAD with a key borrowed from zeroizing session storage.
    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
    ) -> Result<()> {
        let mut secret = Secret::empty();
        if key.len() <= 128 {
            secret.set_inline(key)?;
        } else {
            secret = Secret::new(key);
        }
        self.aead_in_place(c, encrypt, &secret, nonce, aad, body_and_tag)
    }
    /// Write the public offer and its private seed into caller storage.
    fn initiate_into(&self, g: Group, output: &mut [u8], private: &mut Secret) -> Result<usize>;
    /// Write the public response and shared secret to caller-owned storage.
    fn respond_into(
        &self,
        g: Group,
        peer: &[u8],
        output: &mut [u8],
        shared: &mut Secret,
    ) -> Result<usize>;
    /// Write the shared secret to caller-owned zeroizing storage.
    fn finish_into(
        &self,
        g: Group,
        private: &Secret,
        peer: &[u8],
        shared: &mut Secret,
    ) -> Result<()>;
    /// Generate a private key in caller storage and return its public key.
    fn signing_key_into(&self, s: Scheme, private: &mut Secret) -> Result<Vec<u8>>;
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> Result<Vec<u8>>;
    fn sign_into(&self, s: Scheme, sk: &Secret, msg: &[u8], output: &mut [u8]) -> Result<usize> {
        copy_output(&self.sign(s, sk, msg)?, output)
    }
    fn verify(&self, s: Scheme, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
}

pub const MAX_KE_BYTES: usize = 1568;
pub const MAX_SIGNATURE_BYTES: usize = 29792;
fn copy_output(bytes: &[u8], output: &mut [u8]) -> Result<usize> {
    output
        .get_mut(..bytes.len())
        .ok_or(Error)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}
pub struct RustCrypto;
use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768, MlKem1024,
    kem::{Kem, KeyExport, TryKeyInit},
};
use p384::elliptic_curve::sec1::ToSec1Point;
use signature::{Signer, Verifier};
use slh_dsa::Sha2_256s;

#[cfg(not(all(
    target_os = "linux",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_abi = "softfloat"))
    )
)))]
fn p384_key(sk: &Secret) -> Result<p384::SecretKey> {
    if sk.expose().len() != 48 {
        return Err(Error);
    }
    p384::SecretKey::from_slice(sk.expose()).map_err(|_| Error)
}
// RFC 7748 decodes the scalar with three low bits clear, bit 254 set, and
// bit 255 clear. Supply those bits from the borrowed owner as the ladder
// requests them, without constructing a separate raw or clamped scalar.
#[inline(never)]
fn with_x25519<R>(
    private: &Secret,
    peer: &MontgomeryPoint,
    use_output: impl FnOnce(&[u8; 32]) -> R,
) -> Result<R> {
    let scalar: &[u8; 32] = private.expose().try_into().map_err(|_| Error)?;
    #[cfg(all(
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    {
        let mut output = Zeroizing::new([0; 32]);
        ipe_curve_workspace::x25519_into(scalar, peer.as_bytes(), &mut output);
        Ok(use_output(&output))
    }
    #[cfg(not(all(
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    )))]
    {
        let bits = (0usize..255).rev().map(|index| match index {
            0..=2 => false,
            254 => true,
            _ => scalar[index / 8] & (1u8 << (index % 8)) != 0,
        });
        let output = Zeroizing::new(peer.mul_bits_be(bits));
        Ok(use_output(output.as_bytes()))
    }
}

impl RustCrypto {
    /// Report whether this build can use a hardware AES implementation on this host.
    pub fn aes_hardware_accelerated() -> bool {
        aes_gcm::aes::hardware_accelerated()
    }

    /// Whether AES-GCM's GHASH dispatches to the hardware backend.
    #[doc(hidden)]
    pub fn ghash_hardware_accelerated() -> bool {
        aes_gcm::ScopedAes256Gcm::ghash_hardware_accelerated()
    }

    /// Write the PRF of a stream of message slices to zeroizing caller storage.
    /// If the stream unwinds, the keyed context is dropped and no tag is written.
    #[inline(never)]
    pub fn prf_parts_into(
        &self,
        p: Prf,
        key: &[u8],
        parts: &mut dyn Iterator<Item = &[u8]>,
        output: &mut Secret,
    ) {
        self.prf_with_checkpoint(p, key, parts, output, None)
    }

    /// Observe an initialized HMAC owner before finalization.
    #[doc(hidden)]
    #[inline(never)]
    pub fn prf_with_checkpoint(
        &self,
        p: Prf,
        key: &[u8],
        parts: &mut dyn Iterator<Item = &[u8]>,
        output: &mut Secret,
        checkpoint: Option<&mut dyn FnMut(usize, usize)>,
    ) {
        let _registers = aes_gcm::aes::ExitRegisters::new();
        macro_rules! mac {
            ($t:ty) => {{
                let bytes = output
                    .inline_output(<Hmac<$t> as OutputSizeUser>::OutputSize::USIZE)
                    .expect("HMAC output fits inline storage");
                Hmac::<$t>::compute_with_checkpoint(
                    key,
                    parts,
                    bytes.try_into().expect("HMAC output size"),
                    checkpoint,
                );
            }};
        }
        match p {
            Prf::Sha384 => mac!(sha2::Sha384),
            Prf::Sha512 => mac!(sha2::Sha512),
        }
    }

    /// Seal with an optional observation point inside the live authenticator.
    #[doc(hidden)]
    #[inline(never)]
    pub fn seal_with_checkpoint(
        &self,
        cipher: Cipher,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
        checkpoint: SealCheckpoint<'_>,
    ) -> Result<()> {
        let len = body_and_tag.len().checked_sub(16).ok_or(Error)?;
        let (body, tag) = body_and_tag.split_at_mut(len);
        let _registers = aes_gcm::aes::ExitRegisters::new();
        let key = key.try_into().map_err(|_| Error)?;
        let computed = match cipher {
            Cipher::Aes256Gcm => aes_gcm::ScopedAes256Gcm::with_key(key, |cipher| {
                cipher.encrypt_with_checkpoint(nonce.into(), aad, body.into(), checkpoint)
            }),
            Cipher::ChaCha20Poly1305 => chacha20poly1305::with_packet_key(key, |cipher| {
                cipher.encrypt_with_checkpoint(nonce.into(), aad, body.into(), checkpoint)
            }),
        }
        .map_err(|_| Error)?;
        tag.copy_from_slice(&computed);
        Ok(())
    }
    /// Open and optionally observe the live authenticator before tag comparison.
    #[doc(hidden)]
    #[inline(never)]
    pub fn open_with_checkpoint(
        &self,
        cipher: Cipher,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
        checkpoint: SealCheckpoint<'_>,
    ) -> Result<()> {
        let len = body_and_tag.len().checked_sub(16).ok_or(Error)?;
        let (body, tag) = body_and_tag.split_at_mut(len);
        let tag: &[u8; 16] = (&*tag).try_into().map_err(|_| Error)?;
        let key = key.try_into().map_err(|_| Error)?;
        let _registers = aes_gcm::aes::ExitRegisters::new();
        match cipher {
            Cipher::Aes256Gcm => aes_gcm::ScopedAes256Gcm::with_key(key, |cipher| {
                cipher.decrypt_with_checkpoint(
                    nonce.into(),
                    aad,
                    body.into(),
                    tag.into(),
                    checkpoint,
                )
            }),
            Cipher::ChaCha20Poly1305 => chacha20poly1305::with_packet_key(key, |cipher| {
                cipher.decrypt_with_checkpoint(
                    nonce.into(),
                    aad,
                    body.into(),
                    tag.into(),
                    checkpoint,
                )
            }),
        }
        .map_err(|_| Error)
    }
}
impl Provider for RustCrypto {
    fn prf_into(&self, p: Prf, key: &[u8], parts: &[&[u8]], output: &mut Secret) {
        self.prf_parts_into(p, key, &mut parts.iter().copied(), output);
    }
    fn aead(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        input: &[u8],
    ) -> Result<Vec<u8>> {
        let size = if encrypt {
            input.len().checked_add(16).ok_or(Error)?
        } else {
            input.len()
        };
        let mut body = Zeroizing::new(Vec::with_capacity(size));
        body.extend_from_slice(input);
        body.resize(size, 0);
        self.aead_with_key_bytes(c, encrypt, key.expose(), nonce, aad, &mut body)?;
        if !encrypt {
            body.truncate(size - 16);
        }
        Ok(std::mem::take(&mut *body))
    }
    fn aead_in_place(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
    ) -> Result<()> {
        self.aead_with_key_bytes(c, encrypt, key.expose(), nonce, aad, body_and_tag)
    }
    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
    ) -> Result<()> {
        if encrypt {
            return self.seal_with_checkpoint(c, key, nonce, aad, body_and_tag, None);
        }
        self.open_with_checkpoint(c, key, nonce, aad, body_and_tag, None)
    }
    fn initiate_into(&self, g: Group, output: &mut [u8], private: &mut Secret) -> Result<usize> {
        let len = match g {
            Group::P384 => 96,
            Group::X25519 => 32,
            Group::Kem768 => 1184,
            Group::Kem1024 => 1568,
        };
        let output = output.get_mut(..len).ok_or(Error)?;
        let mut private = ResetOnDrop::new(private);
        macro_rules! kem {
            ($t:ty) => {{
                let seed = private.value.inline_output(64)?;
                random_bytes(seed)?;
                let ek = DecapsulationKey::<$t>::encapsulation_key_from_seed(
                    (&*seed).try_into().map_err(|_| Error)?,
                );
                copy_output(&ek.to_bytes(), output)?;
            }};
        }
        match g {
            Group::P384 => generate_p384(random_bytes, output, private.value)?,
            Group::X25519 => {
                random_bytes(private.value.inline_output(32)?)?;
                with_x25519(private.value, &X25519_BASEPOINT, |pk| {
                    output.copy_from_slice(pk);
                })?;
            }
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
        }
        private.committed = true;
        Ok(len)
    }
    fn respond_into(
        &self,
        g: Group,
        peer: &[u8],
        output: &mut [u8],
        shared: &mut Secret,
    ) -> Result<usize> {
        macro_rules! kem {
            ($t:ty) => {{
                let len = <$t as Kem>::CiphertextSize::USIZE;
                let output = output.get_mut(..len).ok_or(Error)?;
                let k = EncapsulationKey::<$t>::new_from_slice(peer).map_err(|_| Error)?;
                let mut shared = ResetOnDrop::new(shared);
                let ct = k.encapsulate_into(
                    shared
                        .value
                        .inline_output(32)?
                        .try_into()
                        .expect("shared key size"),
                );
                output.copy_from_slice(&ct);
                shared.committed = true;
                Ok(len)
            }};
        }
        match g {
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
            _ => {
                let mut sk = Secret::empty();
                let len = self.initiate_into(g, output, &mut sk)?;
                self.finish_into(g, &sk, peer, shared)?;
                Ok(len)
            }
        }
    }
    fn finish_into(
        &self,
        g: Group,
        private: &Secret,
        peer: &[u8],
        output: &mut Secret,
    ) -> Result<()> {
        macro_rules! kem {
            ($t:ty) => {{
                let seed = private.expose().try_into().map_err(|_| Error)?;
                let ciphertext = peer.try_into().map_err(|_| Error)?;
                let mut output = ResetOnDrop::new(output);
                DecapsulationKey::<$t>::decapsulate_seed_into(
                    seed,
                    ciphertext,
                    output
                        .value
                        .inline_output(32)?
                        .try_into()
                        .expect("shared key size"),
                );
                output.committed = true;
                Ok(())
            }};
        }
        match g {
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
            Group::X25519 => {
                let point = MontgomeryPoint(peer.try_into().map_err(|_| Error)?);
                with_x25519(private, &point, |shared| {
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "aarch64", target_arch = "x86_64")
                    ))]
                    let zero = secret_bytes::is_zero_32(shared);
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "aarch64", target_arch = "x86_64")
                    )))]
                    let zero = matches_tag(shared, &[0; 32]);
                    if zero {
                        return Err(Error);
                    }
                    secret_bytes::copy(output.inline_output(32)?, shared);
                    Ok(())
                })?
            }
            Group::P384 => {
                if peer.len() != 96 {
                    return Err(Error);
                }
                let mut encoded = [4; 97];
                encoded[1..].copy_from_slice(peer);
                let _pk = p384::PublicKey::from_sec1_bytes(&encoded).map_err(|_| Error)?;
                let mut coordinate = Zeroizing::new([0; 48]);
                let scalar: &[u8; 48] = private.expose().try_into().map_err(|_| Error)?;
                #[cfg(all(
                    target_os = "linux",
                    target_endian = "little",
                    any(
                        target_arch = "x86_64",
                        all(target_arch = "aarch64", not(target_abi = "softfloat"))
                    )
                ))]
                {
                    if !ipe_curve_workspace::p384_scalar_is_valid(scalar) {
                        return Err(Error);
                    }
                    ipe_curve_workspace::p384_multiply_into(
                        scalar,
                        peer.try_into().map_err(|_| Error)?,
                        &mut coordinate,
                        None,
                    );
                }
                #[cfg(not(all(
                    target_os = "linux",
                    target_endian = "little",
                    any(
                        target_arch = "x86_64",
                        all(target_arch = "aarch64", not(target_abi = "softfloat"))
                    )
                )))]
                {
                    p384_key(private)?;
                    let peer = p384::ProjectivePoint::from(*_pk.as_affine());
                    let mut product = Zeroizing::new(p384::ProjectivePoint::IDENTITY);
                    peer.mul_from_be_bytes_into(scalar.into(), &mut product);
                    product.affine_x_into((&mut *coordinate).into());
                }
                secret_bytes::copy(output.inline_output(48)?, &coordinate[..]);
                Ok(())
            }
        }
    }
    fn signing_key_into(&self, s: Scheme, private: &mut Secret) -> Result<Vec<u8>> {
        let mut private = ResetOnDrop::new(private);
        macro_rules! ml {
            ($t:ty) => {{
                let seed = private.value.inline_output(32)?;
                random_bytes(seed)?;
                ml_dsa::ExpandedSigningKey::<$t>::with_seed(
                    (&*seed).try_into().map_err(|_| Error)?,
                    |_, public| public.to_vec(),
                )
            }};
        }
        let public = match s {
            Scheme::Ml65 => ml!(MlDsa65),
            Scheme::Ml87 => ml!(MlDsa87),
            Scheme::SlhSha2_256s => {
                // FIPS 205 encodes SK.seed || SK.prf || PK.seed || PK.root.
                const N: usize = 32;
                let (seeds, root) = private.value.inline_output(4 * N)?.split_at_mut(3 * N);
                random_bytes(seeds)?;
                let public = slh_dsa::SigningKey::<Sha2_256s>::public_key_from_seeds(seeds)
                    .map_err(|_| Error)?
                    .to_bytes();
                root.copy_from_slice(&public[N..]);
                public.to_vec()
            }
        };
        private.committed = true;
        Ok(public)
    }
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> Result<Vec<u8>> {
        let mut output = [0; MAX_SIGNATURE_BYTES];
        let len = self.sign_into(s, sk, msg, &mut output)?;
        Ok(output[..len].to_vec())
    }
    fn sign_into(&self, s: Scheme, sk: &Secret, msg: &[u8], output: &mut [u8]) -> Result<usize> {
        match s {
            Scheme::Ml65 => ml_dsa_sign::<MlDsa65>(sk, msg, output),
            Scheme::Ml87 => ml_dsa_sign::<MlDsa87>(sk, msg, output),
            Scheme::SlhSha2_256s => slh_dsa_sign(sk, msg, output),
        }
    }
    fn verify(&self, s: Scheme, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        macro_rules! ml {
            ($t:ty) => {{
                let k = ml_dsa::VerifyingKey::<$t>::decode(pk.try_into().map_err(|_| Error)?);
                k.verify(msg, &ml_dsa::Signature::try_from(sig).map_err(|_| Error)?)
                    .map_err(|_| Error)
            }};
        }
        match s {
            Scheme::Ml65 => ml!(MlDsa65),
            Scheme::Ml87 => ml!(MlDsa87),
            Scheme::SlhSha2_256s => {
                let k = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(pk).map_err(|_| Error)?;
                k.verify(msg, &slh_dsa::Signature::try_from(sig).map_err(|_| Error)?)
                    .map_err(|_| Error)
            }
        }
    }
}

// Keep each parameter set's expanded signing key and workspace in its own frame.
#[inline(never)]
fn ml_dsa_sign<P: ml_dsa::MlDsaParams>(
    sk: &Secret,
    msg: &[u8],
    output: &mut [u8],
) -> Result<usize> {
    ml_dsa::ExpandedSigningKey::<P>::with_seed(
        sk.expose().try_into().map_err(|_| Error)?,
        |key, _| copy_output(&key.try_sign(msg).map_err(|_| Error)?.encode(), output),
    )
}

#[inline(never)]
fn slh_dsa_sign(sk: &Secret, msg: &[u8], output: &mut [u8]) -> Result<usize> {
    slh_dsa::SigningKey::<Sha2_256s>::with_serialized_key(sk.expose(), |key| {
        key.try_sign_into(msg, output).map_err(|_| Error)
    })
    .map_err(|_| Error)?
}

// Limit rejection sampling even when the entropy provider malfunctions.
fn generate_p384(
    mut sample: impl FnMut(&mut [u8]) -> Result<()>,
    output: &mut [u8],
    private: &mut Secret,
) -> Result<()> {
    for _ in 0..8 {
        sample(private.inline_output(48)?)?;
        let scalar: &[u8; 48] = private.expose().try_into().map_err(|_| Error)?;
        #[cfg(all(
            target_os = "linux",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_abi = "softfloat"))
            )
        ))]
        if ipe_curve_workspace::p384_scalar_is_valid(scalar) {
            let base = p384::AffinePoint::GENERATOR.to_sec1_point(false);
            let (x, y) = output.split_at_mut(48);
            ipe_curve_workspace::p384_multiply_into(
                scalar,
                base.as_bytes()[1..]
                    .try_into()
                    .expect("fixed P-384 generator"),
                x.try_into().map_err(|_| Error)?,
                Some(y.try_into().map_err(|_| Error)?),
            );
            return Ok(());
        }
        #[cfg(not(all(
            target_os = "linux",
            target_endian = "little",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_abi = "softfloat"))
            )
        )))]
        if p384_key(private).is_ok() {
            let mut public = Zeroizing::new(p384::ProjectivePoint::IDENTITY);
            p384::ProjectivePoint::GENERATOR.mul_from_be_bytes_into(scalar.into(), &mut public);
            output.copy_from_slice(&public.to_affine().to_sec1_point(false).as_bytes()[1..]);
            return Ok(());
        }
    }
    Err(Error)
}
fn random_bytes(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| Error)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn x25519_borrowed_scalar_matches_rfc7748() {
        let private = Secret::new(
            &hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap(),
        );
        let public =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap();
        with_x25519(&private, &X25519_BASEPOINT, |actual| {
            assert_eq!(&actual[..], public)
        })
        .unwrap();
        let peer = hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .unwrap();
        let shared =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap();
        let mut output = Secret::empty();
        RustCrypto
            .finish_into(Group::X25519, &private, &peer, &mut output)
            .unwrap();
        assert_eq!(output.expose(), shared);
        assert!(
            RustCrypto
                .finish_into(Group::X25519, &private, &[0; 32], &mut output)
                .is_err()
        );
        assert_eq!(output.expose(), shared);
    }

    #[test]
    fn p384_shared_x_matches_rfc5903() {
        let private = Secret::new(
            &hex::decode(concat!(
                "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655",
                "E35B538041E649EE3FAEF896783AB194",
            ))
            .unwrap(),
        );
        let peer = hex::decode(concat!(
            "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D",
            "0D1AC43A0336DEF96FDA41D0774A3571",
            "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF",
            "F83FA40142209DFF5EAAD96DB9E6386C",
        ))
        .unwrap();
        let expected = hex::decode(concat!(
            "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4",
            "D603135569B9E9D09CF5D4A270F59746",
        ))
        .unwrap();
        let public = hex::decode(concat!(
            "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6",
            "DE3AC808ACB4BDB4C88732AEE95F41AA",
            "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E",
            "EB9FCFF3C2C947DAE69B4C634573A81C",
        ))
        .unwrap();
        let mut generated = Secret::empty();
        let mut wire = [0; 96];
        generate_p384(
            |bytes| {
                bytes.copy_from_slice(private.expose());
                Ok(())
            },
            &mut wire,
            &mut generated,
        )
        .unwrap();
        assert_eq!(wire[..], public);
        let mut output = Secret::empty();
        RustCrypto
            .finish_into(Group::P384, &private, &peer, &mut output)
            .unwrap();
        assert_eq!(output.expose(), expected);
        assert!(
            RustCrypto
                .finish_into(Group::P384, &private, &[0; 96], &mut output)
                .is_err()
        );
        assert_eq!(output.expose(), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn curve_workspaces_match_existing_primitive_oracles() {
        let mut state = 0x5903_7748u32;
        let mut fill = |bytes: &mut [u8]| {
            for byte in bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = state.to_be_bytes()[0];
            }
        };
        for _ in 0..12 {
            let mut scalar = [0; 48];
            fill(&mut scalar);
            scalar[0] &= 0x7f;
            let private = Secret::new(&scalar);
            let key = p384::SecretKey::from_slice(&scalar).unwrap();
            let mut peer_scalar = [0; 48];
            fill(&mut peer_scalar);
            peer_scalar[0] &= 0x7f;
            let peer_key = p384::SecretKey::from_slice(&peer_scalar).unwrap();
            let peer = p384::PublicKey::from_secret_scalar(&peer_key.to_nonzero_scalar());
            let expected = p384::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
            let mut actual = Secret::empty();
            RustCrypto
                .finish_into(
                    Group::P384,
                    &private,
                    &peer.to_sec1_point(false).as_bytes()[1..],
                    &mut actual,
                )
                .unwrap();
            assert_eq!(actual.expose(), expected.raw_secret_bytes().as_slice());

            let mut scalar = [0; 32];
            let mut peer = [0; 32];
            fill(&mut scalar);
            fill(&mut peer);
            let expected = MontgomeryPoint(peer).mul_clamped(scalar);
            RustCrypto
                .finish_into(Group::X25519, &Secret::new(&scalar), &peer, &mut actual)
                .unwrap();
            assert_eq!(actual.expose(), expected.as_bytes());
        }

        let scalar = [0x65; 32];
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xf6; // p + 9, with the ignored high bit set.
        let mut output = Secret::empty();
        RustCrypto
            .finish_into(
                Group::X25519,
                &Secret::new(&scalar),
                &noncanonical,
                &mut output,
            )
            .unwrap();
        assert_eq!(
            output.expose(),
            X25519_BASEPOINT.mul_clamped(scalar).as_bytes()
        );
    }

    #[test]
    fn bounded_sampling() {
        let mut calls = 0;
        assert!(
            generate_p384(
                |bytes| {
                    calls += 1;
                    bytes.fill(0);
                    Ok(())
                },
                &mut [0; 96],
                &mut Secret::empty(),
            )
            .is_err()
        );
        assert_eq!(calls, 8);
    }
}
