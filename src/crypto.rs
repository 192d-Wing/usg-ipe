use aes_gcm::aead::{Aead, KeyInit, Payload};
use hmac::{Hmac, Mac};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, PartialEq, Eq)]
pub struct Error;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);
impl Secret {
    pub fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn random(n: usize) -> Result<Self> {
        let mut s = Self(vec![0; n]);
        getrandom::fill(&mut s.0).map_err(|_| Error)?;
        Ok(s)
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
    fn prf(&self, p: Prf, key: &[u8], parts: &[&[u8]]) -> Secret;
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
    fn initiate(&self, g: Group) -> Result<(Secret, Vec<u8>)>;
    fn respond(&self, g: Group, peer: &[u8]) -> Result<(Secret, Vec<u8>)>;
    fn finish(&self, g: Group, private: Secret, peer: &[u8]) -> Result<Secret>;
    fn signing_key(&self, s: Scheme) -> Result<(Secret, Vec<u8>)>;
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, s: Scheme, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
}

pub struct RustCrypto;
use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768, MlKem1024,
    kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit},
};
use p384::elliptic_curve::sec1::ToSec1Point;
use signature::{Keypair, Signer, Verifier};
use slh_dsa::Sha2_256s;

fn p384_key(sk: &Secret) -> Result<p384::SecretKey> {
    if sk.0.len() != 48 {
        return Err(Error);
    }
    p384::SecretKey::from_slice(sk.expose()).map_err(|_| Error)
}
fn x_key(sk: &Secret) -> Result<x25519_dalek::StaticSecret> {
    Ok(x25519_dalek::StaticSecret::from(
        <[u8; 32]>::try_from(sk.expose()).map_err(|_| Error)?,
    ))
}
impl Provider for RustCrypto {
    fn prf(&self, p: Prf, key: &[u8], parts: &[&[u8]]) -> Secret {
        macro_rules! mac {
            ($t:ty) => {{
                let mut m = Hmac::<$t>::new_from_slice(key).expect("HMAC accepts any key length");
                for part in parts {
                    m.update(part)
                }
                let mut bytes = m.finalize().into_bytes();
                let s = Secret::new(&bytes);
                bytes.as_mut_slice().zeroize();
                s
            }};
        }
        match p {
            Prf::Sha384 => mac!(sha2::Sha384),
            Prf::Sha512 => mac!(sha2::Sha512),
        }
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
        macro_rules! run {
            ($t:ty) => {{
                let cipher = <$t>::new_from_slice(key.expose()).map_err(|_| Error)?;
                let data = Payload { msg: input, aad };
                if encrypt {
                    cipher.encrypt(nonce.into(), data)
                } else {
                    cipher.decrypt(nonce.into(), data)
                }
                .map_err(|_| Error)
            }};
        }
        match c {
            Cipher::Aes256Gcm => run!(aes_gcm::Aes256Gcm),
            Cipher::ChaCha20Poly1305 => run!(chacha20poly1305::ChaCha20Poly1305),
        }
    }
    fn initiate(&self, g: Group) -> Result<(Secret, Vec<u8>)> {
        macro_rules! kem {
            ($t:ty) => {{
                let sk = Secret::random(64)?;
                let dk =
                    DecapsulationKey::<$t>::from_seed(sk.expose().try_into().map_err(|_| Error)?);
                Ok((sk, dk.encapsulation_key().to_bytes().to_vec()))
            }};
        }
        match g {
            Group::P384 => generate_p384(Secret::random),
            Group::X25519 => {
                let sk = Secret::random(32)?;
                let pk = x25519_dalek::PublicKey::from(&x_key(&sk)?);
                Ok((sk, pk.as_bytes().to_vec()))
            }
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
        }
    }
    fn respond(&self, g: Group, peer: &[u8]) -> Result<(Secret, Vec<u8>)> {
        macro_rules! kem {
            ($t:ty) => {{
                let k = EncapsulationKey::<$t>::new_from_slice(peer).map_err(|_| Error)?;
                let (ct, mut shared) = k.encapsulate();
                let s = Secret::new(&shared);
                shared.as_mut_slice().zeroize();
                Ok((s, ct.to_vec()))
            }};
        }
        match g {
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
            _ => {
                let (sk, pk) = self.initiate(g)?;
                Ok((self.finish(g, sk, peer)?, pk))
            }
        }
    }
    fn finish(&self, g: Group, private: Secret, peer: &[u8]) -> Result<Secret> {
        macro_rules! kem {
            ($t:ty) => {{
                let dk = DecapsulationKey::<$t>::from_seed(
                    private.expose().try_into().map_err(|_| Error)?,
                );
                let mut shared = dk.decapsulate(peer.try_into().map_err(|_| Error)?);
                let s = Secret::new(&shared);
                shared.as_mut_slice().zeroize();
                Ok(s)
            }};
        }
        match g {
            Group::Kem768 => kem!(MlKem768),
            Group::Kem1024 => kem!(MlKem1024),
            Group::X25519 => {
                let pk =
                    x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(peer).map_err(|_| Error)?);
                let shared = x_key(&private)?.diffie_hellman(&pk);
                if !shared.was_contributory() {
                    return Err(Error);
                }
                Ok(Secret::new(shared.as_bytes()))
            }
            Group::P384 => {
                if peer.len() != 96 {
                    return Err(Error);
                }
                let pk = p384::PublicKey::from_sec1_bytes(&[&[4][..], peer].concat())
                    .map_err(|_| Error)?;
                let shared = p384::ecdh::diffie_hellman(
                    p384_key(&private)?.to_nonzero_scalar(),
                    pk.as_affine(),
                );
                Ok(Secret::new(shared.raw_secret_bytes()))
            }
        }
    }
    fn signing_key(&self, s: Scheme) -> Result<(Secret, Vec<u8>)> {
        let sk = Secret::random(match s {
            Scheme::SlhSha2_256s => 96,
            _ => 32,
        })?;
        macro_rules! ml {
            ($t:ty) => {{
                let k =
                    ml_dsa::SigningKey::<$t>::from_seed(sk.expose().try_into().map_err(|_| Error)?);
                Ok((sk, k.verifying_key().encode().to_vec()))
            }};
        }
        match s {
            Scheme::Ml65 => ml!(MlDsa65),
            Scheme::Ml87 => ml!(MlDsa87),
            Scheme::SlhSha2_256s => {
                let k = slh_dsa::SigningKey::<Sha2_256s>::slh_keygen_internal(
                    &sk.0[..32],
                    &sk.0[32..64],
                    &sk.0[64..],
                );
                let raw = Zeroizing::new(k.to_bytes());
                Ok((Secret::new(&raw), k.verifying_key().to_bytes().to_vec()))
            }
        }
    }
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> Result<Vec<u8>> {
        macro_rules! ml {
            ($t:ty) => {{
                let k =
                    ml_dsa::SigningKey::<$t>::from_seed(sk.expose().try_into().map_err(|_| Error)?);
                Ok(k.try_sign(msg).map_err(|_| Error)?.encode().to_vec())
            }};
        }
        match s {
            Scheme::Ml65 => ml!(MlDsa65),
            Scheme::Ml87 => ml!(MlDsa87),
            Scheme::SlhSha2_256s => {
                let k =
                    slh_dsa::SigningKey::<Sha2_256s>::try_from(sk.expose()).map_err(|_| Error)?;
                Ok(k.try_sign(msg).map_err(|_| Error)?.to_vec())
            }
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

// Limit rejection sampling even when the entropy provider malfunctions.
fn generate_p384(mut sample: impl FnMut(usize) -> Result<Secret>) -> Result<(Secret, Vec<u8>)> {
    for _ in 0..8 {
        let sk = sample(48)?;
        if let Ok(k) = p384_key(&sk) {
            return Ok((
                sk,
                k.public_key().to_sec1_point(false).as_bytes()[1..].to_vec(),
            ));
        }
    }
    Err(Error)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_sampling() {
        let mut calls = 0;
        assert!(
            generate_p384(|n| {
                calls += 1;
                Ok(Secret::new(&vec![0; n]))
            })
            .is_err()
        );
        assert_eq!(calls, 8);
    }
}
