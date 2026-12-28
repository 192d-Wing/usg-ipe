//! RFC 7296 §§2.13–2.17, RFC 8784 §3, RFC 9242 §3 and RFC 9370 §2.
//! This profile only supports AEAD. SK_ai and SK_ar are zero-length.
use crate::crypto::{Error, Prf, Provider, Result, Secret};
use zeroize::Zeroizing;

pub struct Schedule<'a> {
    pub provider: &'a dyn Provider,
    pub prf: Prf,
    pub ni: &'a [u8],
    pub nr: &'a [u8],
    pub spi_i: u64,
    pub spi_r: u64,
}
pub struct Keys {
    pub d: Secret,
    /// Both AEADs use 32 key octets followed by four salt octets.
    pub ei: Secret,
    pub er: Secret,
    pub pi: Secret,
    pub pr: Secret,
}
impl Schedule<'_> {
    fn width(&self) -> usize {
        match self.prf {
            Prf::Sha384 => 48,
            Prf::Sha512 => 64,
        }
    }
    fn nonces(&self) -> Result<Vec<u8>> {
        let range = self.width() / 2..=256;
        if !range.contains(&self.ni.len()) || !range.contains(&self.nr.len()) {
            return Err(Error);
        }
        Ok([self.ni, self.nr].concat())
    }
    fn expand(&self, key: &Secret, seed: &[u8], len: usize) -> Result<Secret> {
        if len > 255 * self.width() {
            return Err(Error);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        let mut last = Secret::new(&[]);
        for n in 1..=len.div_ceil(self.width()) {
            last = self
                .provider
                .prf(self.prf, key.expose(), &[last.expose(), seed, &[n as u8]]);
            if last.expose().len() != self.width() {
                return Err(Error);
            }
            let remaining = len - out.len();
            out.extend_from_slice(&last.expose()[..self.width().min(remaining)]);
        }
        Ok(Secret::new(&out))
    }
    fn keys(&self, skeyseed: Secret) -> Result<Keys> {
        let mut seed = self.nonces()?;
        seed.extend(self.spi_i.to_be_bytes());
        seed.extend(self.spi_r.to_be_bytes());
        let w = self.width();
        let block = self.expand(&skeyseed, &seed, 3 * w + 72)?;
        let b = block.expose();
        Ok(Keys {
            d: Secret::new(&b[..w]),
            ei: Secret::new(&b[w..w + 36]),
            er: Secret::new(&b[w + 36..w + 72]),
            pi: Secret::new(&b[w + 72..2 * w + 72]),
            pr: Secret::new(&b[2 * w + 72..]),
        })
    }
    pub fn initial(&self, shared: Secret) -> Result<Keys> {
        if shared.expose().is_empty() {
            return Err(Error);
        }
        self.keys(
            self.provider
                .prf(self.prf, &self.nonces()?, &[shared.expose()]),
        )
    }
    /// Consume the previous generation after authenticating both messages.
    pub fn stir(&self, old: Keys, shared: Secret) -> Result<Keys> {
        if shared.expose().is_empty() {
            return Err(Error);
        }
        self.keys(self.provider.prf(
            self.prf,
            old.d.expose(),
            &[shared.expose(), self.ni, self.nr],
        ))
    }
    pub fn mix_ppk(&self, mut keys: Keys, ppk: &Secret) -> Result<Keys> {
        if ppk.expose().is_empty() {
            return Err(Error);
        }
        for k in [&mut keys.d, &mut keys.pi, &mut keys.pr] {
            *k = self.expand(ppk, k.expose(), self.width())?
        }
        Ok(keys)
    }
    fn followup_seed(&self, secrets: &[Secret]) -> Result<Zeroizing<Vec<u8>>> {
        if secrets.len() > 8 || secrets.iter().any(|s| s.expose().is_empty()) {
            return Err(Error);
        }
        let nonces = self.nonces()?;
        let mut seed = Zeroizing::new(Vec::with_capacity(
            nonces.len() + secrets.iter().map(|s| s.expose().len()).sum::<usize>(),
        ));
        if let Some(s) = secrets.first() {
            seed.extend(s.expose())
        }
        seed.extend(nonces);
        for s in secrets.iter().skip(1) {
            seed.extend(s.expose())
        }
        Ok(seed)
    }
    /// Call on the new SA parameters. The old PRF generates SKEYSEED.
    pub fn rekey(&self, old_prf: Prf, old_d: &Secret, secrets: Vec<Secret>) -> Result<Keys> {
        if secrets.is_empty() {
            return Err(Error);
        }
        let seed = self.followup_seed(&secrets)?;
        self.keys(self.provider.prf(old_prf, old_d.expose(), &[&seed]))
    }
    pub fn child(&self, d: &Secret, secrets: Vec<Secret>) -> Result<Secret> {
        self.expand(d, &self.followup_seed(&secrets)?, 72)
    }
}

#[derive(Default)]
pub struct IntAuth {
    initiator: Option<Secret>,
    responder: Option<Secret>,
}
pub struct Intermediate<'a> {
    /// Entire associated data through the SK generic header, before fragmentation.
    pub aad: &'a [u8],
    /// Decrypted payload chain without padding or pad length.
    pub plaintext: &'a [u8],
}
impl IntAuth {
    pub fn record(
        &mut self,
        s: &Schedule,
        keys: &Keys,
        request: Intermediate,
        response: Intermediate,
    ) -> Result<()> {
        let update =
            |m: Intermediate, k: &Secret, prev: &Option<Secret>, flags: u8| -> Result<Secret> {
                let n = m.aad.len();
                if n < 32 || m.aad[18] != 43 || m.aad[19] & 0x28 != flags {
                    return Err(Error);
                }
                let total = u32::try_from(n.checked_add(m.plaintext.len()).ok_or(Error)?)
                    .map_err(|_| Error)?;
                let sk = u16::try_from(4 + m.plaintext.len()).map_err(|_| Error)?;
                let mut a = m.aad.to_vec();
                a[24..28].copy_from_slice(&total.to_be_bytes());
                a[n - 2..].copy_from_slice(&sk.to_be_bytes());
                Ok(s.provider.prf(
                    s.prf,
                    k.expose(),
                    &[prev.as_ref().map_or(&[], Secret::expose), &a, m.plaintext],
                ))
            };
        let i = update(request, &keys.pi, &self.initiator, 8)?;
        let r = update(response, &keys.pr, &self.responder, 32)?;
        self.initiator = Some(i);
        self.responder = Some(r);
        Ok(())
    }
    /// Supply the exact successful IKE_SA_INIT packet without transport markers,
    /// and the ID body including its type and reserved bytes.
    pub fn signed(
        &self,
        s: &Schedule,
        keys: &Keys,
        initiator: bool,
        init: &[u8],
        id: &[u8],
        auth_mid: u32,
    ) -> Secret {
        let (k, nonce) = if initiator {
            (&keys.pi, s.nr)
        } else {
            (&keys.pr, s.ni)
        };
        let mac = s.provider.prf(s.prf, k.expose(), &[id]);
        let mut v = Zeroizing::new(Vec::with_capacity(
            init.len() + nonce.len() + 3 * s.width() + 4,
        ));
        v.extend(init);
        v.extend(nonce);
        v.extend(mac.expose());
        if let (Some(i), Some(r)) = (&self.initiator, &self.responder) {
            v.extend(i.expose());
            v.extend(r.expose());
            v.extend(auth_mid.to_be_bytes())
        }
        Secret::new(&v)
    }
}
