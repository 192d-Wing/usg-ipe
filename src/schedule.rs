//! RFC 7296 §§2.13–2.17, RFC 8784 §3, RFC 9242 §3 and RFC 9370 §2.
//! This profile only supports AEAD. SK_ai and SK_ar are zero-length.
use crate::crypto::{Error, Prf, Provider, ResetOnDrop, Result, Secret};
use hmac::digest::block_api::secret_bytes;
use zeroize::{Zeroize, Zeroizing};

const MAX_KEX_INPUTS: usize = 8;

/// Fixed-size owning slots for public schedule callers. Allocate first and
/// pass each slot directly to the KEX provider so filled inline secrets stay
/// at their original addresses until wiped.
pub struct KexInputs(Box<[Secret]>);

impl KexInputs {
    /// Allocate up to eight empty slots before any secret is written.
    pub fn new(count: usize) -> Result<Self> {
        if count > MAX_KEX_INPUTS {
            return Err(Error);
        }
        let mut slots = Vec::new();
        slots.try_reserve_exact(count).map_err(|_| Error)?;
        slots.resize_with(count, Secret::empty);
        Ok(Self(slots.into_boxed_slice()))
    }

    /// Borrow an existing slot as the provider's output destination.
    pub fn slot(&mut self, index: usize) -> Option<&mut Secret> {
        self.0.get_mut(index)
    }
}

pub struct Schedule<'a> {
    pub provider: &'a dyn Provider,
    pub prf: Prf,
    pub ni: &'a [u8],
    pub nr: &'a [u8],
    pub spi_i: u64,
    pub spi_r: u64,
}
#[derive(Default)]
pub struct Keys {
    pub d: Secret,
    /// Both AEADs use 32 key octets followed by four salt octets.
    pub ei: Secret,
    pub er: Secret,
    pub pi: Secret,
    pub pr: Secret,
}
impl Keys {
    pub(crate) fn wipe_checked(&mut self) -> bool {
        let slots = [
            &mut self.d,
            &mut self.ei,
            &mut self.er,
            &mut self.pi,
            &mut self.pr,
        ];
        slots
            .into_iter()
            .fold(true, |verified, slot| slot.wipe_checked() & verified)
    }

    fn owned_output(width: usize) -> Self {
        Self {
            d: Secret::owned_output(width),
            ei: Secret::owned_output(36),
            er: Secret::owned_output(36),
            pi: Secret::owned_output(width),
            pr: Secret::owned_output(width),
        }
    }

    pub(crate) fn copy_to(&self, output: &mut Self) -> Result<()> {
        self.copy_traffic_to(output)?;
        output.pi.set_inline(self.pi.expose())?;
        output.pr.set_inline(self.pr.expose())
    }

    pub(crate) fn copy_traffic_to(&self, output: &mut Self) -> Result<()> {
        output.d.set_inline(self.d.expose())?;
        output.ei.set_inline(self.ei.expose())?;
        output.er.set_inline(self.er.expose())
    }

    pub(crate) fn retire_auth(&mut self) {
        self.pi = Secret::empty();
        self.pr = Secret::empty();
    }
}

impl Schedule<'_> {
    fn width(&self) -> usize {
        self.prf.output_len()
    }
    fn checked_prf(&self, prf: Prf, key: &[u8], parts: &[&[u8]], seed: &mut Secret) -> Result<()> {
        self.provider.prf_into(prf, key, parts, seed);
        if seed.expose().len() != prf.output_len() {
            return Err(Error);
        }
        Ok(())
    }
    fn check_nonces(&self) -> Result<()> {
        let range = self.width() / 2..=256;
        if !range.contains(&self.ni.len()) || !range.contains(&self.nr.len()) {
            return Err(Error);
        }
        Ok(())
    }
    #[inline(never)]
    fn expand(&self, key: &Secret, seed: &[&[u8]], out: &mut [u8]) -> Result<()> {
        let width = self.width();
        if out.len() > 255 * width || seed.len() > 10 {
            return Err(Error);
        }
        // Run after both PRF block owners are destroyed, including on unwind.
        let _registers = aes_gcm::aes::ExitRegisters::new();
        let (mut previous, mut next) = (Secret::empty(), Secret::empty());
        let (mut previous, mut next) = (&mut previous, &mut next);
        let mut parts = [&[][..]; 12];
        parts[1..1 + seed.len()].copy_from_slice(seed);
        for (index, chunk) in out.chunks_mut(width).enumerate() {
            let counter = [(index + 1) as u8];
            let mut inputs = parts;
            inputs[0] = previous.expose();
            inputs[1 + seed.len()] = &counter;
            self.provider
                .prf_into(self.prf, key.expose(), &inputs[..seed.len() + 2], next);
            if next.expose().len() != width {
                return Err(Error);
            }
            secret_bytes::copy(chunk, &next.expose()[..chunk.len()]);
            std::mem::swap(&mut previous, &mut next);
        }
        if previous.wipe_checked() & next.wipe_checked() {
            Ok(())
        } else {
            Err(Error)
        }
    }
    #[inline(never)]
    fn keys_into(&self, skeyseed: &Secret, output: &mut Keys, include_auth: bool) -> Result<()> {
        self.check_nonces()?;
        let seed = [
            self.ni,
            self.nr,
            &self.spi_i.to_be_bytes(),
            &self.spi_r.to_be_bytes(),
        ];
        let w = self.width();
        let mut block = Zeroizing::new([0; 3 * 64 + 72]);
        let traffic_len = w + 72;
        let len = if include_auth {
            traffic_len + 2 * w
        } else {
            traffic_len
        };
        let b = &mut block[..len];
        self.expand(skeyseed, &seed, b)?;
        secret_bytes::copy(output.d.schedule_output(w)?, &b[..w]);
        secret_bytes::copy(output.ei.schedule_output(36)?, &b[w..w + 36]);
        secret_bytes::copy(output.er.schedule_output(36)?, &b[w + 36..w + 72]);
        if include_auth {
            secret_bytes::copy(
                output.pi.schedule_output(w)?,
                &b[traffic_len..traffic_len + w],
            );
            secret_bytes::copy(output.pr.schedule_output(w)?, &b[traffic_len + w..]);
        }
        block.as_mut_slice().zeroize();
        if std::hint::black_box(block.as_slice())
            .iter()
            .fold(0, |bits, byte| bits | byte)
            == 0
        {
            Ok(())
        } else {
            Err(Error)
        }
    }
    pub fn initial(&self, shared: &Secret) -> Result<Keys> {
        let mut output = Keys::owned_output(self.width());
        self.initial_into(shared, &mut output)?;
        Ok(output)
    }
    pub(crate) fn initial_into(&self, shared: &Secret, output: &mut Keys) -> Result<()> {
        self.check_nonces()?;
        if shared.expose().is_empty() {
            return Err(Error);
        }
        let mut nonce_key = Zeroizing::new([0; 512]);
        let len = copy_parts(&[self.ni, self.nr], &mut *nonce_key)?;
        let mut seed = Secret::empty();
        self.checked_prf(self.prf, &nonce_key[..len], &[shared.expose()], &mut seed)?;
        self.keys_into(&seed, output, true)
    }
    /// Derive the next generation after authenticating both messages.
    pub fn stir(&self, old: &Keys, shared: &Secret) -> Result<Keys> {
        let mut output = Keys::owned_output(self.width());
        self.stir_into(old, shared, &mut output)?;
        Ok(output)
    }
    pub(crate) fn stir_into(&self, old: &Keys, shared: &Secret, output: &mut Keys) -> Result<()> {
        if shared.expose().is_empty() {
            return Err(Error);
        }
        let mut seed = Secret::empty();
        self.checked_prf(
            self.prf,
            old.d.expose(),
            &[shared.expose(), self.ni, self.nr],
            &mut seed,
        )?;
        self.keys_into(&seed, output, true)
    }
    /// Mix a PPK without moving the caller's keys. Errors and synchronous
    /// unwinds empty the key slots, including any partially updated keys.
    pub fn mix_ppk(&self, keys: &mut Keys, ppk: &Secret) -> Result<()> {
        let mut guard = ResetOnDrop::new(keys);
        self.mix_ppk_in_place(guard.value, ppk)?;
        guard.committed = true;
        Ok(())
    }
    pub(crate) fn mix_ppk_in_place(&self, keys: &mut Keys, ppk: &Secret) -> Result<()> {
        if ppk.expose().is_empty() {
            return Err(Error);
        }
        for k in [&mut keys.d, &mut keys.pi, &mut keys.pr] {
            let mut output = Zeroizing::new([0; 64]);
            let bytes = &mut output[..self.width()];
            self.expand(ppk, &[k.expose()], bytes)?;
            secret_bytes::copy(k.schedule_output(bytes.len())?, bytes);
        }
        Ok(())
    }
    fn followup_seed<'a>(&'a self, secrets: &'a [Secret]) -> Result<[&'a [u8]; 10]> {
        self.check_nonces()?;
        if secrets.len() > MAX_KEX_INPUTS || secrets.iter().any(|s| s.expose().is_empty()) {
            return Err(Error);
        }
        let mut parts = [&[][..]; 10];
        if let Some(first) = secrets.first() {
            parts[0] = first.expose()
        }
        parts[1] = self.ni;
        parts[2] = self.nr;
        for (part, secret) in parts[3..].iter_mut().zip(secrets.iter().skip(1)) {
            *part = secret.expose();
        }
        Ok(parts)
    }
    /// Call on the new SA parameters. The old PRF generates SKEYSEED.
    pub fn rekey(&self, old_prf: Prf, old_d: &Secret, secrets: KexInputs) -> Result<Keys> {
        let mut output = Keys::owned_output(self.width());
        self.rekey_into(old_prf, old_d, &secrets.0, &mut output, true)?;
        Ok(output)
    }
    pub(crate) fn rekey_traffic_into(
        &self,
        old_prf: Prf,
        old_d: &Secret,
        secrets: &[Secret],
        output: &mut Keys,
    ) -> Result<()> {
        output.retire_auth();
        self.rekey_into(old_prf, old_d, secrets, output, false)
    }

    fn rekey_into(
        &self,
        old_prf: Prf,
        old_d: &Secret,
        secrets: &[Secret],
        output: &mut Keys,
        include_auth: bool,
    ) -> Result<()> {
        if secrets.is_empty() {
            return Err(Error);
        }
        let seed = self.followup_seed(secrets)?;
        let mut skeyseed = Secret::empty();
        self.checked_prf(old_prf, old_d.expose(), &seed, &mut skeyseed)?;
        self.keys_into(&skeyseed, output, include_auth)?;
        if skeyseed.wipe_checked() {
            Ok(())
        } else {
            Err(Error)
        }
    }
    pub fn child(&self, d: &Secret, secrets: KexInputs) -> Result<Secret> {
        let mut output = Secret::owned_output(72);
        self.child_into(d, &secrets.0, &mut output)?;
        Ok(output)
    }
    pub(crate) fn child_into(
        &self,
        d: &Secret,
        secrets: &[Secret],
        output: &mut Secret,
    ) -> Result<()> {
        let seed = self.followup_seed(secrets)?;
        let mut output = ResetOnDrop::new(output);
        self.expand(d, &seed, output.value.schedule_output(72)?)?;
        output.committed = true;
        Ok(())
    }
}
fn copy_parts(parts: &[&[u8]], mut output: &mut [u8]) -> Result<usize> {
    let capacity = output.len();
    for part in parts {
        let (target, rest) = output.split_at_mut_checked(part.len()).ok_or(Error)?;
        secret_bytes::copy(target, part);
        output = rest;
    }
    Ok(capacity - output.len())
}

/// Owns the intermediate transcript in stable storage. Construct before
/// recording exchanges so moving the handle never moves populated slots.
#[derive(Default)]
pub struct IntAuth {
    state: Box<IntAuthState>,
}

struct IntAuthState {
    generations: [[Secret; 2]; 2],
    current: usize,
}
impl Default for IntAuthState {
    fn default() -> Self {
        Self {
            generations: std::array::from_fn(|_| [Secret::empty(), Secret::empty()]),
            current: 0,
        }
    }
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
        self.state.record(s, keys, request, response)
    }

    pub(crate) fn clear(&mut self) {
        *self.state = IntAuthState::default();
    }
}

impl IntAuthState {
    fn record(
        &mut self,
        s: &Schedule,
        keys: &Keys,
        request: Intermediate,
        response: Intermediate,
    ) -> Result<()> {
        let update = |m: Intermediate,
                      k: &Secret,
                      prev: &Secret,
                      flags: u8,
                      output: &mut Secret|
         -> Result<()> {
            let n = m.aad.len();
            if n < 32 || m.aad[18] != 43 || m.aad[19] & 0x28 != flags {
                return Err(Error);
            }
            let total =
                u32::try_from(n.checked_add(m.plaintext.len()).ok_or(Error)?).map_err(|_| Error)?;
            let sk = u16::try_from(4 + m.plaintext.len()).map_err(|_| Error)?;

            s.checked_prf(
                s.prf,
                k.expose(),
                &[
                    prev.expose(),
                    &m.aad[..24],
                    &total.to_be_bytes(),
                    &m.aad[28..n - 2],
                    &sk.to_be_bytes(),
                    m.plaintext,
                ],
                output,
            )
        };
        let [first, second] = &mut self.generations;
        let (previous, next) = if self.current == 0 {
            (first, second)
        } else {
            (second, first)
        };
        let mut next = ResetOnDrop::new(next);
        update(request, &keys.pi, &previous[0], 8, &mut next.value[0])?;
        update(response, &keys.pr, &previous[1], 32, &mut next.value[1])?;
        *previous = [Secret::empty(), Secret::empty()];
        self.current ^= 1;
        next.committed = true;
        Ok(())
    }

    fn recorded(&self) -> Option<(&Secret, &Secret)> {
        let [i, r] = &self.generations[self.current];
        (!i.expose().is_empty()).then_some((i, r))
    }
}

impl IntAuth {
    /// Supply the exact successful IKE_SA_INIT packet without transport markers,
    /// and the ID body including its type and reserved bytes. A wrong-width
    /// identity PRF output is rejected before allocating the signed octets.
    pub fn signed(
        &self,
        s: &Schedule,
        keys: &Keys,
        initiator: bool,
        init: &[u8],
        id: &[u8],
        auth_mid: u32,
    ) -> Result<Secret> {
        let (k, nonce) = if initiator {
            (&keys.pi, s.nr)
        } else {
            (&keys.pr, s.ni)
        };
        let mut mac = Secret::empty();
        s.checked_prf(s.prf, k.expose(), &[id], &mut mac)?;
        let message_id = auth_mid.to_be_bytes();
        let mut parts = [init, nonce, mac.expose(), &[], &[], &[]];
        if let Some((i, r)) = self.state.recorded() {
            parts[3..].copy_from_slice(&[i.expose(), r.expose(), &message_id]);
        }
        let mut output = Secret::owned_output(parts.iter().map(|part| part.len()).sum());
        copy_parts(&parts, output.expose_mut())?;
        Ok(output)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn signed_into(
        &self,
        s: &Schedule,
        keys: &Keys,
        initiator: bool,
        init: &[u8],
        id: &[u8],
        auth_mid: u32,
        output: &mut [u8],
    ) -> Result<usize> {
        let (k, nonce) = if initiator {
            (&keys.pi, s.nr)
        } else {
            (&keys.pr, s.ni)
        };
        let mut mac = Secret::empty();
        s.checked_prf(s.prf, k.expose(), &[id], &mut mac)?;
        if let Some((i, r)) = self.state.recorded() {
            copy_parts(
                &[
                    init,
                    nonce,
                    mac.expose(),
                    i.expose(),
                    r.expose(),
                    &auth_mid.to_be_bytes(),
                ],
                output,
            )
        } else {
            copy_parts(&[init, nonce, mac.expose()], output)
        }
    }
}
