//! Tunnel-mode ESP. Only the low 32 bits of the ESN are transmitted.
//! AAD contains SPI || ESN. The IV is either the full ESN (RFC 8750)
//! or eight explicit wire octets (RFC 4106 and RFC 7634).
use crate::{
    crypto::*,
    ike_fsm::{Action, Child, ChildInstall, DEFAULT_CHILD_CAPACITY, EspIv},
    wire::{Selector, visit_selectors},
};
use hmac::digest::block_api::secret_bytes;
use zeroize::{Zeroize, Zeroizing};

const HEADER: usize = 8;
const TAG: usize = 16;
const MAX_IP: usize = 40 + u16::MAX as usize;
const EXPLICIT_IV: usize = 8;
const MAX_ESP: usize = HEADER + EXPLICIT_IV + MAX_IP + 255 + 2 + TAG;

struct PacketOutput<'a> {
    bytes: &'a mut [u8],
    committed: bool,
}

impl PacketOutput<'_> {
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PacketOutput<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.bytes.zeroize();
        }
    }
}

#[derive(Default)]
struct Replay {
    top: u64,
    seen: u64,
}
impl Replay {
    // RFC 4303 Appendix A2.2, W=64. Never move the window before
    // authenticating the candidate sequence number.
    fn candidate(&self, low: u32) -> Result<u64> {
        let h = (self.top >> 32) as u32;
        let l = self.top as u32;
        let base = l.wrapping_sub(63);
        let high = if l >= 63 && low < base {
            h.checked_add(1).ok_or(Error)?
        } else if l < 63 && low >= base {
            h.checked_sub(1).ok_or(Error)?
        } else {
            h
        };
        let n = ((high as u64) << 32) | low as u64;
        if n == 0
            || (n <= self.top && (self.top - n >= 64 || self.seen & (1 << (self.top - n)) != 0))
        {
            return Err(Error);
        }
        Ok(n)
    }
    fn commit(&mut self, n: u64) {
        if n > self.top {
            let delta = n - self.top;
            self.seen = if delta >= 64 { 0 } else { self.seen << delta };
            self.top = n
        }
        self.seen |= 1 << (self.top - n);
    }
}
#[derive(Clone, Copy)]
pub struct Limits {
    pub soft_bytes: u64,
    pub hard_bytes: u64,
    pub soft_secs: u64,
    pub hard_secs: u64,
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Expiry {
    Soft(u32),
    Hard(u32),
}
struct Sa {
    inbound: u32,
    outbound: u32,
    send: TrafficKey,
    recv: TrafficKey,
    cipher: Cipher,
    iv: EspIv,
    local: SelectorSet,
    remote: SelectorSet,
    seq: u64,
    replay: Replay,
    created: u64,
    limits: Limits,
    bytes: u64,
    warned: bool,
    order: u64,
    active: bool,
}
struct Flow<'a> {
    from: &'a [u8],
    to: &'a [u8],
    proto: u8,
    ports: Option<(u16, u16)>,
    next: u8,
}
fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn flow(ip: &[u8]) -> Result<Flow<'_>> {
    let (from, to, proto, next, body) = match ip.first().ok_or(Error)? >> 4 {
        4 if ip[0] == 0x45
            && ip.len() >= 20
            && u16_at(ip, 2) as usize == ip.len()
            && u16_at(ip, 6) & 0xbfff == 0
            && !matches!(ip[9], 50 | 51) =>
        {
            (&ip[12..16], &ip[16..20], ip[9], 4, &ip[20..])
        }
        6 if ip.len() >= 40
            && u16_at(ip, 4) as usize + 40 == ip.len()
            && !matches!(
                ip[6],
                0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254
            ) =>
        {
            (&ip[8..24], &ip[24..40], ip[6], 41, &ip[40..])
        }
        _ => return Err(Error),
    };
    let ports = match proto {
        6 | 17 | 132 if body.len() >= 4 => Some((u16_at(body, 0), u16_at(body, 2))),
        1 | 58 if body.len() >= 2 => Some((u16_at(body, 0), u16_at(body, 0))),
        6 | 17 | 132 | 1 | 58 => return Err(Error),
        _ => None,
    };
    Ok(Flow {
        from,
        to,
        proto,
        ports,
        next,
    })
}
struct TrafficKey {
    key: Secret,
    salt: zeroize::Zeroizing<[u8; 4]>,
}
impl TrafficKey {
    fn empty() -> Self {
        Self {
            key: Secret::empty(),
            salt: zeroize::Zeroizing::new([0; 4]),
        }
    }

    fn clear(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
    }

    fn load(&mut self, material: &[u8]) -> Result<()> {
        let (key, salt) = material.split_at(32);
        self.key.set_inline(key)?;
        secret_bytes::copy(&mut *self.salt, salt);
        Ok(())
    }
}
#[derive(Clone, Copy, Default)]
struct PolicySelector {
    protocol: u8,
    start_port: u16,
    end_port: u16,
    start: [u8; 16],
    end: [u8; 16],
    width: usize,
    prefix: u32,
}
impl From<Selector<'_>> for PolicySelector {
    fn from(s: Selector<'_>) -> Self {
        let width = s.start.len();
        let mut start = [0; 16];
        let mut end = [0; 16];
        start[..width].copy_from_slice(s.start);
        end[..width].copy_from_slice(s.end);
        let mut prefix = 0;
        for (a, b) in s.start.iter().zip(s.end) {
            let same = (a ^ b).leading_zeros();
            prefix += same;
            if same != 8 {
                break;
            }
        }
        Self {
            protocol: s.protocol,
            start_port: s.start_port,
            end_port: s.end_port,
            start,
            end,
            width,
            prefix,
        }
    }
}
struct SelectorSet {
    entries: [PolicySelector; 255],
    len: usize,
}
impl SelectorSet {
    fn compile(bytes: &[u8]) -> Result<Self> {
        let mut result = Self {
            entries: [PolicySelector::default(); 255],
            len: 0,
        };
        visit_selectors(bytes, |selector| {
            result.entries[result.len] = PolicySelector::from(selector);
            result.len += 1;
        })
        .map_err(|_| Error)?;
        Ok(result)
    }
    fn as_slice(&self) -> &[PolicySelector] {
        &self.entries[..self.len]
    }
}
fn rank(ts: &[PolicySelector], ip: &[u8], proto: u8, port: Option<u16>) -> Option<(u32, u32, u32)> {
    ts.iter()
        .filter_map(|s| {
            if ip.len() != s.width
                || ip < &s.start[..s.width]
                || ip > &s.end[..s.width]
                || !(s.protocol == 0 || s.protocol == proto)
                || ((s.start_port, s.end_port) != (0, 65535)
                    && !port.is_some_and(|p| (s.start_port..=s.end_port).contains(&p)))
            {
                return None;
            }
            Some((
                s.prefix,
                u32::from(s.protocol != 0),
                u32::from(u16::MAX - (s.end_port - s.start_port)),
            ))
        })
        .max()
}
/// A single, oriented selector pair for pre-encryption routing.
/// Uses the same packet validation and port semantics as the SAD.
pub struct PacketPolicy(PolicySelector, PolicySelector);
impl PacketPolicy {
    pub fn new(source: &[u8], destination: &[u8]) -> Result<Self> {
        fn single(bytes: &[u8]) -> Result<PolicySelector> {
            let set = SelectorSet::compile(bytes)?;
            let [s] = set.as_slice() else {
                return Err(Error);
            };
            Ok(*s)
        }
        Ok(Self(single(source)?, single(destination)?))
    }
    pub fn permits(&self, packet: &[u8], outbound: bool) -> bool {
        let Ok(f) = flow(packet) else { return false };
        let (a, b) = if outbound {
            (&self.0, &self.1)
        } else {
            (&self.1, &self.0)
        };
        rank(
            std::slice::from_ref(a),
            f.from,
            f.proto,
            f.ports.map(|p| p.0),
        )
        .is_some()
            && rank(std::slice::from_ref(b), f.to, f.proto, f.ports.map(|p| p.1)).is_some()
    }
}

impl Sa {
    fn policy(&self, f: &Flow, tx: bool) -> Option<(u32, u32, u32, u64)> {
        let (src, dst) = if tx {
            (&self.local, &self.remote)
        } else {
            (&self.remote, &self.local)
        };
        let a = rank(src.as_slice(), f.from, f.proto, f.ports.map(|p| p.0))?;
        let b = rank(dst.as_slice(), f.to, f.proto, f.ports.map(|p| p.1))?;
        Some((a.0 + b.0, a.1 + b.1, a.2 + b.2, self.order))
    }
    fn iv_len(&self) -> usize {
        match self.iv {
            EspIv::Implicit => 0,
            EspIv::Explicit => EXPLICIT_IV,
        }
    }
    fn crypt(
        &self,
        p: &dyn Provider,
        tx: bool,
        n: u64,
        iv: &[u8; 8],
        data: &mut [u8],
    ) -> Result<()> {
        let (spi, sk) = if tx {
            (self.outbound, &self.send)
        } else {
            (self.inbound, &self.recv)
        };
        let mut aad = [0; 12];
        aad[..4].copy_from_slice(&spi.to_be_bytes());
        aad[4..].copy_from_slice(&n.to_be_bytes());
        let mut nonce = zeroize::Zeroizing::new([0; 12]);
        nonce[..4].copy_from_slice(&sk.salt[..]);
        nonce[4..].copy_from_slice(iv);
        p.aead_in_place(self.cipher, tx, &sk.key, &nonce, &aad, data)
    }
    fn expired(&self, now: u64) -> bool {
        self.bytes >= self.limits.hard_bytes
            || now.saturating_sub(self.created) >= self.limits.hard_secs
            || self.seq == u64::MAX
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        let next = self.bytes.checked_add(n as u64).ok_or(Error)?;
        if next > self.limits.hard_bytes {
            self.bytes = self.limits.hard_bytes;
            return Err(Error);
        }
        self.bytes = next;
        Ok(())
    }
}
/// Snapshot of one active Child in a session. Re-select after any SAD mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub tunnel: u8,
    pub inbound: u32,
    pub outbound: u32,
    pub generation: u64,
}

pub struct Plane<P = RustCrypto> {
    provider: P,
    sad: Vec<Option<Sa>>,
    ordered: Vec<(u32, usize)>,
    limit: usize,
    generation: u64,
}
impl<P: Provider> Plane<P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            sad: std::iter::repeat_with(|| None)
                .take(DEFAULT_CHILD_CAPACITY)
                .collect(),
            ordered: Vec::with_capacity(DEFAULT_CHILD_CAPACITY),
            limit: DEFAULT_CHILD_CAPACITY,
            generation: 0,
        }
    }
    pub fn with_capacity(provider: P, limit: usize) -> Result<Self> {
        let mut sad = Vec::new();
        sad.try_reserve_exact(limit).map_err(|_| Error)?;
        sad.resize_with(limit, || None);
        let mut ordered = Vec::new();
        ordered.try_reserve_exact(limit).map_err(|_| Error)?;
        Ok(Self {
            provider,
            sad,
            ordered,
            limit,
            generation: 0,
        })
    }
    fn lookup(&self, spi: u32) -> std::result::Result<usize, usize> {
        self.ordered.binary_search_by_key(&spi, |(id, _)| *id)
    }
    pub fn apply(&mut self, action: Action, now: u64, limits: Limits) -> Result<()> {
        match action {
            Action::InstallChildSa(c) => self.insert_owned(c, now, limits, false),
            Action::ActivateChildSa(spi) => {
                let index = self.lookup(spi).map_err(|_| Error)?;
                let sa = self.sad[self.ordered[index].1].as_mut().ok_or(Error)?;
                if sa.expired(now) {
                    return Err(Error);
                }
                sa.active = true;
                Ok(())
            }
            Action::DeleteChildSa(spi) => self.retire_child(spi).map(|_| ()),
            _ => Err(Error),
        }
    }
    /// Wipe an installed Child and verify its owned inline storage before reuse.
    /// Returns false if the SPI was already absent.
    pub fn retire_child(&mut self, spi: u32) -> Result<bool> {
        let Ok(index) = self.lookup(spi) else {
            return Ok(false);
        };
        let slot = self.remove_at(index);
        let sa = self.sad[slot].as_ref().ok_or(Error)?;
        if Self::slot_is_wiped(sa) {
            Ok(true)
        } else {
            Err(Error)
        }
    }
    fn slot_is_wiped(sa: &Sa) -> bool {
        [&sa.send, &sa.recv]
            .iter()
            .all(|key| key.key.inline_is_wiped() && **std::hint::black_box(&key.salt) == [0; 4])
    }

    /// Check that no installed Child remains and every previously used slot is wiped.
    pub fn is_erased(&self) -> bool {
        self.ordered.is_empty() && self.sad.iter().flatten().all(Self::slot_is_wiped)
    }
    fn remove_at(&mut self, index: usize) -> usize {
        let (_, slot) = self.ordered.remove(index);
        if let Some(sa) = self.sad[slot].as_mut() {
            // Keep the original key fields initialized and wiped in the free slot.
            sa.send.clear();
            sa.recv.clear();
            sa.active = false;
            sa.inbound = 0;
        }
        slot
    }
    /// Stage a Child SA directly from borrowed IKE delivery.
    pub fn stage(&mut self, child: ChildInstall<'_>, now: u64, limits: Limits) -> Result<()> {
        self.insert(&child, now, limits, false)
    }
    /// Install a pre-established SA. For FSM actions use stage or apply.
    pub fn install(&mut self, c: Child, now: u64, limits: Limits) -> Result<()> {
        self.insert_owned(c, now, limits, true)
    }
    fn insert_owned(&mut self, c: Child, now: u64, limits: Limits, active: bool) -> Result<()> {
        self.insert(
            &ChildInstall {
                inbound: c.inbound,
                outbound: c.outbound,
                cipher: c.cipher,
                iv: c.iv,
                initiator: c.initiator,
                keymat: c.keymat.as_secret(),
                tsi: &c.tsi,
                tsr: &c.tsr,
            },
            now,
            limits,
            active,
        )
    }
    fn insert(
        &mut self,
        c: &ChildInstall<'_>,
        now: u64,
        limits: Limits,
        active: bool,
    ) -> Result<()> {
        if c.inbound < 256
            || c.outbound < 256
            || self.ordered.len() >= self.limit
            || limits.soft_secs >= limits.hard_secs
            || limits.soft_bytes >= limits.hard_bytes
            || c.keymat.expose().len() != 72
        {
            return Err(Error);
        }
        let Err(index) = self.lookup(c.inbound) else {
            return Err(Error);
        };
        let tsi = SelectorSet::compile(c.tsi)?;
        let tsr = SelectorSet::compile(c.tsr)?;
        let (i, r) = c.keymat.expose().split_at(36);
        let (send, recv, local, remote) = if c.initiator {
            (i, r, tsi, tsr)
        } else {
            (r, i, tsr, tsi)
        };
        self.generation = self.generation.checked_add(1).ok_or(Error)?;
        let slot = self
            .sad
            .iter()
            .position(|entry| entry.as_ref().is_none_or(|sa| sa.inbound == 0))
            .ok_or(Error)?;
        let mut destination = ResetOnDrop::new(&mut self.sad[slot]);
        let sa = destination.value.insert(Sa {
            inbound: c.inbound,
            outbound: c.outbound,
            send: TrafficKey::empty(),
            recv: TrafficKey::empty(),
            cipher: c.cipher,
            iv: c.iv,
            local,
            remote,
            seq: 0,
            replay: Replay::default(),
            created: now,
            limits,
            bytes: 0,
            warned: false,
            order: self.generation,
            active,
        });
        sa.send.load(send)?;
        sa.recv.load(recv)?;
        self.ordered.insert(index, (c.inbound, slot));
        destination.committed = true;
        Ok(())
    }
    pub fn poll(&mut self, now: u64) -> Vec<Expiry> {
        let mut events = vec![];
        self.poll_with(now, |expiry| events.push(expiry));
        events
    }
    pub fn poll_with(&mut self, now: u64, emit: impl FnMut(Expiry)) {
        let _ = self.poll_checked_with(now, emit);
    }

    /// Emit a hard expiration only after the retired storage passes its wipe check.
    pub fn poll_checked_with(&mut self, now: u64, mut emit: impl FnMut(Expiry)) -> Result<()> {
        let mut index = 0;
        while let Some(&(spi, slot)) = self.ordered.get(index) {
            let Some(sa) = self.sad[slot].as_mut() else {
                break;
            };
            if sa.expired(now) {
                let slot = self.remove_at(index);
                if !Self::slot_is_wiped(self.sad[slot].as_ref().ok_or(Error)?) {
                    return Err(Error);
                }
                emit(Expiry::Hard(spi));
                continue;
            }
            if !sa.warned
                && (sa.bytes >= sa.limits.soft_bytes
                    || now.saturating_sub(sa.created) >= sa.limits.soft_secs)
            {
                sa.warned = true;
                emit(Expiry::Soft(spi));
            }
            index += 1;
        }
        Ok(())
    }
    pub fn protect(&mut self, ip: &[u8], now: u64) -> Result<Vec<u8>> {
        let mut packet = Zeroizing::new(vec![0; protected_len(ip.len())? + EXPLICIT_IV]);
        let length = self.protect_into(ip, now, &mut packet)?;
        packet.truncate(length);
        Ok(std::mem::take(&mut *packet))
    }

    /// Write an ESP packet into caller-owned storage and return its length.
    /// A buffer of `ip.len() + 37` bytes fits either IV mode.
    /// After output starts, an error or unwind wipes the used region.
    pub fn protect_into(&mut self, ip: &[u8], now: u64, output: &mut [u8]) -> Result<usize> {
        self.protect_into_matching(ip, now, output, |_| true)
    }

    /// Resolve matching active SAs within one host routing domain.
    /// The owner maps local SPIs to policy IDs, excluding other interfaces.
    /// Distinct matching policies fail closed. During rekey the newest
    /// activated generation wins. Never fall back on an expired winner.
    pub fn select_outbound(
        &self,
        ip: &[u8],
        now: u64,
        owner: impl Fn(u32) -> Option<u8>,
    ) -> Result<Outbound> {
        let f = flow(ip)?;
        let mut chosen: Option<(u8, &Sa)> = None;
        for s in self.sad.iter().flatten().filter(|s| s.active) {
            let Some(id) = owner(s.inbound) else { continue };
            if s.policy(&f, true).is_none() {
                continue;
            }
            if let Some((prior, old)) = chosen {
                if prior != id {
                    return Err(Error);
                }
                if old.order > s.order {
                    continue;
                }
            }
            chosen = Some((id, s));
        }
        let (tunnel, sa) = chosen.ok_or(Error)?;
        if sa.expired(now) {
            return Err(Error);
        }
        Ok(Outbound {
            tunnel,
            inbound: sa.inbound,
            outbound: sa.outbound,
            generation: sa.order,
        })
    }

    /// Restrict candidate SAs by local inbound SPI before charging bytes or sequence numbers.
    pub fn protect_into_matching(
        &mut self,
        ip: &[u8],
        now: u64,
        output: &mut [u8],
        eligible: impl Fn(u32) -> bool,
    ) -> Result<usize> {
        let base_length = protected_len(ip.len())?;
        let f = flow(ip)?;
        let s = self
            .sad
            .iter_mut()
            .flatten()
            .filter(|s| s.active && eligible(s.inbound))
            .filter_map(|s| Some((s.policy(&f, true)?, s)))
            .max_by_key(|x| x.0)
            .ok_or(Error)?
            .1;
        if s.expired(now) {
            return Err(Error);
        }
        let body_start = HEADER + s.iv_len();
        let length = base_length + s.iv_len();
        let packet = output.get_mut(..length).ok_or(Error)?;
        s.charge(ip.len())?;
        // Burn the sequence number before calling the provider.
        s.seq += 1;
        let output = PacketOutput {
            bytes: packet,
            committed: false,
        };
        output.bytes[..4].copy_from_slice(&s.outbound.to_be_bytes());
        output.bytes[4..HEADER].copy_from_slice(&(s.seq as u32).to_be_bytes());
        let iv = s.seq.to_be_bytes();
        if s.iv == EspIv::Explicit {
            output.bytes[HEADER..body_start].copy_from_slice(&iv);
        }
        let body = &mut output.bytes[body_start..];
        body[..ip.len()].copy_from_slice(ip);
        let trailer = body.len() - TAG - 2;
        let pad = trailer - ip.len();
        for (offset, byte) in body[ip.len()..trailer].iter_mut().enumerate() {
            *byte = (offset + 1) as u8;
        }
        body[trailer..trailer + 2].copy_from_slice(&[pad as u8, f.next]);
        s.crypt(&self.provider, true, s.seq, &iv, body)?;
        output.commit();
        Ok(length)
    }

    pub fn unprotect(&mut self, packet: &[u8], now: u64) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new(vec![0; protected_body(packet)?.len()]);
        let length = self.unprotect_into(packet, now, &mut plain)?;
        plain.truncate(length);
        Ok(std::mem::take(&mut *plain))
    }

    /// The scratch region must fit the packet body including the 16-byte tag
    /// (packet length minus the header and any explicit IV). Returns the inner IP length.
    /// After output starts, an error or unwind wipes the used region.
    pub fn unprotect_into(&mut self, packet: &[u8], now: u64, output: &mut [u8]) -> Result<usize> {
        let body = protected_body(packet)?;
        let spi = u32::from_be_bytes(packet[..4].try_into().map_err(|_| Error)?);
        let index = self.lookup(spi).map_err(|_| Error)?;
        let s = self.sad[self.ordered[index].1].as_mut().ok_or(Error)?;
        if s.expired(now) {
            return Err(Error);
        }
        let low = u32::from_be_bytes(packet[4..HEADER].try_into().map_err(|_| Error)?);
        let n = s.replay.candidate(low)?;
        let (wire_iv, body) = body.split_at_checked(s.iv_len()).ok_or(Error)?;
        if body.len() < TAG + 4 {
            return Err(Error);
        }
        let iv = if s.iv == EspIv::Explicit {
            wire_iv.try_into().map_err(|_| Error)?
        } else {
            n.to_be_bytes()
        };
        let plain = output.get_mut(..body.len()).ok_or(Error)?;
        let output = PacketOutput {
            bytes: plain,
            committed: false,
        };
        output.bytes.copy_from_slice(body);
        s.crypt(&self.provider, false, n, &iv, output.bytes)?;
        let length = validate_inner(s, &output.bytes[..body.len() - TAG])?;
        output.bytes[length..].zeroize();
        s.replay.commit(n);
        output.commit();
        Ok(length)
    }
}

fn protected_len(inner: usize) -> Result<usize> {
    if inner > MAX_IP {
        return Err(Error);
    }
    Ok(HEADER + (inner + 2).next_multiple_of(4) + TAG)
}
fn protected_body(packet: &[u8]) -> Result<&[u8]> {
    if !(HEADER + TAG + 4..=MAX_ESP).contains(&packet.len()) || !packet.len().is_multiple_of(4) {
        return Err(Error);
    }
    Ok(&packet[HEADER..])
}
fn validate_inner(sa: &mut Sa, plaintext: &[u8]) -> Result<usize> {
    let (body, [pad, next]) = plaintext.split_last_chunk::<2>().ok_or(Error)?;
    let length = body.len().checked_sub(*pad as usize).ok_or(Error)?;
    if !body[length..].iter().copied().eq(1..=*pad) {
        return Err(Error);
    }
    let f = flow(&body[..length])?;
    if *next != f.next || sa.policy(&f, false).is_none() {
        return Err(Error);
    }
    sa.charge(length)?;
    Ok(length)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollover() {
        let mut w = Replay {
            top: u32::MAX as u64 - 1,
            seen: 1,
        };
        let n = w.candidate(0).unwrap();
        assert_eq!(n, 1 << 32);
        w.commit(n);
        assert!(w.candidate(0).is_err());
        let older = w.candidate(u32::MAX).unwrap();
        assert_eq!(older, n - 1);
        w.commit(older);
        assert!(w.candidate(u32::MAX).is_err());
    }
}

#[cfg(test)]
#[path = "esp_lifecycle_tests.rs"]
mod lifecycle;
