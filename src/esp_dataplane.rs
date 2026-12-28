//! Tunnel-mode ESP. Only the low 32 bits of the ESN are transmitted.
//! AAD contains SPI || ESN. The implicit IV is the full ESN (RFC 8750).
use crate::{
    crypto::*,
    ike_fsm::{Action, Child},
    wire::selectors,
};
use std::collections::BTreeMap;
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
    send: Secret,
    recv: Secret,
    cipher: Cipher,
    local: Vec<u8>,
    remote: Vec<u8>,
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
        4 if ip.len() >= 20
            && u16_at(ip, 2) as usize == ip.len()
            && u16_at(ip, 6) & 0x3fff == 0 =>
        {
            let off = (ip[0] & 15) as usize * 4;
            if off < 20 {
                return Err(Error);
            }
            (
                &ip[12..16],
                &ip[16..20],
                ip[9],
                4,
                ip.get(off..).ok_or(Error)?,
            )
        }
        6 if ip.len() >= 40
            && u16_at(ip, 4) as usize + 40 == ip.len()
            && !matches!(ip[6], 0 | 43 | 44 | 60) =>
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
fn rank(ts: &[u8], ip: &[u8], proto: u8, port: Option<u16>) -> Option<(u32, u32, u32)> {
    selectors(ts)
        .ok()?
        .iter()
        .filter_map(|s| {
            if ip.len() != s.start.len()
                || ip < s.start
                || ip > s.end
                || !(s.protocol == 0 || s.protocol == proto)
            {
                return None;
            }
            if (s.start_port, s.end_port) != (0, 65535)
                && !port.is_some_and(|p| p >= s.start_port && p <= s.end_port)
            {
                return None;
            }
            let prefix = s
                .start
                .iter()
                .zip(s.end)
                .map(|(a, b)| (a ^ b).leading_zeros())
                .scan(false, |done, n| {
                    if *done {
                        return None;
                    }
                    *done = n != 8;
                    Some(n)
                })
                .sum();
            Some((
                prefix,
                u32::from(s.protocol != 0),
                65535 - (s.end_port - s.start_port) as u32,
            ))
        })
        .max()
}
impl Sa {
    fn policy(&self, f: &Flow, tx: bool) -> Option<(u32, u32, u32, u64)> {
        let (src, dst) = if tx {
            (&self.local, &self.remote)
        } else {
            (&self.remote, &self.local)
        };
        let a = rank(src, f.from, f.proto, f.ports.map(|p| p.0))?;
        let b = rank(dst, f.to, f.proto, f.ports.map(|p| p.1))?;
        Some((a.0 + b.0, a.1 + b.1, a.2 + b.2, self.order))
    }
    fn crypt(&self, p: &dyn Provider, tx: bool, n: u64, data: &[u8]) -> Result<Vec<u8>> {
        let (spi, sk) = if tx {
            (self.outbound, &self.send)
        } else {
            (self.inbound, &self.recv)
        };
        let mut aad = [0; 12];
        aad[..4].copy_from_slice(&spi.to_be_bytes());
        aad[4..].copy_from_slice(&n.to_be_bytes());
        let mut nonce = aad;
        nonce[..4].copy_from_slice(&sk.expose()[32..]);
        p.aead(
            self.cipher,
            tx,
            &Secret::new(&sk.expose()[..32]),
            &nonce,
            &aad,
            data,
        )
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
pub struct Plane<P = RustCrypto> {
    provider: P,
    sad: BTreeMap<u32, Sa>,
    generation: u64,
}
impl<P: Provider> Plane<P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            sad: BTreeMap::new(),
            generation: 0,
        }
    }
    pub fn apply(&mut self, action: Action, now: u64, limits: Limits) -> Result<()> {
        match action {
            Action::InstallChildSa(c) => self.insert(c, now, limits, false),
            Action::ActivateChildSa(spi) => {
                let sa = self.sad.get_mut(&spi).ok_or(Error)?;
                if sa.expired(now) {
                    return Err(Error);
                }
                sa.active = true;
                Ok(())
            }
            Action::DeleteChildSa(spi) => {
                self.sad.remove(&spi);
                Ok(())
            }
            _ => Err(Error),
        }
    }
    /// Install a pre-established SA. For FSM actions use apply, then report Installed.
    pub fn install(&mut self, c: Child, now: u64, limits: Limits) -> Result<()> {
        self.insert(c, now, limits, true)
    }
    fn insert(&mut self, c: Child, now: u64, limits: Limits, active: bool) -> Result<()> {
        if c.inbound < 256
            || c.outbound < 256
            || self.sad.contains_key(&c.inbound)
            || limits.soft_secs >= limits.hard_secs
            || limits.soft_bytes >= limits.hard_bytes
            || c.keymat.expose().len() != 72
        {
            return Err(Error);
        }
        selectors(&c.tsi).map_err(|_| Error)?;
        selectors(&c.tsr).map_err(|_| Error)?;
        let (i, r) = c.keymat.expose().split_at(36);
        let (send, recv, local, remote) = if c.initiator {
            (i, r, c.tsi, c.tsr)
        } else {
            (r, i, c.tsr, c.tsi)
        };
        self.generation = self.generation.checked_add(1).ok_or(Error)?;
        self.sad.insert(
            c.inbound,
            Sa {
                inbound: c.inbound,
                outbound: c.outbound,
                send: Secret::new(send),
                recv: Secret::new(recv),
                cipher: c.cipher,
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
            },
        );
        Ok(())
    }
    pub fn poll(&mut self, now: u64) -> Vec<Expiry> {
        let mut events = vec![];
        self.sad.retain(|spi, s| {
            if s.expired(now) {
                events.push(Expiry::Hard(*spi));
                return false;
            }
            if !s.warned
                && (s.bytes >= s.limits.soft_bytes
                    || now.saturating_sub(s.created) >= s.limits.soft_secs)
            {
                events.push(Expiry::Soft(*spi));
                s.warned = true
            }
            true
        });
        events
    }
    pub fn protect(&mut self, ip: &[u8], now: u64) -> Result<Vec<u8>> {
        let f = flow(ip)?;
        let s = self
            .sad
            .values_mut()
            .filter(|s| s.active)
            .filter_map(|s| Some((s.policy(&f, true)?, s)))
            .max_by_key(|x| x.0)
            .ok_or(Error)?
            .1;
        if s.expired(now) {
            return Err(Error);
        }
        let pad = (4 - (ip.len() + 2) % 4) % 4;
        let mut plain = ip.to_vec();
        plain.extend(1..=pad as u8);
        plain.extend([pad as u8, f.next]);
        s.charge(ip.len())?;
        s.seq += 1;
        let mut packet = s.outbound.to_be_bytes().to_vec();
        packet.extend((s.seq as u32).to_be_bytes());
        packet.extend(s.crypt(&self.provider, true, s.seq, &plain)?);
        Ok(packet)
    }
    pub fn unprotect(&mut self, packet: &[u8], now: u64) -> Result<Vec<u8>> {
        if packet.len() < 28 || !packet.len().is_multiple_of(4) {
            return Err(Error);
        }
        let spi = u32::from_be_bytes(packet[..4].try_into().map_err(|_| Error)?);
        let s = self.sad.get_mut(&spi).ok_or(Error)?;
        if s.expired(now) {
            return Err(Error);
        }
        let n = s.replay.candidate(u32::from_be_bytes(
            packet[4..8].try_into().map_err(|_| Error)?,
        ))?;
        let mut plain = s.crypt(&self.provider, false, n, &packet[8..])?;
        let next = plain.pop().ok_or(Error)?;
        let pad = plain.pop().ok_or(Error)?;
        let len = plain.len().checked_sub(pad as usize).ok_or(Error)?;
        if !plain[len..].iter().copied().eq(1..=pad) {
            return Err(Error);
        }
        plain.truncate(len);
        let f = flow(&plain)?;
        if next != f.next || s.policy(&f, false).is_none() {
            return Err(Error);
        }
        s.charge(len)?;
        s.replay.commit(n);
        Ok(plain)
    }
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
