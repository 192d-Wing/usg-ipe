//! RFC 7296 §§2.7–2.9. One configured ID per selector pair, scoped to a Peer.
use super::*;

pub const MAX_TUNNELS: usize = 32;
pub struct TunnelPolicy {
    pub tsi: Vec<u8>,
    pub tsr: Vec<u8>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Binding {
    pub(super) index: u8,
    // Optional narrowed single IPv4/IPv6 selector on each side.
    pub(super) i: Bytes<44>,
    pub(super) r: Bytes<44>,
}

impl Binding {
    pub(super) fn pair<'a>(
        &'a self,
        c: &'a Config,
        extra: &'a [TunnelPolicy],
    ) -> (&'a [u8], &'a [u8]) {
        if !self.i.is_empty() {
            return (&self.i, &self.r);
        }
        if self.index == 0 {
            return (&c.tsi, &c.tsr);
        }
        let p = &extra[usize::from(self.index) - 1];
        (&p.tsi, &p.tsr)
    }
}

fn single(bytes: &[u8]) -> Result<wire::Selector<'_>> {
    ensure(bytes.first() == Some(&1))?;
    let mut parsed = None;
    wire::visit_selectors(bytes, |s| parsed = Some(s)).map_err(|_| Error)?;
    parsed.ok_or(Error)
}

fn compatible(pair: (&[u8], &[u8])) -> Result<()> {
    let i = single(pair.0)?;
    let r = single(pair.1)?;
    ensure(
        i.start.len() == r.start.len()
            && (i.protocol == 0 || r.protocol == 0 || i.protocol == r.protocol),
    )
}

fn intersect(policy: &[u8], offer: &[u8]) -> Result<Bytes<44>> {
    let a = single(policy)?;
    let b = single(offer)?;
    ensure(a.start.len() == b.start.len())?;
    let protocol = match (a.protocol, b.protocol) {
        (0, p) | (p, 0) => p,
        (x, y) if x == y => x,
        _ => return Err(Error),
    };
    let lo = a.start.max(b.start);
    let hi = a.end.min(b.end);
    let first = a.start_port.max(b.start_port);
    let last = a.end_port.min(b.end_port);
    ensure(lo <= hi && first <= last)?;
    let mut result = Bytes::from_slice(policy)?;
    result.data[1..4].fill(0);
    result.data[5] = protocol;
    result.data[8..10].copy_from_slice(&first.to_be_bytes());
    result.data[10..12].copy_from_slice(&last.to_be_bytes());
    let mid = 12 + lo.len();
    result.data[12..mid].copy_from_slice(lo);
    result.data[mid..result.len].copy_from_slice(hi);
    Ok(result)
}

impl Peer {
    /// As handle_with, but supply the stable local policy index on Install.
    pub fn handle_bound(
        &mut self,
        event: Event<'_>,
        mut emit: impl FnMut(Delivery<'_>, Option<u8>),
    ) -> Result<()> {
        self.0.deliver(event, |d, _, id| {
            emit(d, id);
            Ok(())
        })
    }

    /// Config::tsi/tsr remains ID 0. Additional IDs are 1..=extra.len().
    /// Install once before INIT. Narrowing requires one selector per side.
    pub fn set_tunnels(&mut self, extra: Vec<TunnelPolicy>, narrow: bool) -> Result<()> {
        let peer = &mut self.0;
        ensure(peer.stage == Stage::Idle && extra.len() < MAX_TUNNELS)?;
        for n in 0..=extra.len() {
            let binding = Binding {
                index: n as u8,
                ..Default::default()
            };
            let pair = binding.pair(&peer.c, &extra);
            for bytes in [pair.0, pair.1] {
                ensure(bytes.len() <= u16::MAX as usize)?;
                wire::visit_selectors(bytes, |_| {}).map_err(|_| Error)?;
                if narrow {
                    single(bytes)?;
                }
            }
            if narrow || (pair.0[0] == 1 && pair.1[0] == 1) {
                compatible(pair)?
            }
            for earlier in 0..n {
                let old = Binding {
                    index: earlier as u8,
                    ..Default::default()
                };
                ensure(pair != old.pair(&peer.c, &extra))?;
            }
        }
        peer.extra = extra;
        peer.narrow = narrow;
        Ok(())
    }

    pub fn tunnel_for_spi(&self, inbound: u32) -> Option<u8> {
        self.0
            .children
            .iter()
            .find(|x| x.local == inbound)
            .map(|x| x.binding.index)
    }

    /// Offer and accept the two approved suites, preferring standalone ML-KEM.
    /// The second KE is allowed only with both suites enabled.
    pub fn offer_both(&mut self) -> Result<()> {
        ensure(self.0.stage == Stage::Idle && self.0.c.groups == [Group::Kem1024])?;
        self.0.both = true;
        self.0.c.groups.try_reserve(1).map_err(|_| Error)?;
        Ok(())
    }
    pub fn negotiated_groups(&self) -> Option<&[Group]> {
        (self.0.sa.r != 0).then_some(&self.0.c.groups)
    }
    pub fn rotate_cookie(&mut self, key: Secret) -> Result<()> {
        ensure(!self.0.initiator && self.0.stage == Stage::Idle && key.expose().len() >= 32)?;
        self.0.c.cookie_key = key;
        Ok(())
    }
}

impl PeerState {
    pub(super) fn selectors(&self, b: &mut Bodies) -> Result<()> {
        let (i, r) = self.binding.pair(&self.c, &self.extra);
        b.push(44, &[i])?;
        b.push(45, &[r])
    }

    pub(super) fn select_pair(
        &self,
        p: Payloads<'_>,
        old: Option<InstalledChild>,
    ) -> Result<Binding> {
        let pair = (one(p, 44)?, one(p, 45)?);
        // Rekey preserves the installed scope, including prior narrowing.
        if let Some(target) = old.map(|x| x.binding).or_else(|| {
            self.pending
                .replace
                .filter(|_| self.initiator)
                .map(|_| self.binding)
        }) {
            ensure(pair == target.pair(&self.c, &self.extra))?;
            return Ok(target);
        }
        let mut selected = None;
        for n in 0..=self.extra.len() {
            if self.initiator && n != usize::from(self.binding.index) {
                continue;
            }
            let mut candidate = Binding {
                index: n as u8,
                ..Default::default()
            };
            let allowed = candidate.pair(&self.c, &self.extra);
            if pair != allowed {
                if !self.narrow {
                    continue;
                }
                let (Ok(i), Ok(r)) = (intersect(allowed.0, pair.0), intersect(allowed.1, pair.1))
                else {
                    continue;
                };
                if self.initiator {
                    ensure(pair == (&*i, &*r))?
                }
                candidate.i = i;
                candidate.r = r;
            }
            if self.narrow && compatible(candidate.pair(&self.c, &self.extra)).is_err() {
                continue;
            }
            ensure(selected.is_none())?;
            selected = Some(candidate)
        }
        selected.ok_or(Error)
    }
}

const PURE: &[Group] = &[Group::Kem1024];
const HYBRID: &[Group] = &[Group::P384, Group::Kem1024];

impl PeerState {
    pub(super) fn push_init(&self, b: &mut Bodies) -> Result<()> {
        let mut bytes = [0; 224];
        let choices: &[&[Group]] = if self.initiator && self.both {
            &[PURE, HYBRID]
        } else {
            &[&self.c.groups]
        };
        let mut used = 0;
        for (i, groups) in choices.iter().enumerate() {
            let (t, n) = self.c.transforms_for(true, true, EspIv::Explicit, groups);
            let number = if self.initiator {
                1 + i as u8
            } else {
                self.proposal
            };
            used += wire::encode_proposal_into(
                number,
                1,
                &[],
                &t[..n],
                i + 1 < choices.len(),
                &mut bytes[used..],
            )
            .map_err(|_| Error)?;
        }
        b.push(33, &[&bytes[..used]])
    }

    pub(super) fn choose_init(&mut self, p: Payloads<'_>) -> Result<()> {
        let mut count = 0;
        let mut selected = None;
        let suites: &[&[Group]] = if self.both {
            &[PURE, HYBRID]
        } else {
            &[&self.c.groups]
        };
        wire::visit_proposals(one(p, 33)?, |number, proto, spi, got| {
            count += 1;
            if proto != 1 || !spi.is_empty() || count > 16 {
                return;
            }
            for (rank, groups) in suites.iter().enumerate() {
                if self.initiator && (number as usize != rank + 1 || self.c.groups != *groups) {
                    continue;
                }
                let (expected, n) = self.c.transforms_for(true, true, EspIv::Explicit, groups);
                if accepts(&got, &expected[..n], self.initiator)
                    && selected.is_none_or(|(prior, _)| rank < prior)
                {
                    selected = Some((rank, number));
                }
            }
        })
        .map_err(|_| Error)?;
        let (rank, number) = selected.ok_or(Error)?;
        ensure(
            count <= 16
                && if self.initiator {
                    count == 1
                } else {
                    number as usize <= count
                },
        )?;
        self.proposal = number;
        if self.both && !self.initiator {
            self.c.groups.clear();
            self.c
                .groups
                .extend_from_slice(if rank == 0 { PURE } else { HYBRID });
        }
        Ok(())
    }
}

impl Peer {
    /// A local, pre-INIT hint for a known hybrid-only remote. The complete
    /// pure-first list remains intact. No network event changes this choice.
    pub fn initial_hybrid_ke(&mut self) -> Result<()> {
        ensure(self.0.initiator && self.0.stage == Stage::Idle && self.0.both)?;
        self.0.c.groups.clear();
        self.0.c.groups.extend_from_slice(HYBRID);
        Ok(())
    }
}

// RFC 7296 §3.3.6: alternatives within a transform type are OR,
// different types are AND. Never merge transforms across proposals.
pub(super) fn accepts(
    got: &wire::Transforms<'_>,
    expected: &[Transform<'_>],
    response: bool,
) -> bool {
    let count = got.iter().count();
    count <= 32
        && (!response || count == expected.len())
        && got
            .iter()
            .all(|t| expected.iter().any(|e| e.kind == t.kind))
        && expected.iter().all(|e| got.iter().any(|t| t == *e))
}
