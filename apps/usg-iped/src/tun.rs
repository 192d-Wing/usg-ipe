//! Bounded layer-3 forwarding. No plaintext is queued across scheduler turns.
use super::*;
use network::Link;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
};
use usg_ipe::esp_dataplane::PacketPolicy;
use zeroize::{Zeroize, Zeroizing};

const DEVICE: &str = "TUN unavailable";
struct Rule {
    slot: usize,
    tunnel: u8,
    mtu: usize,
    policy: PacketPolicy,
}
struct Interface {
    file: File,
    rules: Vec<Rule>,
}
pub struct Devices {
    interfaces: Vec<Interface>,
    index: Vec<Vec<usize>>,
}
impl Interface {
    fn select(&self, packet: &[u8], outbound: bool) -> Option<&Rule> {
        let mut hits = self
            .rules
            .iter()
            .filter(|r| r.policy.permits(packet, outbound));
        let rule = hits.next()?;
        (hits.next().is_none() && packet.len() <= rule.mtu).then_some(rule)
    }
}
impl Devices {
    pub(in crate::config) fn compile(
        cfg: &Config,
        mut open: impl FnMut(usize) -> Check<File>,
    ) -> Check<Self> {
        let mut map = BTreeMap::new();
        let mut index = Vec::new();
        for (slot, p) in cfg.peers.iter().enumerate() {
            index.push(vec![0; p.tunnels.len()]);
            for (n, t) in p.tunnels.iter().enumerate() {
                let (a, b) = t.selectors()?;
                let policy = PacketPolicy::new(&a, &b).map_err(|_| "invalid traffic selector")?;
                map.entry(&t.interface).or_insert_with(Vec::new).push(Rule {
                    slot,
                    tunnel: n as u8,
                    mtu: t.mtu.into(),
                    policy,
                });
            }
        }
        let mut interfaces = Vec::with_capacity(map.len());
        for (i, rules) in map.into_values().enumerate() {
            for r in &rules {
                index[r.slot][usize::from(r.tunnel)] = i;
            }
            interfaces.push(Interface {
                file: open(i)?,
                rules,
            });
        }
        Ok(Self { interfaces, index })
    }

    pub(super) fn deliver(&self, slot: usize, tunnel: u8, packet: &[u8]) -> Check<bool> {
        let i = self
            .index
            .get(slot)
            .and_then(|v| v.get(usize::from(tunnel)))
            .ok_or(STALE)?;
        let interface = &self.interfaces[*i];
        let Some(rule) = interface.select(packet, false) else {
            return Ok(false);
        };
        if (rule.slot, rule.tunnel) != (slot, tunnel) {
            return Ok(false);
        }
        match (&interface.file).write(packet) {
            Ok(n) if n == packet.len() => Ok(true),
            Err(e) if transient(&e) => Ok(false),
            _ => Err(DEVICE),
        }
    }
}
fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

pub struct Pump {
    devices: Rc<Devices>,
    plain: Zeroizing<Vec<u8>>,
    ciphertext: Vec<u8>,
    cursor: usize,
}
impl Pump {
    pub(in crate::config) fn install(registry: &mut Registry, devices: Devices) -> Self {
        let devices = Rc::new(devices);
        registry.devices = Some(devices.clone());
        Self {
            devices,
            plain: Zeroizing::new(vec![0; 9001]),
            ciphertext: vec![0; 9100],
            cursor: 0,
        }
    }
    /// One packet per interface, at most 16 interfaces per turn.
    pub fn poll(&mut self, registry: &mut Registry, links: &mut [Option<Link>]) -> Check<()> {
        if registry.draining {
            return Ok(());
        }
        let count = self.devices.interfaces.len();
        for _ in 0..count.min(16) {
            let interface = &self.devices.interfaces[self.cursor];
            self.cursor = (self.cursor + 1) % count;
            let result = (&interface.file).read(&mut self.plain);
            match result {
                Ok(0) => return Err(DEVICE),
                Ok(n) => {
                    let packet = &self.plain[..n];
                    if let Some(rule) = interface.select(packet, true)
                        && let Some(Some(link)) = links.get_mut(rule.slot)
                    {
                        forward(registry, link, rule, packet, &mut self.ciphertext);
                    }
                    self.plain[..n].zeroize();
                }
                Err(e) if transient(&e) => (),
                Err(_) => {
                    self.plain.as_mut_slice().zeroize();
                    return Err(DEVICE);
                }
            }
        }
        Ok(())
    }
}

fn forward(r: &mut Registry, link: &mut Link, rule: &Rule, packet: &[u8], out: &mut [u8]) {
    if !link.connected() {
        return;
    }
    let key = link.key();
    let now = r.now_ms / 1000;
    let Ok(e) = r.entry(key) else { return };
    if rule.slot != key.slot || e.host.closed || e.host.interrupted {
        return;
    }
    let result = {
        let routes = e.host.routes.borrow();
        // Interface selection already rejected conflicting configured
        // rules, even if the other tunnel has no installed SA.
        let Ok(active) = e.host.plane.select_outbound(packet, now, |spi| {
            routes
                .iter()
                .find(|route| route.owner == key && route.spi == spi && route.tunnel == rule.tunnel)
                .map(|r| r.tunnel)
        }) else {
            return;
        };
        e.host
            .plane
            .protect_into_matching(packet, now, out, |spi| spi == active.inbound)
    };
    if let Ok(n) = result
        && link.send_esp(r, &out[..n]).is_err()
    {
        // A hard socket error retires just this generation. Backpressure drops the packet.
        let _ = r.remove(key);
    }
}
