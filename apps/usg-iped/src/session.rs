//! Bounded session scheduler. The outer adapter owns sockets and the clock.
#[path = "network.rs"]
pub mod network;
#[path = "tun.rs"]
pub mod tun;
use super::{Check, Config, Role, Transport, Tunnel};
use std::{cell::RefCell, net::IpAddr, rc::Rc};
use std::{collections::VecDeque, net::SocketAddr};
use usg_ipe::{
    crypto::RustCrypto,
    esp_dataplane::{Expiry, Limits, Plane},
    ike_fsm::{
        Action, Audit, Command, Config as Template, Delivery, EspIvPolicy, Event, PacketBatch, Peer,
    },
};

const MAX_BLOCKED_MS: u64 = 30_000;
const PACKET: usize = 65536;
const STALE: &str = "stale session";
const FAILED: &str = "session delivery failed";

/// Scoped to the owning registry. Moving queued work between registries is forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    slot: usize,
    generation: u64,
}

struct Slot<'a> {
    generation: u64,
    entry: Option<Entry<'a>>,
}

#[derive(Clone, Copy)]
struct Route {
    owner: Key,
    destination: IpAddr,
    spi: u32,
    tunnel: u8,
}
type Routes = Rc<RefCell<Vec<Route>>>;

pub struct Registry<'a> {
    routes: Routes,
    devices: Option<Rc<tun::Devices>>,
    draining: bool,
    cfg: &'a Config,
    slots: Vec<Slot<'a>>,
    cursor: usize,
    now_ms: u64,
}

impl<'a> Registry<'a> {
    pub(super) fn new(cfg: &'a Config) -> Check<Self> {
        cfg.limits.validate(cfg.peers.len())?;
        Ok(Self {
            cfg,
            devices: None,
            draining: false,
            routes: Rc::new(RefCell::new(Vec::with_capacity(
                cfg.limits.child_slots.into(),
            ))),
            slots: (0..cfg.peers.len())
                .map(|_| Slot {
                    generation: 0,
                    entry: None,
                })
                .collect(),
            cursor: 0,
            now_ms: 0,
        })
    }

    // One configured binding per slot. Replacing it destroys all deferred work.
    pub(super) fn admit(&mut self, index: usize, c: Box<Template>, iv: EspIvPolicy) -> Check<Key> {
        if self.draining {
            return Err("service draining");
        }
        let slot = self.slots.get_mut(index).ok_or(STALE)?;
        if slot.entry.is_some() {
            return Err("occupied session");
        }
        let generation = slot.generation.checked_add(1).ok_or(STALE)?;
        let binding = &self.cfg.peers[index];
        let capacity = binding.tunnels.len() * 2;
        let initiator = matches!(binding.role, Role::Initiator);
        let mut peer =
            Peer::with_child_capacity(c, initiator, capacity).map_err(|_| "invalid session")?;
        peer.set_esp_iv_policy(iv)
            .map_err(|_| "invalid IV policy")?;
        peer.set_tunnels(super::credentials::policies(binding)?, false)
            .map_err(|_| "invalid tunnel set")?;
        if matches!(binding.profile, super::Profile::Both) {
            peer.offer_both().map_err(|_| "invalid suite list")?;
        }
        // Reserve the RFC 3948 non-ESP marker even before the NAT decision.
        let budget = usize::from(binding.udp_budget);
        peer.datagram_limit(if binding.transport == Transport::Udp {
            budget.checked_sub(4).ok_or(FAILED)?
        } else {
            budget
        })
        .map_err(|_| "UDP budget")?;
        peer.endpoints(binding.local, binding.remote);
        if binding.transport == Transport::Tcp {
            peer.use_tcp();
        }
        let entry = Entry {
            attached: false,
            detached: false,
            initiator,
            peer,
            local: binding.local,
            remote: binding.remote,
            old: None,
            ike_interval: binding.ike_rekey_secs.map(|secs| u64::from(secs) * 1000),
            ike_due: None,
            input: Inbox::new(self.cfg.limits.queue_per_peer.into())?,
            host: Host::new(
                &binding.tunnels,
                capacity,
                Key {
                    slot: index,
                    generation,
                },
                binding.local.ip(),
                self.routes.clone(),
            )?,
        };
        slot.generation = generation;
        slot.entry = Some(entry);
        Ok(Key {
            slot: index,
            generation,
        })
    }

    pub(super) fn drain(&mut self) {
        self.draining = true;
        self.devices = None;
        for s in &mut self.slots {
            if let Some(e) = &mut s.entry {
                if !e.peer.authenticated() || e.host.closed {
                    s.entry = None;
                    continue;
                }
                e.input.normal = None;
                e.input.rekey = None;
                e.ike_interval = None;
                e.input.delete = Some(Command::Delete);
            }
        }
    }
    fn entry(&mut self, key: Key) -> Check<&mut Entry<'a>> {
        self.slots
            .get_mut(key.slot)
            .filter(|s| s.generation == key.generation)
            .and_then(|s| s.entry.as_mut())
            .ok_or(STALE)
    }

    pub fn remove(&mut self, key: Key) -> Check<()> {
        self.entry(key)?;
        self.slots[key.slot].entry = None;
        Ok(())
    }

    pub fn packet(
        &mut self,
        key: Key,
        local: SocketAddr,
        remote: SocketAddr,
        bytes: &[u8],
    ) -> Check<()> {
        let e = self.entry(key)?;
        if e.host.closed
            || e.host.interrupted
            || e.local != local
            || e.remote != remote
            || !e.routes(bytes)
        {
            return Err("wrong packet route");
        }
        e.input.push(bytes)
    }

    pub fn create(&mut self, key: Key, name: &str) -> Check<()> {
        let t = self
            .entry(key)?
            .host
            .tunnels
            .iter()
            .position(|t| t.id == name)
            .ok_or("unknown tunnel")?;
        self.command(key, Command::CreateTunnel(t as u8))
    }
    pub fn inbound(&self, destination: IpAddr, spi: u32) -> Option<(Key, u8)> {
        self.routes
            .borrow()
            .iter()
            .find(|r| r.destination == destination && r.spi == spi)
            .map(|r| (r.owner, r.tunnel))
    }
    pub fn command(&mut self, key: Key, cmd: Command) -> Check<()> {
        if self.draining {
            return Err("service draining");
        }
        let e = self.entry(key)?;
        if !e.initiator || e.host.closed || e.host.interrupted {
            return Err("invalid local command");
        }
        if matches!(cmd, Command::Start) != (e.peer.spis().0 == 0) {
            return Err("invalid command order");
        }
        let pending = match cmd {
            Command::Delete => &mut e.input.delete,
            Command::CreateChild => return Err("specify tunnel ID"),
            Command::CreateTunnel(t)
                if usize::from(t) >= e.host.tunnels.len() || e.host.owns(t) =>
            {
                return Err("unavailable tunnel");
            }
            Command::DeleteSpi(spi) | Command::RekeySpi(spi)
                if e.peer.tunnel_for_spi(spi).is_none() =>
            {
                return Err("unknown Child");
            }
            Command::DeleteSpi(_) => &mut e.input.delete,
            Command::RekeyChild | Command::RekeySpi(_) | Command::RekeyIke => &mut e.input.rekey,
            _ => &mut e.input.normal,
        };
        if pending.is_some() {
            return Err("command queue full");
        }
        *pending = Some(cmd);
        Ok(())
    }

    /// Bounded non-secret audit queue, with a cumulative loss count.
    pub fn audit(&mut self, key: Key) -> Check<(Option<Audit>, u64)> {
        let h = &mut self.entry(key)?.host;
        Ok((h.audit.pop_front(), h.dropped))
    }

    /// Return false on backpressure. The head datagram remains owned by this slot.
    pub fn send(&mut self, key: Key, accept: impl FnOnce(&[u8]) -> bool) -> Check<bool> {
        let host = &mut self.entry(key)?.host;
        if host.interrupted {
            return Err(FAILED);
        }
        Ok(host.output.send(accept))
    }

    /// One bounded turn per slot, starting after the previous selected slot.
    pub fn step(&mut self, now_ms: u64) -> Check<Option<Key>> {
        if now_ms < self.now_ms {
            return Err("clock regression");
        }
        self.now_ms = now_ms;
        for _ in 0..self.slots.len() {
            let index = self.cursor;
            self.cursor = (index + 1) % self.slots.len();
            let slot = &mut self.slots[index];
            let Some(e) = slot.entry.as_mut() else {
                continue;
            };
            let key = Key {
                slot: index,
                generation: slot.generation,
            };
            match e.turn(now_ms) {
                Ok(false) => continue,
                Ok(true) => return Ok(Some(key)),
                Err(error) => {
                    slot.entry = None;
                    return Err(error);
                }
            }
        }
        Ok(None)
    }
}

struct Inbox {
    packets: VecDeque<Vec<u8>>,
    free: Vec<Vec<u8>>,
    normal: Option<Command>,
    delete: Option<Command>,
    rekey: Option<Command>,
}

fn buffer(n: usize) -> Check<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n)
        .map_err(|_| "packet reservation failed")?;
    Ok(v)
}

impl Inbox {
    fn new(n: usize) -> Check<Self> {
        Ok(Self {
            packets: VecDeque::with_capacity(n),
            free: (0..n).map(|_| buffer(PACKET)).collect::<Check<_>>()?,
            normal: None,
            rekey: None,
            delete: None,
        })
    }
    fn push(&mut self, b: &[u8]) -> Check<()> {
        let mut packet = self.free.pop().ok_or("session queue full")?;
        packet.extend_from_slice(b);
        self.packets.push_back(packet);
        Ok(())
    }
}

struct Output {
    bytes: Vec<u8>,
    ends: VecDeque<usize>,
    start: usize,
    since: Option<u64>,
}
impl Output {
    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
        self.since = None;
        self.start = 0;
    }

    fn push(&mut self, batch: PacketBatch<'_>, ms: u64) -> Check<()> {
        self.since.get_or_insert(ms);
        for p in batch.iter() {
            if self.ends.len() >= 128 || self.bytes.len() + p.len() > 2 * PACKET {
                return Err(FAILED);
            }
            self.bytes.extend_from_slice(p);
            self.ends.push_back(self.bytes.len());
        }
        Ok(())
    }
    fn send(&mut self, accept: impl FnOnce(&[u8]) -> bool) -> bool {
        let Some(&end) = self.ends.front() else {
            return false;
        };
        if !accept(&self.bytes[self.start..end]) {
            return false;
        }
        self.start = end;
        self.ends.pop_front();
        if self.ends.is_empty() {
            self.clear();
        }
        true
    }
}

struct Entry<'a> {
    attached: bool,
    detached: bool,
    peer: Peer,
    initiator: bool,
    local: SocketAddr,
    remote: SocketAddr,
    old: Option<(u64, u64)>,
    ike_interval: Option<u64>,
    ike_due: Option<u64>,
    input: Inbox,
    host: Host<'a>,
}

#[derive(Clone, Copy)]
struct Timer {
    due: u64,
    token: u64,
}
impl Timer {
    fn after(ms: u64, token: u64, delay: u64) -> Check<Self> {
        ms.checked_add(delay)
            .map(|due| Self { due, token })
            .ok_or(FAILED)
    }
}

struct Host<'a> {
    owner: Key,
    destination: IpAddr,
    routes: Routes,
    plane: Plane,
    tunnels: &'a [Tunnel],
    output: Output,
    exchange: Option<Timer>,
    fragment: Option<Timer>,
    expiry: VecDeque<Expiry>,
    closed: bool,
    floated: bool,
    cookie_required: bool,
    interrupted: bool,
    deleting: bool,
    audit: VecDeque<Audit>,
    dropped: u64,
    #[cfg(test)]
    trace: Vec<&'static str>,
    #[cfg(test)]
    interrupt_delete: bool,
    #[cfg(test)]
    fail_activation: bool,
    #[cfg(test)]
    interrupt_install: bool,
}

impl Drop for Host<'_> {
    fn drop(&mut self) {
        self.routes.borrow_mut().retain(|r| r.owner != self.owner);
    }
}

impl<'a> Host<'a> {
    fn new(
        tunnels: &'a [Tunnel],
        capacity: usize,
        owner: Key,
        destination: IpAddr,
        routes: Routes,
    ) -> Check<Self> {
        Ok(Self {
            owner,
            destination,
            routes,
            plane: Plane::with_capacity(RustCrypto, capacity)
                .map_err(|_| "SAD reservation failed")?,
            tunnels,
            output: Output {
                bytes: buffer(2 * PACKET)?,
                ends: VecDeque::with_capacity(128),
                start: 0,
                since: None,
            },
            exchange: None,
            fragment: None,
            expiry: VecDeque::with_capacity(capacity),
            closed: false,
            floated: false,
            cookie_required: false,
            interrupted: false,
            deleting: false,
            audit: VecDeque::with_capacity(32),
            dropped: 0,
            #[cfg(test)]
            trace: Vec::with_capacity(128),
            #[cfg(test)]
            interrupt_delete: false,
            #[cfg(test)]
            fail_activation: false,
            #[cfg(test)]
            interrupt_install: false,
        })
    }
    fn owns(&self, tunnel: u8) -> bool {
        self.routes
            .borrow()
            .iter()
            .any(|r| r.owner == self.owner && r.tunnel == tunnel)
    }
    fn stage(&mut self, child: usg_ipe::ike_fsm::ChildInstall<'_>, tunnel: u8, now: u64) -> bool {
        let mut routes = self.routes.borrow_mut();
        let spi = child.inbound;
        if usize::from(tunnel) >= self.tunnels.len()
            || routes.len() == routes.capacity()
            || routes
                .iter()
                .any(|r| r.destination == self.destination && r.spi == spi)
            || routes
                .iter()
                .filter(|r| r.owner == self.owner && r.tunnel == tunnel)
                .count()
                >= 2
        {
            return false;
        }
        if self.plane.stage(child, now, self.limits(tunnel)).is_err() {
            return false;
        }
        routes.push(Route {
            owner: self.owner,
            destination: self.destination,
            spi,
            tunnel,
        });
        true
    }
    fn limits(&self, id: u8) -> Limits {
        let t = &self.tunnels[usize::from(id)];
        Limits {
            soft_secs: t.soft_secs.into(),
            hard_secs: t.hard_secs.into(),
            soft_bytes: t.soft_bytes,
            hard_bytes: t.hard_bytes,
        }
    }
    fn delete(&mut self, spi: u32) -> Check<()> {
        let erased = self.plane.retire_child(spi).map_err(|_| FAILED)?;
        self.routes
            .borrow_mut()
            .retain(|r| r.owner != self.owner || r.spi != spi);
        if erased {
            self.record(Audit::ChildErased);
        }
        #[cfg(test)]
        {
            self.trace.push("delete");
            if std::mem::take(&mut self.interrupt_delete) {
                panic!("simulated interrupted deletion")
            }
        }
        Ok(())
    }

    fn activate(&mut self, spi: u32, now: u64) -> bool {
        #[cfg(test)]
        self.trace.push("activate");
        #[cfg(test)]
        let now = if self.fail_activation { u64::MAX } else { now };
        self.plane
            .apply(Action::ActivateChildSa(spi), now, self.limits(0))
            .is_ok()
    }
    fn record(&mut self, event: Audit) {
        if self.audit.len() == 32 {
            self.audit.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.audit.push_back(event);
    }
    fn deliver(
        &mut self,
        d: Delivery<'_>,
        tunnel: Option<u8>,
        ms: u64,
        ack: &mut Option<Event<'_>>,
    ) -> Check<()> {
        let now = ms / 1000;
        let deadline = |token, delay| Timer::after(ms, token, delay);
        match d {
            Delivery::Send(batch) => self.output.push(batch, ms)?,
            Delivery::Install(child) => {
                #[cfg(test)]
                self.trace.push("stage");
                let spi = child.inbound;
                let success = self.stage(child, tunnel.ok_or(FAILED)?, now);
                #[cfg(test)]
                if self.interrupt_install {
                    panic!("interrupted before Installed")
                }
                if ack.replace(Event::Installed { spi, success }).is_some() {
                    return Err(FAILED);
                }
            }
            Delivery::Control(Action::ActivateChildSa(spi)) => {
                let success = self.activate(spi, now);
                if ack.replace(Event::Activated { spi, success }).is_some() {
                    return Err(FAILED);
                }
            }
            Delivery::Control(Action::DeleteChildSa(spi)) => {
                self.deleting = true;
                self.delete(spi)?;
                self.deleting = false;
            }
            Delivery::Control(Action::SetTimer { token, ms }) => {
                self.exchange = Some(deadline(token, ms)?)
            }
            Delivery::Control(Action::SetFragmentTimer { token, ms }) => {
                self.fragment = Some(deadline(token, ms)?)
            }
            Delivery::Control(Action::Audit(event)) => {
                self.record(event);
            }
            Delivery::Control(Action::Closed) => {
                self.closed = true;
                self.fragment = None;
                self.exchange = None;
            }
            Delivery::Control(Action::FloatTo4500) => self.floated = true,
            // Fixed bindings choose TCP before INIT. Keep the UDP retry budget.
            Delivery::Control(Action::ConnectTcp) => (),
            // A fresh transport needs a newly provisioned session.
            _ => return Err(FAILED),
        }
        Ok(())
    }
}

impl Entry<'_> {
    // Validate only the route. The library owns payload and protocol decisions.
    fn routes(&self, bytes: &[u8]) -> bool {
        if !(28..PACKET).contains(&bytes.len()) {
            return false;
        }
        let (Ok(i), Ok(r)) = (bytes[..8].try_into(), bytes[8..16].try_into()) else {
            return false;
        };
        let pair = (u64::from_be_bytes(i), u64::from_be_bytes(r));
        let current = self.peer.spis();
        if bytes[18] == 37
            && bytes[20..24] == [0; 4]
            && bytes[19] & 0x28 == if self.initiator { 0 } else { 0x28 }
        {
            return pair.0 != 0 && pair.1 != 0 && pair == current && self.peer.authenticated();
        }
        if pair.0 == 0 || (bytes[19] & 0x28) != if self.initiator { 32 } else { 8 } {
            return false;
        }
        if bytes[18] == 34 {
            return if self.initiator {
                pair.0 == current.0 && current.1 == 0
            } else {
                pair.1 == 0 && (current.0 == 0 || current.0 == pair.0)
            };
        }
        pair.1 != 0 && (pair == current || (bytes[18] == 37 && self.old == Some(pair)))
    }

    fn turn(&mut self, ms: u64) -> Check<bool> {
        if self.host.interrupted {
            if !self.host.deleting {
                return Err(FAILED);
            }
            self.dispatch(Event::Control(Command::Delete), ms, true)?;
            return self.host.closed.then_some(true).ok_or(FAILED);
        }
        // The peer retains its own retransmission cache. Discard undeliverable
        // transport output so it cannot suspend protocol or lifetime timers.
        if self.detached {
            self.host.output.clear();
        }
        if !self.detached
            && self
                .host
                .output
                .since
                .is_some_and(|start| ms - start >= MAX_BLOCKED_MS)
        {
            return Err("blocked output expired");
        }
        if !self.host.closed && self.host.expiry.is_empty() {
            let pending = &mut self.host.expiry;
            self.host
                .plane
                .poll_checked_with(ms / 1000, |e| pending.push_back(e))
                .map_err(|_| FAILED)?;
        }
        if let Some(e) = self.host.expiry.pop_front() {
            if matches!(e, Expiry::Hard(_)) {
                self.host.record(Audit::ChildExpiredErased);
            }
            return self.dispatch(Event::Lifetime(e), ms, true);
        }
        if !self.host.output.ends.is_empty() {
            return Ok(false);
        }
        if self.host.closed {
            return Ok(false);
        }
        if self.peer.established()
            && let Some(cmd) = self.input.delete.take().or_else(|| self.input.rekey.take())
        {
            return self.dispatch(Event::Control(cmd), ms, false);
        }
        if let Some(t) = self.host.fragment.take_if(|t| t.due <= ms) {
            return self.dispatch(Event::FragmentTimeout(t.token), ms, true);
        }
        if let Some(t) = self.host.exchange.take_if(|t| t.due <= ms) {
            return self.dispatch(Event::Timer(t.token), ms, true);
        }
        self.work(ms)
    }

    fn work(&mut self, ms: u64) -> Check<bool> {
        if let Some(mut packet) = self.input.packets.pop_front() {
            let result = if self.routes(&packet) {
                self.dispatch(
                    Event::Packet {
                        bytes: &packet,
                        source: self.remote,
                        half_open: usize::from(self.host.cookie_required),
                    },
                    ms,
                    false,
                )
            } else {
                Ok(true)
            };
            packet.clear();
            self.input.free.push(packet);
            return result;
        }
        let cmd = if self.peer.established() || matches!(self.input.normal, Some(Command::Start)) {
            self.input.normal.take()
        } else {
            None
        };
        if let Some(cmd) = cmd {
            return self.dispatch(Event::Control(cmd), ms, false);
        }
        if self.peer.established()
            && let Some(interval) = self.ike_interval
        {
            let due = self.ike_due.get_or_insert(ms.saturating_add(interval));
            if ms >= *due {
                *due = ms.saturating_add(interval);
                return self.dispatch(Event::Control(Command::RekeyIke), ms, false);
            }
        }
        Ok(false)
    }

    fn dispatch(&mut self, event: Event<'_>, ms: u64, required: bool) -> Check<bool> {
        self.dispatch_with_acceptance(event, ms, required)
            .map(|_| true)
    }

    fn dispatch_with_acceptance(
        &mut self,
        event: Event<'_>,
        ms: u64,
        required: bool,
    ) -> Check<bool> {
        let before = self.peer.spis();
        let mut next = Some(event);
        // One input followed by Installed and Activated. No borrowed KEYMAT escapes.
        for round in 0..3 {
            let Some(event) = next.take() else { break };
            #[cfg(test)]
            match &event {
                Event::Installed { success, .. } => {
                    self.host
                        .trace
                        .push(if *success { "installed" } else { "rejected" })
                }
                Event::Activated { success, .. } => {
                    self.host
                        .trace
                        .push(if *success { "activated" } else { "rollback" })
                }
                _ => (),
            }
            self.host.interrupted = true;
            let mut status = Ok(());
            let result = self.peer.handle_bound(event, |d, id| {
                if status.is_ok() {
                    status = self.host.deliver(d, id, ms, &mut next)
                }
            });
            self.host.interrupted = false;
            let (keymat, rekey) = self.peer.take_transient_erasure().map_err(|_| FAILED)?;
            if keymat {
                self.host.record(Audit::ChildKeymatErased);
            }
            if rekey && result.is_ok() {
                self.host.record(Audit::RekeyInputsErased);
            }
            status?;
            if result.is_err() {
                if round != 0 || required {
                    return Err(FAILED);
                }
                return Ok(false);
            }
        }
        if next.is_some() {
            return Err(FAILED);
        }
        if self.host.closed && self.peer.erase_closed().map_err(|_| FAILED)? {
            if !self.host.plane.is_erased() {
                return Err(FAILED);
            }
            self.host.record(Audit::SessionErased);
        }
        if before.1 != 0 && self.peer.spis() != before {
            self.old = Some(before)
        }
        Ok(true)
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
