//! Nonblocking, connected outer sockets. The supervisor pins all endpoints.
use super::*;
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
};
use usg_ipe::{
    crypto::Secret,
    ike_fsm::TcpPathProof,
    transport::{Frame, Stream, TCP_PREFIX, udp4500},
};

const IO: &str = "outer transport unavailable";
const CLOSED: &str = "outer connection closed";
const TIMEOUT: u64 = 60_000;
const CANDIDATE_TIMEOUT: u64 = 10_000;

pub enum Sockets {
    Tcp(TcpStream),
    Udp {
        ike: UdpSocket,
        floated: UdpSocket,
        direct: Option<UdpSocket>,
    },
}

impl Sockets {
    fn check(&self, entry: &Entry) -> Check<()> {
        let matched = |l: io::Result<SocketAddr>, r: io::Result<SocketAddr>| {
            if l.ok() != Some(entry.local) || r.ok() != Some(entry.remote) {
                Err(IO)
            } else {
                Ok(())
            }
        };
        match self {
            Self::Tcp(s) => {
                matched(s.local_addr(), s.peer_addr())?;
                s.set_nonblocking(true).map_err(|_| IO)?;
                s.set_nodelay(true).map_err(|_| IO)
            }
            Self::Udp {
                ike,
                floated,
                direct,
            } => {
                matched(ike.local_addr(), ike.peer_addr())?;
                let port = |mut addr: SocketAddr| {
                    addr.set_port(4500);
                    addr
                };
                if floated.local_addr().ok() != Some(port(entry.local))
                    || floated.peer_addr().ok() != Some(port(entry.remote))
                {
                    return Err(IO);
                }
                if let Some(s) = direct {
                    #[cfg(target_os = "linux")]
                    super::super::linux::direct(s, entry.local.ip(), entry.remote.ip())?;
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = s;
                        return Err(IO);
                    }
                }
                for s in [Some(ike), Some(floated), direct.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    s.set_nonblocking(true).map_err(|_| IO)?
                }
                Ok(())
            }
        }
    }
}

fn nonblocking(result: io::Result<usize>) -> Check<Option<usize>> {
    match result {
        Ok(n) => Ok(Some(n)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(_) => Err(IO),
    }
}

struct Pending {
    bytes: Vec<u8>,
    offset: usize,
    start: u64,
}
impl Pending {
    fn flush(&mut self, s: &mut impl Write, ms: u64) -> Check<()> {
        if self.bytes.is_empty() {
            return Ok(());
        }
        if ms.saturating_sub(self.start) >= MAX_BLOCKED_MS {
            return Err(CLOSED);
        }
        if let Some(n) = nonblocking(s.write(&self.bytes[self.offset..]))? {
            if n == 0 {
                return Err(CLOSED);
            }
            self.offset += n;
            if self.offset == self.bytes.len() {
                self.bytes.clear();
                self.offset = 0
            }
        }
        Ok(())
    }
    fn queue(&mut self, f: Frame<'_>, ms: u64) -> Check<()> {
        if !self.bytes.is_empty() {
            return Err("outer output busy");
        }
        self.bytes.resize(PACKET, 0);
        let Ok(n) = f.write_into(true, &mut self.bytes) else {
            self.bytes.clear();
            return Err(IO);
        };
        self.bytes.truncate(n);
        self.start = ms;
        Ok(())
    }
}

struct Candidate {
    socket: TcpStream,
    parser: Stream,
    tx: Pending,
    since: Option<u64>,
    proof: TcpPathProof,
    fragment_due: Option<u64>,
}

/// A slot owns the SAs. TCP parsers and pending record offsets belong to a socket.
pub struct Link {
    key: Key,
    correlation: u64,
    sockets: Sockets,
    input: Vec<u8>,
    scratch: Vec<u8>,
    stream: Stream,
    tx: Pending,
    since: u64,
    rotated: u64,
    next_keepalive: u64,
    authenticated: bool,
    detached: bool,
    candidate: Option<Candidate>,
    path_changes: u64,
    next_tunnel: u8,
    pub accepted_esp: u64,
}

impl Drop for Link {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.scratch.zeroize();
        if let Sockets::Tcp(s) = &self.sockets {
            // The supervisor may still hold another descriptor for this stream.
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Link {
    pub fn attach(r: &mut Registry, key: Key, sockets: Sockets) -> Check<Self> {
        let ms = r.now_ms;
        let tcp = matches!(sockets, Sockets::Tcp(_));
        if (r.cfg.peers.get(key.slot).ok_or(STALE)?.transport == Transport::Tcp) != tcp {
            return Err(IO);
        }
        let e = r.entry(key)?;
        sockets.check(e)?;
        if e.attached || e.peer.spis() != (0, 0) {
            return Err(STALE);
        }
        let initiator = e.initiator;
        e.host.cookie_required = !tcp && !initiator;
        let mut bytes = buffer(PACKET)?;
        if tcp && initiator {
            bytes.extend_from_slice(TCP_PREFIX)
        }
        let mut input = buffer(PACKET)?;
        input.resize(PACKET, 0);
        let mut scratch = buffer(PACKET)?;
        scratch.resize(PACKET, 0);
        if initiator {
            r.command(key, Command::Start)?
        }
        r.entry(key)?.attached = true;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Ok(Self {
            key,
            correlation: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            sockets,
            input,
            scratch,
            stream: Stream::new(initiator),
            tx: Pending {
                bytes,
                offset: 0,
                start: ms,
            },
            since: ms,
            rotated: ms,
            next_keepalive: ms.saturating_add(20_000),
            authenticated: false,
            detached: false,
            candidate: None,
            path_changes: 0,
            next_tunnel: 1,
            accepted_esp: 0,
        })
    }
    pub fn correlation(&self) -> u64 {
        self.correlation
    }
    pub fn key(&self) -> Key {
        self.key
    }

    pub fn connected(&self) -> bool {
        !self.detached
    }

    pub fn path_changes(&self) -> u64 {
        self.path_changes
    }

    pub fn offer_resume(&mut self, r: &mut Registry, socket: TcpStream) -> Check<()> {
        let entry = r.entry(self.key)?;
        if self.candidate.is_some()
            || !matches!(self.sockets, Sockets::Tcp(_))
            || entry.initiator
            || !entry.peer.authenticated()
            || entry.host.closed
            || socket.local_addr().ok() != Some(entry.local)
            || socket.peer_addr().is_err()
        {
            return Err(IO);
        }
        socket.set_nonblocking(true).map_err(|_| IO)?;
        socket.set_nodelay(true).map_err(|_| IO)?;
        self.candidate = Some(Candidate {
            socket,
            parser: Stream::new(false),
            since: Some(r.now_ms),
            proof: TcpPathProof::default(),
            fragment_due: None,
            tx: Pending {
                bytes: buffer(PACKET)?,
                offset: 0,
                start: r.now_ms,
            },
        });
        Ok(())
    }

    fn resume(&mut self, r: &mut Registry) -> Check<()> {
        let Some(mut candidate) = self.candidate.take() else {
            return Ok(());
        };
        let ms = r.now_ms;
        if candidate.fragment_due.is_some_and(|due| ms >= due) {
            candidate.proof = TcpPathProof::default();
            candidate.fragment_due = None;
        }
        if candidate
            .since
            .is_some_and(|since| ms.saturating_sub(since) >= CANDIDATE_TIMEOUT)
        {
            return Ok(());
        }
        // Finish a partially written record before changing the send path.
        let entry = r.entry(self.key)?;
        if self.tx.offset != 0
            || !entry.input.packets.is_empty()
            || !entry.host.output.ends.is_empty()
        {
            self.candidate = Some(candidate);
            return Ok(());
        }
        if candidate.tx.flush(&mut candidate.socket, ms).is_err() {
            return Ok(());
        }
        if !candidate.tx.bytes.is_empty() {
            self.candidate = Some(candidate);
            return Ok(());
        }
        let limit = candidate.parser.read_limit();
        let n = match nonblocking(candidate.socket.read(&mut self.input[..limit])) {
            Ok(None) => {
                self.candidate = Some(candidate);
                return Ok(());
            }
            Ok(Some(n)) if n != 0 => n,
            _ => return Ok(()),
        };
        let mut proof = Ok(false);
        if candidate
            .parser
            .feed(&self.input[..n], |frame| {
                let mut observer = Receiver {
                    registry: r,
                    key: self.key,
                    scratch: &mut self.scratch,
                    accepted: &mut self.accepted_esp,
                    ms,
                };
                proof = observer.resume(frame, &mut candidate.proof, &mut candidate.tx);
            })
            .is_err()
        {
            return Ok(());
        }
        if !proof? {
            if candidate.proof.assembling() {
                candidate
                    .fragment_due
                    .get_or_insert(ms.saturating_add(CANDIDATE_TIMEOUT));
            } else {
                candidate.fragment_due = None;
            }
            self.candidate = Some(candidate);
            return Ok(());
        }
        let displaced = std::mem::replace(&mut self.sockets, Sockets::Tcp(candidate.socket));
        let parser = std::mem::replace(&mut self.stream, candidate.parser);
        let entry = r.entry(self.key)?;
        let previous_deadline = entry.host.fragment.take().map(|timer| timer.due);
        entry.host.fragment = entry
            .peer
            .switch_tcp_fragments(&mut candidate.proof)
            .map(|token| Timer {
                token,
                due: candidate.fragment_due.unwrap_or(ms),
            });
        if !self.detached
            && let Sockets::Tcp(socket) = displaced
        {
            self.candidate = Some(Candidate {
                socket,
                parser,
                tx: candidate.tx,
                since: None,
                proof: candidate.proof,
                fragment_due: previous_deadline,
            });
        }
        self.tx.bytes.clear();
        self.tx.offset = 0;
        self.detached = false;
        self.path_changes = self.path_changes.saturating_add(1);
        entry.detached = false;
        if entry.host.output.since.is_some() {
            entry.host.output.since = Some(ms);
        }
        Ok(())
    }

    /// At most one TCP read or one datagram per supplied socket per call.
    pub fn poll(&mut self, r: &mut Registry) -> Check<()> {
        let result = self.service(r);
        if result.is_err() && r.entry(self.key).is_ok() {
            r.remove(self.key)?
        }
        result
    }
    fn service(&mut self, r: &mut Registry) -> Check<()> {
        let ms = r.now_ms;
        let key = self.key;
        let draining = r.draining;
        if !draining {
            self.resume(r)?;
        }
        let e = r.entry(key)?;
        if e.host.interrupted {
            return Ok(());
        }
        self.authenticated |= e.peer.established();
        if self.detached {
            return if e.host.closed { Err(CLOSED) } else { Ok(()) };
        }
        if !e.initiator && !self.authenticated && e.peer.spis().0 == 0 && e.host.cookie_required {
            self.since = ms;
        }
        if !self.authenticated && ms.saturating_sub(self.since) >= TIMEOUT {
            return Err("half-open timeout");
        }
        if e.host.cookie_required
            && e.peer.spis().0 == 0
            && ms.saturating_sub(self.rotated) >= TIMEOUT / 2
        {
            e.peer
                .rotate_cookie(Secret::random(32).map_err(|_| IO)?)
                .map_err(|_| IO)?;
            self.rotated = ms;
        }
        if !draining
            && e.initiator
            && e.peer.established()
            && usize::from(self.next_tunnel) < e.host.tunnels.len()
            && e.input.normal.is_none()
        {
            e.input.normal = Some(Command::CreateTunnel(self.next_tunnel));
            self.next_tunnel += 1;
        }
        let floated = e.host.floated;
        if let Err(error) = self.read(r, ms, floated) {
            let entry = r.entry(key)?;
            if let Sockets::Tcp(socket) = &self.sockets
                && !draining
                && !entry.initiator
                && entry.peer.authenticated()
                && !entry.host.closed
            {
                let _ = socket.shutdown(std::net::Shutdown::Both);
                self.detached = true;
                entry.detached = true;
                entry.peer.discard_tcp_fragments();
                entry.host.fragment = None;
                self.tx.bytes.clear();
                self.tx.offset = 0;
                return Ok(());
            }
            return Err(error);
        }
        self.transmit(r, ms, floated)
    }

    fn read(&mut self, r: &mut Registry, ms: u64, floated: bool) -> Check<()> {
        let key = self.key;
        let mut receiver = Receiver {
            registry: r,
            key,
            scratch: &mut self.scratch,
            accepted: &mut self.accepted_esp,
            ms,
        };
        match &mut self.sockets {
            Sockets::Tcp(s) => {
                self.tx.flush(s, ms)?;
                let limit = self.stream.read_limit();
                if let Some(n) = nonblocking(s.read(&mut self.input[..limit]))? {
                    if n == 0 {
                        return Err(CLOSED);
                    }
                    let mut result = Ok(());
                    self.stream
                        .feed(&self.input[..n], |frame| {
                            result = receiver.receive(frame, true)
                        })
                        .map_err(|_| IO)?;
                    result?;
                }
            }
            Sockets::Udp {
                ike,
                floated: nat,
                direct,
            } => {
                receiver.datagrams(ike, nat, direct.as_ref(), floated, &mut self.input)?;
                if floated && ms >= self.next_keepalive {
                    nonblocking(nat.send(&[255]))?;
                    self.next_keepalive = ms.saturating_add(20_000);
                }
            }
        }
        Ok(())
    }

    fn transmit(&mut self, r: &mut Registry, ms: u64, floated: bool) -> Check<()> {
        if !self.tx.bytes.is_empty() {
            return Ok(());
        }
        let mut result = Ok(());
        let sent = r.send(self.key, |p| match &self.sockets {
            Sockets::Tcp(_) => {
                result = self.tx.queue(Frame::Ike(p), ms);
                result.is_ok()
            }
            Sockets::Udp {
                ike, floated: nat, ..
            } => {
                let send = if floated && p[18] != 34 {
                    Frame::Ike(p)
                        .write_into(false, &mut self.scratch)
                        .map_err(|_| IO)
                        .and_then(|n| datagram(nat, &self.scratch[..n]))
                } else {
                    datagram(ike, p)
                };
                match send {
                    Ok(ok) => ok,
                    Err(e) => {
                        result = Err(e);
                        false
                    }
                }
            }
        })?;
        result?;
        let host = &r.entry(self.key)?.host;
        if !sent && host.closed && host.output.ends.is_empty() {
            return Err(CLOSED);
        }
        Ok(())
    }

    /// Queue an already protected packet. Never accept plaintext from a TUN here.
    pub fn send_esp(&mut self, r: &mut Registry, packet: &[u8]) -> Check<bool> {
        let ms = r.now_ms;
        let e = r.entry(self.key)?;
        if e.host.closed
            || e.host.interrupted
            || !self.authenticated
            || packet.len() < 8
            || packet[..4] == [0; 4]
        {
            return Err(IO);
        }
        match &self.sockets {
            Sockets::Tcp(_) => {
                if !self.tx.bytes.is_empty() {
                    return Ok(false);
                }
                self.tx.queue(Frame::Esp(packet), ms)?;
                Ok(true)
            }
            Sockets::Udp {
                floated, direct, ..
            } => {
                let s = if e.host.floated {
                    floated
                } else {
                    direct.as_ref().ok_or(IO)?
                };
                datagram(s, packet)
            }
        }
    }
}

fn datagram(s: &UdpSocket, p: &[u8]) -> Check<bool> {
    match nonblocking(s.send(p))? {
        None => Ok(false),
        Some(n) if n == p.len() => Ok(true),
        _ => Err(IO),
    }
}

struct Receiver<'a, 'b> {
    registry: &'a mut Registry<'b>,
    key: Key,
    scratch: &'a mut [u8],
    accepted: &'a mut u64,
    ms: u64,
}
impl Receiver<'_, '_> {
    fn resume(
        &mut self,
        frame: Frame<'_>,
        proof: &mut TcpPathProof,
        tx: &mut Pending,
    ) -> Check<bool> {
        match frame {
            Frame::Ike(packet) => {
                let e = self.registry.entry(self.key)?;
                if !e.host.closed
                    && !e.host.interrupted
                    && let Some(reply) = e.peer.tcp_reconnect_cached_response(packet)
                {
                    tx.queue(Frame::Ike(reply), self.ms)?;
                    return Ok(false);
                }
                if e.host.interrupted || e.host.closed || !e.input.packets.is_empty() {
                    return Ok(false);
                }
                let accepted = e.dispatch_with_acceptance(
                    Event::TcpPathPacket {
                        bytes: packet,
                        proof,
                    },
                    self.ms,
                    false,
                )?;
                Ok(accepted && proof.accepted())
            }
            Frame::Esp(packet) => self.esp(packet),
            Frame::Keepalive => Ok(false),
        }
    }

    fn datagrams(
        &mut self,
        ike: &UdpSocket,
        nat: &UdpSocket,
        direct: Option<&UdpSocket>,
        floated: bool,
        input: &mut [u8],
    ) -> Check<()> {
        if let Some(n) = nonblocking(ike.recv(input))?
            && n >= 28
            && (!floated || input[18] == 34)
        {
            self.receive(Frame::Ike(&input[..n]), false)?;
        }
        if floated {
            if let Some(n) = nonblocking(nat.recv(input))?
                && let Ok(frame) = udp4500(&input[..n])
            {
                self.receive(frame, false)?;
            }
        } else if let Some(s) = direct
            && let Some(n) = nonblocking(s.recv(input))?
        {
            let skip = if s.local_addr().map_err(|_| IO)?.is_ipv4() {
                if n < 20 || input[0] >> 4 != 4 || input[0] & 15 < 5 || input[9] != 50 {
                    return Ok(());
                }
                usize::from(input[0] & 15) * 4
            } else {
                0
            };
            if let Some(p) = input.get(skip..n) {
                self.receive(Frame::Esp(p), false)?
            }
        }
        Ok(())
    }
    fn receive(&mut self, frame: Frame<'_>, tcp: bool) -> Check<()> {
        match frame {
            Frame::Ike(p) => {
                let e = self.registry.entry(self.key)?;
                if !e.host.closed
                    && e.routes(p)
                    && let Err(err) = e.input.push(p)
                    && tcp
                {
                    return Err(err);
                }
            }
            Frame::Esp(p) => {
                self.esp(p)?;
            }
            // RFC 9329 §6.6 also requires silent discard on TCP.
            Frame::Keepalive => (),
        }
        Ok(())
    }

    fn esp(&mut self, p: &[u8]) -> Check<bool> {
        let devices = self.registry.devices.clone();
        let draining = self.registry.draining;
        let e = self.registry.entry(self.key)?;
        if draining || p.len() < 8 || e.host.closed || e.host.interrupted {
            return Ok(false);
        }
        let spi = u32::from_be_bytes(p[..4].try_into().map_err(|_| IO)?);
        let tunnel = e
            .host
            .routes
            .borrow()
            .iter()
            .find(|r| r.owner == self.key && r.destination == e.local.ip() && r.spi == spi)
            .map(|r| r.tunnel);
        if let Some(t) = tunnel
            && e.peer.tunnel_for_spi(spi) == Some(t)
            && let Ok(n) = e.host.plane.unprotect_into(p, self.ms / 1000, self.scratch)
        {
            use zeroize::Zeroize;
            let delivered = devices.as_ref().map_or(Ok(true), |d| {
                d.deliver(self.key.slot, t, &self.scratch[..n])
            });
            self.scratch[..n].zeroize();
            if delivered? {
                *self.accepted = self.accepted.saturating_add(1);
            }
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejected_frame_and_partial_progress() {
        let mut tx = Pending {
            bytes: buffer(PACKET).unwrap(),
            offset: 0,
            start: 0,
        };
        let mut sink = vec![];
        assert!(tx.queue(Frame::Esp(&vec![1; 65534]), 0).is_err());
        tx.flush(&mut sink, 0).unwrap();
        assert!(sink.is_empty());
        tx.queue(Frame::Esp(&[1; 12]), 1).unwrap();
        let mut head = [0; 4];
        tx.flush(&mut head.as_mut_slice(), 1).unwrap();
        assert_eq!(head, [0, 14, 1, 1]);
        tx.flush(&mut sink, 2).unwrap();
        assert_eq!(sink, [1; 10]);
        assert!(tx.bytes.is_empty());
        let mut parser = Stream::new(true);
        parser.feed(&head, |_| panic!()).unwrap();
        assert_eq!(parser.read_limit(), 10);
        let mut done = false;
        parser
            .feed(&sink, |frame| done = frame == Frame::Esp(&[1; 12]))
            .unwrap();
        assert!(done)
    }
}
