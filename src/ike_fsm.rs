//! One pinned peer, one outstanding request. Caller supplies monotonic timers
//! and the observed source address. No sockets or global SA table.
use crate::{
    crypto::*,
    schedule::*,
    wire::{self, Header, Message, Payload, Proposal, Transform},
};
use std::net::SocketAddr;
type Bodies = Vec<(u8, Vec<u8>)>;
fn rand<const N: usize>() -> Result<[u8; N]> {
    let mut v = [0; N];
    getrandom::fill(&mut v).map_err(|_| Error)?;
    Ok(v)
}
fn ensure(b: bool) -> Result<()> {
    b.then_some(()).ok_or(Error)
}
fn views(b: &Bodies) -> Vec<Payload<'_>> {
    b.iter().map(|(k, v)| Payload::new(*k, v)).collect()
}
fn one<'a>(p: &'a [Payload], kind: u8) -> Result<&'a [u8]> {
    let mut it = p.iter().filter(|x| x.kind == kind);
    let v = it.next().ok_or(Error)?;
    ensure(it.next().is_none())?;
    Ok(v.body)
}
fn note<'a>(p: &'a [Payload], code: u16) -> Result<Option<&'a [u8]>> {
    let mut out = None;
    for x in p.iter().filter(|x| x.kind == 41) {
        let n = wire::notification(x.body).map_err(|_| Error)?;
        if n.code == code {
            ensure(out.is_none())?;
            out = Some(n.data)
        }
    }
    Ok(out)
}
fn notify(code: u16, data: &[u8]) -> (u8, Vec<u8>) {
    (41, [&[0, 0][..], &code.to_be_bytes(), data].concat())
}
fn ke(g: Group, v: Vec<u8>) -> (u8, Vec<u8>) {
    (34, [&(g as u16).to_be_bytes()[..], &[0, 0], &v].concat())
}
fn share<'a>(p: &'a [Payload], g: Group) -> Result<&'a [u8]> {
    let (id, data) = wire::key_exchange(one(p, 34)?).map_err(|_| Error)?;
    ensure(id == g as u16)?;
    Ok(data)
}
pub struct Ppk {
    pub id: Vec<u8>,
    pub key: Secret,
    pub mandatory: bool,
}
pub struct Config {
    pub provider: Box<dyn Provider>,
    pub cipher: Cipher,
    pub prf: Prf,
    pub groups: Vec<Group>,
    pub scheme: Scheme,
    pub signing: Secret,
    pub peer_key: Vec<u8>,
    /// ID_KEY_ID values and serialized traffic selector bodies.
    pub local_id: Vec<u8>,
    pub peer_id: Vec<u8>,
    pub tsi: Vec<u8>,
    pub tsr: Vec<u8>,
    pub ppk: Option<Ppk>,
    pub cookie_key: Secret,
    pub half_open_limit: usize,
}
impl Config {
    fn sa(&self, ike: bool, spi: &[u8], ke: bool) -> Result<Vec<u8>> {
        let mut t = vec![match self.cipher {
            Cipher::Aes256Gcm => Transform {
                kind: 1,
                id: if ike { 20 } else { 30 },
                attributes: &[128, 14, 1, 0],
            },
            Cipher::ChaCha20Poly1305 => Transform {
                kind: 1,
                id: if ike { 28 } else { 31 },
                attributes: &[],
            },
        }];
        if ike {
            t.push(Transform {
                kind: 2,
                id: match self.prf {
                    Prf::Sha384 => 6,
                    Prf::Sha512 => 7,
                },
                attributes: &[],
            })
        }
        if ke {
            for (j, g) in self.groups.iter().enumerate() {
                t.push(Transform {
                    kind: if j == 0 { 4 } else { 5 + j as u8 },
                    id: *g as u16,
                    attributes: &[],
                })
            }
        }
        if !ike {
            t.push(Transform {
                kind: 5,
                id: 1,
                attributes: &[],
            })
        }
        Proposal {
            number: 1,
            protocol: if ike { 1 } else { 3 },
            spi,
            transforms: t,
        }
        .encode(false)
        .map_err(|_| Error)
    }
    fn check_sa(&self, p: &[Payload], ike: bool, n: usize, ke: bool) -> Result<Vec<u8>> {
        let b = one(p, 33)?;
        let proposals = wire::proposals(b).map_err(|_| Error)?;
        let spi = proposals.first().ok_or(Error)?.spi;
        ensure(spi.len() == n && proposals.len() == 1)?;
        let expected = self.sa(ike, spi, ke)?;
        let target = wire::proposals(&expected).map_err(|_| Error)?;
        let got = &proposals[0];
        let want = &target[0];
        ensure(
            got.number == 1
                && got.protocol == want.protocol
                && got.transforms.len() == want.transforms.len()
                && want.transforms.iter().all(|t| {
                    got.transforms.iter().any(|other| {
                        other.kind == t.kind && other.id == t.id && other.attributes == t.attributes
                    })
                }),
        )?;
        if n > 0 {
            ensure(spi.iter().any(|b| *b != 0))?;
            if n == 4 {
                ensure(u32::from_be_bytes(spi.try_into().map_err(|_| Error)?) >= 256)?
            }
        }
        Ok(spi.to_vec())
    }
    fn selectors(&self, b: &mut Bodies) {
        b.push((44, self.tsi.clone()));
        b.push((45, self.tsr.clone()))
    }
    fn check_ts(&self, p: &[Payload]) -> Result<()> {
        ensure(one(p, 44)? == self.tsi && one(p, 45)? == self.tsr)
    }
}

pub enum Command {
    Start,
    CreateChild,
    RekeyChild,
    RekeySpi(u32),
    RekeyIke,
    Ping,
    Delete,
}
pub enum Event<'a> {
    Activated {
        spi: u32,
        success: bool,
    },
    /// Host must report the result of each atomic InstallChildSa before further I/O.
    Installed {
        spi: u32,
        success: bool,
    },
    FragmentTimeout(u64),
    Lifetime(crate::esp_dataplane::Expiry),
    Control(Command),
    Packet {
        bytes: &'a [u8],
        source: SocketAddr,
        half_open: usize,
    },
    Timer(u64),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audit {
    InvalidKem,
    AuthenticationFailed,
    InstallFailed,
    StateNotFound,
    FragmentExpired,
    SoftQueued,
    ChildActivated,
    IkeRotated,
}
pub enum Action {
    Audit(Audit),
    ActivateChildSa(u32),
    SetFragmentTimer { token: u64, ms: u64 },
    ConnectTcp,
    FloatTo4500,
    SendPackets(Vec<Vec<u8>>),
    SetTimer { token: u64, ms: u64 },
    InstallChildSa(Child),
    DeleteChildSa(u32),
    Closed,
}
pub struct Child {
    pub inbound: u32,
    pub outbound: u32,
    pub initiator: bool,
    pub cipher: Cipher,
    pub keymat: Secret,
    pub tsi: Vec<u8>,
    pub tsr: Vec<u8>,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Stage {
    Idle,
    Init,
    Intermediate(usize),
    Auth,
    Ready,
    Create,
    Follow(usize),
    Info(bool),
    Installing {
        local: u32,
        remote: u32,
        old: Option<(u32, u32)>,
        exchange: u8,
    },
    Activating {
        new: (u32, u32),
        old: Option<(u32, u32)>,
        exchange: u8,
    },
    RetireChild {
        local: u32,
        remote: u32,
        rollback: bool,
        replacement: Option<u32>,
    },
    RetireIke,
    Closed,
}
#[derive(Default)]
struct Pending {
    ike: bool,
    replace: Option<(u32, u32)>,
    local: Vec<u8>,
    remote: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    link: Vec<u8>,
    secrets: Vec<Secret>,
}
#[derive(Default)]
struct Session {
    i: u64,
    r: u64,
    ni: Vec<u8>,
    nr: Vec<u8>,
    keys: Option<Keys>,
    iv: u64,
    init_i: Vec<u8>,
    init_r: Vec<u8>,
    transcript: IntAuth,
}
impl Session {
    fn schedule<'a>(&'a self, c: &'a Config) -> Schedule<'a> {
        Schedule {
            provider: c.provider.as_ref(),
            prf: c.prf,
            ni: &self.ni,
            nr: &self.nr,
            spi_i: self.i,
            spi_r: self.r,
        }
    }
    fn keys(&self) -> Result<&Keys> {
        self.keys.as_ref().ok_or(Error)
    }
}
const MAX_PARTS: usize = 128;
const MAX_PLAIN: usize = 65531;
struct Fragments {
    header: Option<Header>,
    count: usize,
    parts: [Option<(usize, usize)>; MAX_PARTS],
    storage: zeroize::Zeroizing<Vec<u8>>,
    assembled: Vec<u8>,
    inner: u8,
    first: Vec<u8>,
}
impl Fragments {
    fn new() -> Self {
        Self {
            header: None,
            count: 0,
            parts: [None; MAX_PARTS],
            storage: zeroize::Zeroizing::new(Vec::with_capacity(MAX_PLAIN)),
            assembled: Vec::with_capacity(MAX_PLAIN),
            inner: 0,
            first: Vec::with_capacity(65535),
        }
    }
    fn reset(&mut self) {
        use zeroize::Zeroize;
        self.storage.zeroize();
        self.parts.fill(None);
        self.count = 0;
        self.header = None;
        self.inner = 0
    }
    fn insert(&mut self, header: Header, index: usize, count: usize, part: &[u8]) -> Result<bool> {
        ensure((1..=MAX_PARTS).contains(&count) && index < count && !part.is_empty())?;
        if self.header != Some(header) || count > self.count {
            self.reset();
            self.header = Some(header);
            self.count = count;
        }
        if count < self.count || self.parts[index].is_some() {
            return Ok(false);
        }
        let start = self.storage.len();
        ensure(part.len() <= MAX_PLAIN - start)?;
        self.storage.extend_from_slice(part);
        self.parts[index] = Some((start, self.storage.len()));
        Ok(true)
    }
    fn assemble(&mut self) -> Option<Opened> {
        if self.count == 0 || self.parts[..self.count].iter().any(Option::is_none) {
            return None;
        }
        let mut aad: [u8; 32] = self.first.get(..32)?.try_into().ok()?;
        aad[16] = 46;
        let mut data = std::mem::take(&mut self.assembled);
        for &(start, end) in self.parts[..self.count].iter().flatten() {
            data.extend_from_slice(&self.storage[start..end])
        }
        let inner = self.inner;
        self.reset();
        Some((aad, data, inner))
    }
}
type Opened = ([u8; 32], Vec<u8>, u8);
pub struct Peer {
    missing: u8,
    successor: Option<Session>,
    soft: std::collections::BTreeSet<u32>,
    fragment_token: u64,
    // Responder keeps the previous outbound path active until protected Delete.
    replacement: Option<((u32, u32), (u32, u32))>,

    fragments: Fragments,
    mtu: usize,
    negotiated_frag: bool,
    endpoints: Option<(SocketAddr, SocketAddr)>,
    tcp: bool,

    c: Config,
    initiator: bool,
    stage: Stage,
    sa: Session,
    private: Option<Secret>,
    pending: Pending,
    id: u32,
    flight: Vec<Vec<u8>>,
    last: Vec<u8>,
    attempt: u8,
    token: u64,
    request_aad: Vec<u8>,
    request_plain: Vec<u8>,
    children: Vec<(u32, u32)>,
    negotiated_ppk: bool,
    unmixed: Option<Keys>,
    cookie: Vec<u8>,
    first_ke: Vec<u8>,
}
impl Peer {
    pub fn new(c: Config, initiator: bool) -> Result<Self> {
        ensure(
            !c.groups.is_empty()
                && c.groups.len() <= 8
                && c.groups
                    .iter()
                    .any(|g| matches!(g, Group::Kem768 | Group::Kem1024))
                && c.cookie_key.expose().len() >= 32,
        )?;
        for (j, g) in c.groups.iter().enumerate() {
            ensure(!c.groups[..j].contains(g))?
        }
        wire::selectors(&c.tsi).map_err(|_| Error)?;
        wire::selectors(&c.tsr).map_err(|_| Error)?;
        if let Some(p) = &c.ppk {
            ensure(!p.id.is_empty() && p.id.len() <= 64 && p.key.expose().len() >= 32)?
        }
        Ok(Self {
            missing: 0,
            successor: None,
            soft: Default::default(),
            fragment_token: 0,
            replacement: None,
            c,
            initiator,
            stage: Stage::Idle,
            sa: Session::default(),
            private: None,
            pending: Pending::default(),
            id: 0,
            flight: vec![],
            last: Vec::with_capacity(if initiator { 0 } else { 65535 }),
            attempt: 0,
            token: 0,
            request_aad: vec![],
            request_plain: vec![],
            children: vec![],
            negotiated_ppk: false,
            unmixed: None,
            cookie: vec![],
            first_ke: vec![],
            fragments: Fragments::new(),
            mtu: 1200,
            negotiated_frag: false,
            endpoints: None,
            tcp: false,
        })
    }
    pub fn endpoints(&mut self, local: SocketAddr, remote: SocketAddr) {
        self.endpoints = Some((local, remote))
    }
    pub fn datagram_limit(&mut self, limit: usize) -> Result<()> {
        ensure((576..=65507).contains(&limit))?;
        self.mtu = limit;
        Ok(())
    }
    pub fn use_tcp(&mut self) {
        self.tcp = true
    }
    pub fn established(&self) -> bool {
        self.stage == Stage::Ready
    }
    pub fn spis(&self) -> (u64, u64) {
        (self.sa.i, self.sa.r)
    }
    fn header(&self, exchange: u8) -> Header {
        Header {
            initiator: self.sa.i,
            responder: self.sa.r,
            exchange,
            flags: if self.initiator { 8 } else { 32 },
            id: self.id,
        }
    }
    fn timer(&mut self, ms: u64) -> Action {
        self.token += 1;
        Action::SetTimer {
            token: self.token,
            ms,
        }
    }
    fn send(&mut self, packets: Vec<Vec<u8>>, out: &mut Vec<Action>) {
        self.attempt = 0;
        self.flight = packets.clone();
        out.push(Action::SendPackets(packets));
        if self.initiator {
            out.push(self.timer(500))
        }
    }
    fn close(&mut self, out: &mut Vec<Action>) {
        self.sa = Session::default();
        self.fragments.reset();
        self.pending = Pending::default();
        self.unmixed = None;
        self.private = None;
        self.stage = Stage::Closed;
        self.successor = None;
        self.soft.clear();
        self.replacement = None;
        for (spi, _) in self.children.drain(..) {
            out.push(Action::DeleteChildSa(spi))
        }
        out.push(Action::Closed);
    }
    pub fn handle(&mut self, e: Event) -> Result<Vec<Action>> {
        let mut out = vec![];
        match e {
            Event::Activated { spi, success } => self.activated(spi, success, &mut out)?,
            Event::Installed { spi, success } => self.installed(spi, success, &mut out)?,
            Event::Control(cmd) => self.control(cmd, &mut out)?,
            Event::Lifetime(expiry) => self.lifetime(expiry, &mut out),
            Event::Timer(t) if t == self.token => self.timeout(&mut out),
            Event::FragmentTimeout(t)
                if t == self.fragment_token && self.fragments.header.is_some() =>
            {
                self.fragments.reset();
                out.push(Action::Audit(Audit::FragmentExpired))
            }
            Event::Timer(_) | Event::FragmentTimeout(_) => (),
            Event::Packet {
                bytes,
                source,
                half_open,
            } => self.packet(bytes, source, half_open, &mut out)?,
        }
        if self.initiator
            && self.established()
            && let Some(spi) = self.soft.pop_first()
        {
            self.control(Command::RekeySpi(spi), &mut out)?
        }
        Ok(out)
    }
    fn lifetime(&mut self, e: crate::esp_dataplane::Expiry, out: &mut Vec<Action>) {
        use crate::esp_dataplane::Expiry;
        match e {
            Expiry::Soft(spi)
                if self.initiator
                    && self.children.iter().any(|x| x.0 == spi)
                    && self.pending.replace.map(|p| p.0) != Some(spi)
                    && self.soft.insert(spi) =>
            {
                out.push(Action::Audit(Audit::SoftQueued))
            }
            Expiry::Soft(_) => (),
            Expiry::Hard(spi) => self.remove_child(spi, out),
        }
    }
    fn remove_child(&mut self, spi: u32, out: &mut Vec<Action>) {
        self.soft.remove(&spi);
        self.children.retain(|x| x.0 != spi);
        out.push(Action::DeleteChildSa(spi))
    }
    fn timeout(&mut self, out: &mut Vec<Action>) {
        match self.stage {
            Stage::Ready
            | Stage::Idle
            | Stage::Closed
            | Stage::Installing { .. }
            | Stage::Activating { .. } => (),
            Stage::Follow(_) if !self.initiator => {
                self.pending = Pending::default();
                self.fragments.reset();
                self.stage = Stage::Ready
            }
            _ if !self.initiator || self.attempt >= 5 => self.close(out),
            _ => {
                self.attempt += 1;
                if self.attempt == 3 && !self.tcp {
                    out.push(Action::ConnectTcp)
                }
                out.push(Action::SendPackets(self.flight.clone()));
                out.push(self.timer(500 << self.attempt))
            }
        }
    }
    fn packet(
        &mut self,
        bytes: &[u8],
        source: SocketAddr,
        half: usize,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        if matches!(
            self.stage,
            Stage::Installing { .. } | Stage::Activating { .. }
        ) {
            return Ok(());
        }
        if !self.initiator && matches_tag(&self.last, bytes) {
            out.push(Action::SendPackets(self.flight.clone()));
            return Ok(());
        }
        let Some(m) = self.decode_packet(bytes, out)? else {
            return Ok(());
        };
        let h = m.header;
        ensure(h.flags & 0x28 == if self.initiator { 32 } else { 8 } && h.id == self.id)?;
        if h.exchange == 34 {
            ensure(matches!(self.stage, Stage::Idle | Stage::Init))?;
            self.init_packet(&m, bytes, source, half, out)?;
        } else {
            ensure(h.initiator == self.sa.i && h.responder == self.sa.r)?;
            let empty = self.fragments.header.is_none();
            let Some((aad, plain, inner)) = self.open(&m, bytes)? else {
                if empty {
                    self.fragment_token += 1;
                    out.push(Action::SetFragmentTimer {
                        token: self.fragment_token,
                        ms: 10000,
                    })
                }
                return Ok(());
            };
            let result = self.protected(h.exchange, inner, &aad, &plain, out);
            if bytes[16] == 53 {
                use zeroize::Zeroize;
                self.fragments.assembled = plain;
                self.fragments.assembled.zeroize();
            }
            result?;
        }
        if !self.initiator && self.stage != Stage::Idle {
            if bytes[16] == 53 {
                std::mem::swap(&mut self.last, &mut self.fragments.first)
            } else {
                self.last.clear();
                self.last.extend_from_slice(bytes)
            }
        }
        Ok(())
    }
    fn decode_packet<'a>(
        &mut self,
        bytes: &'a [u8],
        out: &mut Vec<Action>,
    ) -> Result<Option<Message<'a>>> {
        let m = match Message::parse(bytes) {
            Ok(m) => m,
            Err(wire::NotifyError::InvalidKePayload)
                if self.stage == Stage::Init
                    && self.initiator
                    && matches!(self.c.groups[0], Group::Kem768 | Group::Kem1024)
                    && bytes.len() >= 28
                    && bytes[..8] == self.sa.i.to_be_bytes()
                    && bytes[18] == 34
                    && bytes[19] & 0x28 == 32
                    && bytes[20..24] == [0; 4] =>
            {
                self.kem_failure(34, out)?;
                return Ok(None);
            }
            Err(_) => return Err(Error),
        };
        Ok(Some(m))
    }
    fn protected(
        &mut self,
        x: u8,
        inner: u8,
        aad: &[u8],
        plain: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let decoded = wire::parse_chain(inner, plain, true);
        let expected = match (self.stage, x) {
            (Stage::Intermediate(n), 43) | (Stage::Follow(n), 44) => Some(self.c.groups[n]),
            (Stage::Create, 36) => Some(self.c.groups[0]),
            _ => None,
        };
        if self.initiator
            && let Some(g @ (Group::Kem768 | Group::Kem1024)) = expected
        {
            let invalid = match &decoded {
                Ok(p) if p.iter().any(|q| q.kind == 34) => share(p, g)
                    .and_then(|v| wire::check_kem(g as u16, true, v).map_err(|_| Error))
                    .is_err(),
                Err(wire::NotifyError::InvalidKePayload) => true,
                _ => false,
            };
            if invalid {
                return self.kem_failure(x, out);
            }
        }
        match decoded {
            Ok(p) => self.process(x, &p, aad, plain, out),
            Err(code) if !self.initiator && code != wire::NotifyError::UnsupportedCritical => {
                self.seal(x, vec![notify(code as u16, &[])], out)?;
                self.close(out);
                Ok(())
            }
            Err(_) => Err(Error),
        }
    }
    fn kem_failure(&mut self, x: u8, out: &mut Vec<Action>) -> Result<()> {
        out.push(Action::Audit(Audit::InvalidKem));
        self.private = None;
        self.pending = Pending::default();
        if matches!(x, 36 | 44) {
            self.next()?;
            self.control(Command::Delete, out)
        } else {
            self.close(out);
            Ok(())
        }
    }
    fn control(&mut self, cmd: Command, out: &mut Vec<Action>) -> Result<()> {
        ensure(self.initiator)?;
        if matches!(cmd, Command::Start) {
            ensure(self.stage == Stage::Idle)?;
            self.sa.i = u64::from_be_bytes(rand()?).max(1);
            self.sa.ni = rand::<32>()?.to_vec();
            let (sk, pk) = self.c.provider.initiate(self.c.groups[0])?;
            self.private = Some(sk);
            self.first_ke = pk;
            self.stage = Stage::Init;
            return self.send_init(out);
        }
        ensure(self.established())?;
        match cmd {
            Command::Start => Err(Error),
            Command::Ping | Command::Delete => {
                let del = matches!(cmd, Command::Delete);
                self.stage = Stage::Info(del);
                self.seal(
                    37,
                    if del {
                        vec![(42, vec![1, 0, 0, 0])]
                    } else {
                        vec![]
                    },
                    out,
                )
            }
            _ => self.begin_create(cmd, out),
        }
    }
    fn begin_create(&mut self, cmd: Command, out: &mut Vec<Action>) -> Result<()> {
        let ike = matches!(cmd, Command::RekeyIke);
        let replace = match cmd {
            Command::RekeyChild => Some(*self.children.last().ok_or(Error)?),
            Command::RekeySpi(spi) => {
                Some(*self.children.iter().find(|c| c.0 == spi).ok_or(Error)?)
            }
            _ => None,
        };
        self.pending = Pending {
            ike,
            replace,
            local: new_spi(ike)?,
            ni: rand::<32>()?.to_vec(),
            ..Default::default()
        };
        let mut b = vec![];
        if let Some((spi, _)) = replace {
            b.push((41, [&[3, 4, 64, 9][..], &spi.to_be_bytes()].concat()))
        }
        b.push((33, self.c.sa(ike, &self.pending.local, true)?));
        b.push((40, self.pending.ni.clone()));
        b.push(self.offer(0)?);
        if !ike {
            self.c.selectors(&mut b)
        }
        self.stage = Stage::Create;
        self.seal(36, b, out)
    }
    fn offer(&mut self, n: usize) -> Result<(u8, Vec<u8>)> {
        let g = self.c.groups[n];
        let (sk, pk) = self.c.provider.initiate(g)?;
        self.private = Some(sk);
        Ok(ke(g, pk))
    }
    fn send_init(&mut self, out: &mut Vec<Action>) -> Result<()> {
        let mut b = vec![];
        if !self.cookie.is_empty() {
            b.push(notify(16390, &self.cookie))
        }
        b.push((33, self.c.sa(true, &[], true)?));
        b.push(ke(self.c.groups[0], self.first_ke.clone()));
        b.push((
            40,
            if self.initiator {
                self.sa.ni.clone()
            } else {
                self.sa.nr.clone()
            },
        ));
        b.push(notify(16431, &[0, 5]));
        if self.initiator || self.negotiated_frag {
            b.push(notify(16430, &[]))
        }
        if let Some((local, remote)) = self.endpoints {
            for (code, addr) in [(16388, local), (16389, remote)] {
                b.push(notify(
                    code,
                    &crate::transport::nat_detection(self.sa.i, self.sa.r, addr),
                ))
            }
        }
        if self.c.groups.len() > 1 {
            b.push(notify(16438, &[]))
        }
        if self.c.ppk.is_some() && (self.initiator || self.negotiated_ppk) {
            b.push(notify(16435, &[]))
        }
        let packet = Message {
            header: self.header(34),
            payloads: views(&b),
        }
        .encode()
        .map_err(|_| Error)?;
        if self.initiator {
            self.sa.init_i = packet.clone()
        } else {
            self.sa.init_r = packet.clone()
        }
        self.send(vec![packet], out);
        Ok(())
    }
    fn init_error(
        &self,
        h: Header,
        code: wire::NotifyError,
        data: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<()> {
        ensure(!self.initiator)?;
        let b = vec![notify(code as u16, data)];
        let packet = Message {
            header: Header {
                flags: 32,
                responder: 0,
                ..h
            },
            payloads: views(&b),
        }
        .encode()
        .map_err(|_| Error)?;
        out.push(Action::SendPackets(vec![packet]));
        Ok(())
    }
    fn init_packet(
        &mut self,
        m: &Message,
        raw: &[u8],
        source: SocketAddr,
        half: usize,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let p = &m.payloads;
        let h = m.header;
        if !self.admit(p, h, source, half, out)? {
            return Ok(());
        }
        self.init_negotiated(m, raw, source, out)
    }
    fn init_negotiated(
        &mut self,
        m: &Message,
        raw: &[u8],
        source: SocketAddr,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let p = &m.payloads;
        let h = m.header;
        if self.c.check_sa(p, true, 0, true).is_err() {
            return self.init_error(h, wire::NotifyError::NoProposalChosen, &[], out);
        }
        if share(p, self.c.groups[0]).is_err() {
            return self.init_error(
                h,
                wire::NotifyError::InvalidKePayload,
                &(self.c.groups[0] as u16).to_be_bytes(),
                out,
            );
        }
        let float = self.capabilities(p, h, source)?;
        let nonce = one(p, 40)?;
        let g = self.c.groups[0];
        let v = share(p, g)?;
        if matches!(g, Group::Kem768 | Group::Kem1024)
            && wire::check_kem(g as u16, self.initiator, v).is_err()
        {
            if self.initiator {
                return self.kem_failure(34, out);
            }
            return self.init_error(h, wire::NotifyError::InvalidSyntax, &[], out);
        }
        let secret = if self.initiator {
            let shared = self
                .c
                .provider
                .finish(g, self.private.take().ok_or(Error)?, v)?;
            self.sa.r = h.responder;
            self.sa.nr = nonce.to_vec();
            self.sa.init_r = raw.to_vec();
            shared
        } else {
            let Ok((shared, pk)) = self.c.provider.respond(g, v) else {
                return self.init_error(h, wire::NotifyError::InvalidSyntax, &[], out);
            };
            self.sa.i = h.initiator;
            self.sa.r = u64::from_be_bytes(rand()?).max(1);
            self.sa.ni = nonce.to_vec();
            self.sa.nr = rand::<32>()?.to_vec();
            self.sa.init_i = raw.to_vec();
            self.first_ke = pk;
            self.send_init(out)?;
            shared
        };
        self.sa.keys = Some(self.sa.schedule(&self.c).initial(secret)?);
        if float {
            out.push(Action::FloatTo4500)
        }
        self.advance(1, out)
    }
    fn admit(
        &mut self,
        p: &[Payload],
        h: Header,
        source: SocketAddr,
        half: usize,
        out: &mut Vec<Action>,
    ) -> Result<bool> {
        if self.initiator {
            ensure(h.initiator == self.sa.i)?;
            if let Some(cookie) = note(p, 16390)? {
                ensure(h.responder == 0 && p.len() == 1 && self.cookie.is_empty())?;
                self.cookie = cookie.to_vec();
                self.send_init(out)?;
                return Ok(false);
            }
            ensure(h.responder != 0)?;
        } else {
            ensure(h.responder == 0)?;
            if half >= self.c.half_open_limit {
                let cookie = self.c.provider.prf(
                    self.c.prf,
                    self.c.cookie_key.expose(),
                    &[
                        &h.initiator.to_be_bytes(),
                        source.ip().to_string().as_bytes(),
                        one(p, 40)?,
                    ],
                );
                if !matches_tag(cookie.expose(), note(p, 16390)?.unwrap_or_default()) {
                    let b = vec![notify(16390, cookie.expose())];
                    let v = Message {
                        header: Header { flags: 32, ..h },
                        payloads: views(&b),
                    }
                    .encode()
                    .map_err(|_| Error)?;
                    out.push(Action::SendPackets(vec![v]));
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn capabilities(&mut self, p: &[Payload], h: Header, source: SocketAddr) -> Result<bool> {
        self.negotiated_frag = note(p, 16430)?.is_some();
        let mut float = false;
        if let (Some((local, _)), Some(src), Some(dst)) =
            (self.endpoints, note(p, 16388)?, note(p, 16389)?)
        {
            let hash = |addr| crate::transport::nat_detection(h.initiator, h.responder, addr);
            float = !self.tcp && (src != hash(source) || dst != hash(local));
        }
        ensure(
            note(p, 16431)?
                .ok_or(Error)?
                .as_chunks::<2>()
                .0
                .contains(&[0, 5]),
        )?;
        ensure(self.c.groups.len() == 1 || note(p, 16438)?.is_some())?;
        self.negotiated_ppk = self.c.ppk.is_some() && note(p, 16435)?.is_some();
        ensure(self.negotiated_ppk || !self.c.ppk.as_ref().is_some_and(|x| x.mandatory))?;
        let nonce = one(p, 40)?;
        ensure(
            nonce.len()
                >= match self.c.prf {
                    Prf::Sha384 => 24,
                    Prf::Sha512 => 32,
                },
        )?;
        Ok(float)
    }
    fn advance(&mut self, n: usize, out: &mut Vec<Action>) -> Result<()> {
        self.id = self.id.checked_add(1).ok_or(Error)?;
        if n < self.c.groups.len() {
            self.stage = Stage::Intermediate(n);
            if self.initiator {
                let b = vec![self.offer(n)?];
                self.seal(43, b, out)?
            }
        } else {
            self.stage = Stage::Auth;
            if self.negotiated_ppk {
                let k = self.sa.keys()?;
                let copy = |s: &Secret| Secret::new(s.expose());
                let duplicate = Keys {
                    d: copy(&k.d),
                    ei: copy(&k.ei),
                    er: copy(&k.er),
                    pi: copy(&k.pi),
                    pr: copy(&k.pr),
                };
                let ppk = self.c.ppk.as_ref().ok_or(Error)?;
                let mixed = self.sa.schedule(&self.c).mix_ppk(duplicate, &ppk.key)?;
                self.unmixed = self.sa.keys.replace(mixed);
            }
            if self.initiator {
                self.send_auth(out)?
            }
        }
        if !self.initiator {
            out.push(self.timer(30000))
        }
        Ok(())
    }
    fn signed(&self, i: bool, id: &[u8], keys: &Keys) -> Secret {
        self.sa.transcript.signed(
            &self.sa.schedule(&self.c),
            keys,
            i,
            if i { &self.sa.init_i } else { &self.sa.init_r },
            id,
            self.id,
        )
    }
    fn sign(&self, id: &[u8], keys: &Keys) -> Result<Vec<u8>> {
        let data = self.signed(self.initiator, id, keys);
        wire::encode_auth(
            self.c.scheme,
            &self
                .c
                .provider
                .sign(self.c.scheme, &self.c.signing, data.expose())?,
        )
        .map_err(|_| Error)
    }
    fn send_auth(&mut self, out: &mut Vec<Action>) -> Result<()> {
        let id = [&[11, 0, 0, 0][..], &self.c.local_id].concat();
        let sig = self.sign(&id, self.sa.keys()?)?;
        let mut b = vec![
            (if self.initiator { 35 } else { 36 }, id.clone()),
            (39, sig),
        ];
        if self.negotiated_ppk {
            let ppk = self.c.ppk.as_ref().ok_or(Error)?;
            if self.initiator {
                b.push(notify(16436, &[&[2][..], &ppk.id].concat()));
                if !ppk.mandatory {
                    b.push(notify(
                        16437,
                        &self.sign(&id, self.unmixed.as_ref().ok_or(Error)?)?[4..],
                    ))
                }
            } else {
                b.push(notify(16436, &[]))
            }
        }
        self.pending.local = new_spi(false)?;
        b.push((33, self.c.sa(false, &self.pending.local, false)?));
        self.c.selectors(&mut b);
        self.seal(35, b, out)
    }
    fn auth(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        let id = one(p, if self.initiator { 36 } else { 35 })?;
        ensure(id[0] == 11 && id[4..] == self.c.peer_id)?;
        let mut sig = one(p, 39)?.to_vec();
        let mut fallback = false;
        if self.negotiated_ppk {
            let ppk = self.c.ppk.as_ref().ok_or(Error)?;
            let identity = note(p, 16436)?;
            let accepted = if self.initiator {
                identity.is_some()
            } else {
                identity.ok_or(Error)? == [&[2][..], &ppk.id].concat()
            };
            if !accepted {
                ensure(!ppk.mandatory)?;
                if !self.initiator {
                    sig = [&[14, 0, 0, 0][..], note(p, 16437)?.ok_or(Error)?].concat()
                }
                fallback = true;
            }
        }
        let (scheme, sig) = wire::authentication(&sig).map_err(|_| Error)?;
        ensure(scheme as u8 == self.c.scheme as u8)?;
        let keys = if fallback {
            self.unmixed.as_ref().ok_or(Error)?
        } else {
            self.sa.keys()?
        };
        let data = self.signed(!self.initiator, id, keys);
        self.c
            .provider
            .verify(scheme, &self.c.peer_key, data.expose(), sig)?;
        self.c.check_ts(p)?;
        self.pending.remote = self.c.check_sa(p, false, 4, false)?;
        if fallback {
            self.sa.keys = self.unmixed.take();
            self.negotiated_ppk = false
        }
        self.unmixed = None;
        if !self.initiator {
            self.send_auth(out)?
        }
        self.pending.ni = self.sa.ni.clone();
        self.pending.nr = self.sa.nr.clone();
        self.complete(out)
    }
    fn seal(&mut self, exchange: u8, b: Bodies, out: &mut Vec<Action>) -> Result<()> {
        let mut plain = vec![];
        wire::append_chain(&mut plain, &views(&b)).map_err(|_| Error)?;
        let inner = b.first().map_or(0, |x| x.0);
        let frag = !self.tcp && plain.len() + 57 > self.mtu;
        ensure(!frag || self.negotiated_frag)?;
        let limit = if frag {
            self.mtu - 61
        } else {
            plain.len().max(1)
        };
        let count = plain.len().div_ceil(limit).max(1);
        ensure(count <= 128 && plain.len() <= 65503)?;
        let mut packets = vec![];
        for j in 0..count {
            let part = &plain[j * limit..((j + 1) * limit).min(plain.len())];
            let mut padded = part.to_vec();
            padded.push(0);
            let iv = self.sa.iv.to_be_bytes();
            self.sa.iv = self.sa.iv.checked_add(1).ok_or(Error)?;
            let mut buf = vec![];
            if frag {
                buf.extend(((j + 1) as u16).to_be_bytes());
                buf.extend((count as u16).to_be_bytes())
            }
            buf.resize(buf.len() + 8 + padded.len() + 16, 0);
            let mut packet = Message {
                header: self.header(exchange),
                payloads: vec![Payload {
                    kind: if frag { 53 } else { 46 },
                    inner: if j == 0 { inner } else { 0 },
                    critical: false,
                    body: &buf,
                }],
            }
            .encode()
            .map_err(|_| Error)?;
            packet.truncate(if frag { 36 } else { 32 });
            let data = self.crypt(true, &packet, &iv, &padded)?;
            if j == 0 {
                self.request_aad = packet[..32].to_vec();
                self.request_aad[16] = 46
            }
            packet.extend(iv);
            packet.extend(data);
            packets.push(packet);
        }
        self.request_plain = plain;
        self.send(packets, out);
        Ok(())
    }
    fn crypt(&self, enc: bool, aad: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let k = self.sa.keys()?;
        let sk = if enc == self.initiator { &k.ei } else { &k.er };
        let key = Secret::new(&sk.expose()[..32]);
        let nonce = [&sk.expose()[32..], iv].concat();
        self.c.provider.aead(
            self.c.cipher,
            enc,
            &key,
            nonce.as_slice().try_into().map_err(|_| Error)?,
            aad,
            data,
        )
    }
    fn open(&mut self, m: &Message, raw: &[u8]) -> Result<Option<Opened>> {
        ensure(m.payloads.len() == 1)?;
        let payload = m.payloads[0];
        let frag = payload.kind == 53;
        ensure(payload.kind == 46 || (frag && self.negotiated_frag))?;
        let offset = if frag { 4 } else { 0 };
        let b = &payload.body[offset..];
        let mut plain = self.crypt(false, &raw[..32 + offset], &b[..8], &b[8..])?;
        let pad = plain.pop().ok_or(Error)? as usize;
        plain.truncate(plain.len().checked_sub(pad).ok_or(Error)?);
        if !frag {
            self.fragments.reset();
            return Ok(Some((
                raw[..32].try_into().map_err(|_| Error)?,
                plain,
                payload.inner,
            )));
        }
        let b = payload.body;
        let index = u16::from_be_bytes([b[0], b[1]]) as usize - 1;
        let count = u16::from_be_bytes([b[2], b[3]]) as usize;
        let f = &mut self.fragments;
        if !f.insert(m.header, index, count, &plain)? {
            return Ok(None);
        }
        if index == 0 {
            f.inner = payload.inner;
            f.first.clear();
            f.first.extend_from_slice(raw)
        }
        Ok(f.assemble())
    }
    fn exchange(&mut self, n: usize, p: &[Payload]) -> Result<(Secret, Bodies)> {
        let g = self.c.groups[n];
        let v = share(p, g)?;
        if matches!(g, Group::Kem768 | Group::Kem1024) {
            wire::check_kem(g as u16, self.initiator, v).map_err(|_| Error)?
        }
        if self.initiator {
            Ok((
                self.c
                    .provider
                    .finish(g, self.private.take().ok_or(Error)?, v)?,
                vec![],
            ))
        } else {
            let (shared, pk) = self.c.provider.respond(g, v)?;
            Ok((shared, vec![ke(g, pk)]))
        }
    }
    fn process(
        &mut self,
        x: u8,
        p: &[Payload],
        aad: &[u8],
        plain: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<()> {
        match (self.stage, x) {
            (Stage::Intermediate(n), 43) => self.intermediate(n, p, aad, plain, out),
            (Stage::Auth, 35) => self.authenticate(p, out),
            (Stage::Ready, 44) if !self.initiator => {
                self.seal(44, vec![notify(47, &[])], out)?;
                out.push(Action::Audit(Audit::StateNotFound));
                self.next()
            }
            (Stage::Follow(_), 44) | (Stage::Create, 36)
                if self.initiator && (note(p, 47)? == Some(&[]) || note(p, 43)? == Some(&[])) =>
            {
                self.pending = Pending::default();
                self.private = None;
                out.push(Action::Audit(if note(p, 47)?.is_some() {
                    self.missing = self.missing.saturating_add(1);
                    Audit::StateNotFound
                } else {
                    Audit::InstallFailed
                }));
                self.next()?;
                // RFC 9370 §2.2.4. Allow two retries after the initial missing state.
                if self.missing >= 3 {
                    self.control(Command::Delete, out)?
                }
                Ok(())
            }
            (Stage::Ready, 36) if !self.initiator && self.replacement.is_some() => {
                self.seal(36, vec![notify(43, &[])], out)?;
                self.next()
            }
            (Stage::Ready, 36) if !self.initiator => self.create(p, out),
            (Stage::Create, 36) => self.create(p, out),
            (Stage::Follow(n), 44) => {
                if !self.initiator {
                    ensure(note(p, 16441)? == Some(&self.pending.link))?
                }
                let (secret, b) = self.exchange(n, p)?;
                self.pending.secrets.push(secret);
                self.follow(n + 1, p, b, out)
            }
            (_, 37) => self.informational(p, out),
            _ => Err(Error),
        }
    }
    fn informational(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        match self.stage {
            Stage::RetireIke => self.finish_ike(p, out),
            Stage::RetireChild {
                local,
                remote,
                rollback,
                replacement,
            } => {
                if let Some(spi) = replacement
                    && note(p, 43)? == Some(&[])
                {
                    let other = self.children.iter().find(|c| c.0 == spi).ok_or(Error)?.1;
                    self.remove_child(spi, out);
                    out.push(Action::Audit(Audit::InstallFailed));
                    self.next()?;
                    return self.retire(spi, other, None, out);
                }
                ensure(one(p, 42)? == delete_body(remote))?;
                if !rollback {
                    self.remove_child(local, out)
                }
                self.next()
            }
            Stage::Ready
                if !self.initiator
                    && p.first()
                        .is_some_and(|v| v.kind == 42 && v.body.first() == Some(&3)) =>
            {
                self.child_delete(p, out)
            }
            Stage::Ready | Stage::Follow(_) if !self.initiator => {
                let del = !p.is_empty();
                if del {
                    ensure(one(p, 42)? == [1, 0, 0, 0])?
                }
                self.seal(37, vec![], out)?;
                if del {
                    self.close(out)
                } else {
                    self.next()?
                }
                Ok(())
            }
            Stage::Info(del) => {
                ensure(p.is_empty())?;
                if del {
                    self.close(out)
                } else {
                    self.next()?
                }
                Ok(())
            }
            _ => Err(Error),
        }
    }
    fn intermediate(
        &mut self,
        n: usize,
        p: &[Payload],
        aad: &[u8],
        plain: &[u8],
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let (shared, b) = self.exchange(n, p)?;
        if !self.initiator {
            self.seal(43, b, out)?
        }
        let local = Intermediate {
            aad: &self.request_aad,
            plaintext: &self.request_plain,
        };
        let remote = Intermediate {
            aad,
            plaintext: plain,
        };
        let (i, r) = if self.initiator {
            (local, remote)
        } else {
            (remote, local)
        };
        let mut t = std::mem::take(&mut self.sa.transcript);
        t.record(&self.sa.schedule(&self.c), self.sa.keys()?, i, r)?;
        self.sa.transcript = t;
        let old = self.sa.keys.take().ok_or(Error)?;
        self.sa.keys = Some(self.sa.schedule(&self.c).stir(old, shared)?);
        self.sa.iv = 0;
        self.advance(n + 1, out)
    }
    fn authenticate(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        if self.auth(p, out).is_err() {
            if !self.initiator {
                let code = if self.c.check_ts(p).is_err() {
                    wire::NotifyError::TsUnacceptable
                } else if self.c.check_sa(p, false, 4, false).is_err() {
                    wire::NotifyError::NoProposalChosen
                } else {
                    wire::NotifyError::AuthenticationFailed
                };
                self.seal(35, vec![notify(code as u16, &[])], out)?;
            }
            out.push(Action::Audit(Audit::AuthenticationFailed));
            self.close(out)
        }
        Ok(())
    }
    fn next(&mut self) -> Result<()> {
        self.stage = Stage::Ready;
        self.id = self.id.checked_add(1).ok_or(Error)?;
        self.token += 1;
        Ok(())
    }
    fn create(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        let ike = wire::proposals(one(p, 33)?).map_err(|_| Error)?[0].protocol == 1;
        let remote = self.c.check_sa(p, ike, if ike { 8 } else { 4 }, true)?;
        let nonce = one(p, 40)?;
        ensure(
            nonce.len()
                >= match self.c.prf {
                    Prf::Sha384 => 24,
                    Prf::Sha512 => 32,
                },
        )?;
        if !ike {
            self.c.check_ts(p)?
        }
        let mut b = vec![];
        if self.initiator {
            ensure(ike == self.pending.ike)?;
            self.pending.nr = nonce.to_vec();
        } else {
            let mut replace = None;
            for payload in p.iter().filter(|v| v.kind == 41) {
                let n = wire::notification(payload.body).map_err(|_| Error)?;
                if n.code == 16393 {
                    ensure(!ike && n.protocol == 3 && replace.is_none() && n.data.is_empty())?;
                    replace = Some(
                        *self
                            .children
                            .iter()
                            .find(|x| n.spi == x.1.to_be_bytes())
                            .ok_or(Error)?,
                    );
                }
            }
            self.pending = Pending {
                ike,
                replace,
                ni: nonce.to_vec(),
                nr: rand::<32>()?.to_vec(),
                local: new_spi(ike)?,
                ..Default::default()
            };
            b.push((33, self.c.sa(ike, &self.pending.local, true)?));
            b.push((40, self.pending.nr.clone()));
        }
        self.pending.remote = remote;
        let (secret, ke) = self.exchange(0, p)?;
        self.pending.secrets.push(secret);
        b.extend(ke);
        if !ike && !self.initiator {
            self.c.selectors(&mut b)
        }
        self.follow(1, p, b, out)
    }
    fn follow(
        &mut self,
        n: usize,
        p: &[Payload],
        mut b: Bodies,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let more = n < self.c.groups.len();
        if !self.initiator {
            if more {
                self.pending.link = rand::<16>()?.to_vec();
                b.push(notify(16441, &self.pending.link))
            }
            self.seal(if n == 1 { 36 } else { 44 }, b, out)?;
        } else {
            ensure(note(p, 16441)?.is_some() == more)?
        }
        if !more {
            return self.complete(out);
        }
        self.stage = Stage::Follow(n);
        self.id = self.id.checked_add(1).ok_or(Error)?;
        if self.initiator {
            let b = vec![self.offer(n)?, notify(16441, note(p, 16441)?.ok_or(Error)?)];
            self.seal(44, b, out)?
        } else {
            out.push(self.timer(15000))
        }
        Ok(())
    }
    fn complete(&mut self, out: &mut Vec<Action>) -> Result<()> {
        self.missing = 0;
        let pending = std::mem::take(&mut self.pending);
        let mut s = self.sa.schedule(&self.c);
        s.ni = &pending.ni;
        s.nr = &pending.nr;
        if pending.ike {
            let (i, r) = if self.initiator {
                (pending.local, pending.remote)
            } else {
                (pending.remote, pending.local)
            };
            s.spi_i = u64::from_be_bytes(i.try_into().map_err(|_| Error)?);
            s.spi_r = u64::from_be_bytes(r.try_into().map_err(|_| Error)?);
            let keys = s.rekey(self.c.prf, &self.sa.keys()?.d, pending.secrets)?;
            self.successor = Some(Session {
                i: s.spi_i,
                r: s.spi_r,
                keys: Some(keys),
                ..Default::default()
            });
            self.next()?;
            self.stage = Stage::RetireIke;
            if self.initiator {
                self.seal(37, vec![(42, vec![1, 0, 0, 0])], out)?
            } else {
                out.push(self.timer(30000))
            }
        } else {
            let keymat = s.child(&self.sa.keys()?.d, pending.secrets)?;
            self.stage_child(pending.local, pending.remote, pending.replace, keymat, out)?
        }
        Ok(())
    }
    fn stage_child(
        &mut self,
        local: Vec<u8>,
        remote: Vec<u8>,
        old: Option<(u32, u32)>,
        keymat: Secret,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        let inbound = u32::from_be_bytes(local.try_into().map_err(|_| Error)?);
        let outbound = u32::from_be_bytes(remote.try_into().map_err(|_| Error)?);
        let exchange = match self.stage {
            Stage::Auth => 35,
            Stage::Follow(_) => 44,
            _ => 36,
        };
        // Keep the complete encrypted reply in flight until the host confirms installation.
        if !self.initiator {
            out.retain(|a| !matches!(a, Action::SendPackets(_)))
        }
        self.stage = Stage::Installing {
            local: inbound,
            remote: outbound,
            old,
            exchange,
        };
        self.token += 1;
        out.push(Action::InstallChildSa(Child {
            inbound,
            outbound,
            initiator: self.initiator,
            cipher: self.c.cipher,
            keymat,
            tsi: self.c.tsi.clone(),
            tsr: self.c.tsr.clone(),
        }));
        Ok(())
    }
    fn finish_ike(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        if self.initiator {
            ensure(p.is_empty())?
        } else {
            ensure(one(p, 42)? == [1, 0, 0, 0])?;
            self.seal(37, vec![], out)?
        }
        self.sa = self.successor.take().ok_or(Error)?;
        self.stage = Stage::Ready;
        self.token += 1;
        self.id = 0;
        out.push(Action::Audit(Audit::IkeRotated));
        Ok(())
    }
    fn installed(&mut self, spi: u32, success: bool, out: &mut Vec<Action>) -> Result<()> {
        let Stage::Installing {
            local,
            remote,
            old,
            exchange,
        } = self.stage
        else {
            return Err(Error);
        };
        ensure(local == spi)?;
        if !success {
            out.push(Action::Audit(Audit::InstallFailed));
            if !self.initiator {
                self.seal(exchange, vec![notify(43, &[])], out)?
            }
            if exchange == 35 {
                if self.initiator {
                    self.next()?;
                    self.control(Command::Delete, out)?
                } else {
                    self.close(out)
                }
                return Ok(());
            }
            self.next()?;
            if self.initiator {
                self.retire(local, remote, None, out)?
            }
            return Ok(());
        }
        self.children.push((local, remote));
        if let Some(previous) = old
            && !self.initiator
        {
            self.replacement = Some((previous, (local, remote)));
            out.push(Action::SendPackets(self.flight.clone()));
            return self.next();
        }
        self.stage = Stage::Activating {
            new: (local, remote),
            old,
            exchange,
        };
        out.push(Action::ActivateChildSa(local));
        Ok(())
    }
    fn activated(&mut self, spi: u32, success: bool, out: &mut Vec<Action>) -> Result<()> {
        let Stage::Activating {
            new: (local, remote),
            old,
            exchange,
        } = self.stage
        else {
            return Err(Error);
        };
        ensure(spi == local)?;
        if !success {
            if !self.initiator
                && let Some(previous) = old
            {
                self.replacement = Some((previous, (local, remote)));
                out.push(Action::Audit(Audit::InstallFailed));
                self.seal(37, vec![notify(43, &[])], out)?;
                return self.next();
            }
            self.remove_child(local, out);
            self.stage = Stage::Installing {
                local,
                remote,
                old,
                exchange,
            };
            return self.installed(local, false, out);
        }
        out.push(Action::Audit(Audit::ChildActivated));
        if !self.initiator {
            if let Some((previous, _)) = old {
                self.remove_child(previous, out);
                self.seal(37, vec![(42, delete_body(previous))], out)?;
            } else {
                out.push(Action::SendPackets(self.flight.clone()))
            }
        }
        self.next()?;
        if self.initiator
            && let Some(previous) = old
        {
            self.retire(previous.0, previous.1, Some(local), out)?
        }
        Ok(())
    }
    fn retire(
        &mut self,
        local: u32,
        remote: u32,
        replacement: Option<u32>,
        out: &mut Vec<Action>,
    ) -> Result<()> {
        self.stage = Stage::RetireChild {
            local,
            remote,
            rollback: replacement.is_none(),
            replacement,
        };
        self.seal(37, vec![(42, delete_body(local))], out)
    }
    fn child_delete(&mut self, p: &[Payload], out: &mut Vec<Action>) -> Result<()> {
        let body = one(p, 42)?;
        let local = if let Some((old, new)) = self.replacement {
            if body == delete_body(old.1) {
                self.replacement = None;
                self.stage = Stage::Activating {
                    new,
                    old: Some(old),
                    exchange: 37,
                };
                out.push(Action::ActivateChildSa(new.0));
                return Ok(());
            }
            ensure(body == delete_body(new.1))?;
            self.replacement = None;
            new.0
        } else {
            self.children
                .iter()
                .find(|pair| body == delete_body(pair.1))
                .ok_or(Error)?
                .0
        };
        self.remove_child(local, out);
        self.seal(37, vec![(42, delete_body(local))], out)?;
        self.next()
    }
}
fn delete_body(spi: u32) -> Vec<u8> {
    [&[3, 4, 0, 1][..], &spi.to_be_bytes()].concat()
}
fn new_spi(ike: bool) -> Result<Vec<u8>> {
    if ike {
        Ok(u64::from_be_bytes(rand()?).max(1).to_be_bytes().to_vec())
    } else {
        Ok(u32::from_be_bytes(rand()?).max(256).to_be_bytes().to_vec())
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    #[test]
    fn reassembly_limits() {
        let mut f = Fragments::new();
        let header = Header {
            initiator: 1,
            responder: 2,
            exchange: 43,
            flags: 8,
            id: 1,
        };
        let cap = f.storage.capacity();
        assert!(f.insert(header, 0, MAX_PARTS + 1, &[1]).is_err());
        assert!(f.insert(header, 0, 2, &vec![0; MAX_PLAIN]).unwrap());
        assert!(!f.insert(header, 0, 2, &[1]).unwrap());
        assert!(f.insert(header, 1, 2, &[1]).is_err());
        f.reset();
        assert!(f.storage.is_empty());
        assert_eq!(f.storage.capacity(), cap);
        let scratch = f.assembled.as_ptr();
        f.first.extend([0; 32]);
        for index in (0..MAX_PARTS).rev() {
            assert!(f.insert(header, index, MAX_PARTS, &[index as u8]).unwrap())
        }
        let (_, data, _) = f.assemble().unwrap();
        assert_eq!(data.as_ptr(), scratch);
        assert!(data.into_iter().eq(0..MAX_PARTS as u8));
    }
}

#[cfg(test)]
mod kem_cleanup {
    use super::*;
    fn fixture(i: bool) -> Peer {
        let ts = wire::encode_selectors(&[wire::Selector {
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: &[0; 4],
            end: &[255; 4],
        }])
        .unwrap();
        let c = Config {
            provider: Box::new(RustCrypto),
            groups: vec![Group::P384, Group::Kem768],
            prf: Prf::Sha384,
            cipher: Cipher::Aes256Gcm,
            scheme: Scheme::Ml65,
            signing: Secret::new(&[0; 32]),
            peer_key: vec![],
            local_id: vec![1],
            peer_id: vec![2],
            tsi: ts.clone(),
            tsr: ts,
            ppk: None,
            cookie_key: Secret::new(&[0; 32]),
            half_open_limit: 1,
        };
        let mut p = Peer::new(c, i).unwrap();
        p.sa.i = 1;
        p.sa.r = 2;
        p.sa.ni = vec![1; 32];
        p.sa.nr = vec![2; 32];
        p.sa.keys = Some(p.sa.schedule(&p.c).initial(Secret::new(&[7; 48])).unwrap());
        p.id = 2;
        p.stage = Stage::Ready;
        p
    }
    #[test]
    fn malformed_ciphertext_stops_and_deletes() {
        for (stage, x) in [
            (Stage::Intermediate(1), 43),
            (Stage::Follow(1), 44),
            (Stage::Create, 36),
        ] {
            let mut a = fixture(true);
            let mut b = fixture(false);
            b.use_tcp();
            if x == 36 {
                a.c.groups = vec![Group::Kem768]
            }
            a.stage = stage;
            a.private = Some(Secret::random(64).unwrap());
            a.pending.secrets.push(Secret::random(32).unwrap());
            let mut response = vec![];
            b.seal(x, vec![ke(Group::Kem768, vec![1; 1184])], &mut response)
                .unwrap();
            let out = a.handle(packet(&b.flight[0])).unwrap();
            assert!(a.private.is_none() && a.pending.secrets.is_empty());
            assert!(matches!(out[0], Action::Audit(Audit::InvalidKem)));
            assert!(!out.iter().any(|v| matches!(v, Action::InstallChildSa(_))));
            if x == 43 {
                assert!(a.sa.keys.is_none());
                assert_eq!(a.stage, Stage::Closed);
                continue;
            }
            b.next().unwrap();
            assert_eq!(a.flight[0][18], 37);
            b.handle(packet(&a.flight[0])).unwrap();
            a.handle(packet(&b.flight[0])).unwrap();
            assert!(a.sa.keys.is_none() && b.sa.keys.is_none())
        }
    }
    fn packet(bytes: &[u8]) -> Event<'_> {
        Event::Packet {
            bytes,
            source: "127.0.0.1:500".parse().unwrap(),
            half_open: 0,
        }
    }
}
