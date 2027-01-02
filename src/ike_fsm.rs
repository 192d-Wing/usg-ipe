//! One pinned peer, one outstanding request. Caller supplies monotonic timers
//! and the observed source address. No sockets or global SA table.
mod policy;
use crate::{
    crypto::*,
    schedule::*,
    wire::{self, Header, MessageView, Payload, Payloads, Transform},
};
use hmac::digest::block_api::secret_bytes;
use policy::Binding;
pub use policy::{MAX_TUNNELS, TunnelPolicy};
use std::net::SocketAddr;
use zeroize::{Zeroize, Zeroizing};
// The profile emits fewer than 16 payloads in any single exchange.
#[derive(Default)]
struct Bodies {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    ranges: [(u8, usize, usize); 16],
    len: usize,
    used: usize,
}
impl Bodies {
    fn new() -> Self {
        Self {
            bytes: zeroize::Zeroizing::new(Vec::with_capacity(wire::MAX_OUTBOUND_PLAIN)),
            ranges: [(0, 0, 0); 16],
            len: 0,
            used: 0,
        }
    }
    fn push(&mut self, kind: u8, parts: &[&[u8]]) -> Result<()> {
        let range = self.ranges.get_mut(self.len).ok_or(Error)?;
        let end = parts.iter().try_fold(self.used, |len, part| {
            len.checked_add(part.len()).ok_or(Error)
        })?;
        ensure(end <= self.bytes.capacity() && end <= wire::MAX_OUTBOUND_PLAIN)?;
        for part in parts {
            self.bytes.extend_from_slice(part)
        }
        *range = (kind, self.used, end);
        self.len += 1;
        self.used = end;
        Ok(())
    }
    fn notify(&mut self, code: u16, data: &[u8]) -> Result<()> {
        self.push(41, &[&[0, 0], &code.to_be_bytes(), data])
    }
    fn ke(&mut self, group: Group, data: &[u8]) -> Result<()> {
        self.push(34, &[&(group as u16).to_be_bytes(), &[0, 0], data])
    }
    fn reset(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
        self.used = 0;
    }
    fn body(&self, index: usize) -> &[u8] {
        let (_, start, end) = self.ranges[index];
        &self.bytes[start..end]
    }
    fn views(&self) -> impl Iterator<Item = Payload<'_>> + Clone {
        self.ranges[..self.len]
            .iter()
            .map(|&(kind, start, end)| Payload::new(kind, &self.bytes[start..end]))
    }
}
#[derive(Clone, Copy)]
struct Bytes<const N: usize> {
    data: [u8; N],
    len: usize,
}
impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Self {
            data: [0; N],
            len: 0,
        }
    }
}
impl<const N: usize> Bytes<N> {
    fn from_slice(bytes: &[u8]) -> Result<Self> {
        let mut value = Self::default();
        value
            .data
            .get_mut(..bytes.len())
            .ok_or(Error)?
            .copy_from_slice(bytes);
        value.len = bytes.len();
        Ok(value)
    }
}
impl<const N: usize> std::ops::Deref for Bytes<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data[..self.len]
    }
}
struct SharedSecrets {
    values: [Secret; 8],
    len: usize,
}
impl Default for SharedSecrets {
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|_| Secret::empty()),
            len: 0,
        }
    }
}
impl SharedSecrets {
    fn push_with(&mut self, write: impl FnOnce(&mut Secret) -> Result<()>) -> Result<()> {
        let mut slot = ResetOnDrop::new(self.values.get_mut(self.len).ok_or(Error)?);
        write(slot.value)?;
        slot.committed = true;
        self.len += 1;
        Ok(())
    }
    fn as_slice(&self) -> &[Secret] {
        &self.values[..self.len]
    }

    fn truncate(&mut self, len: usize) {
        for slot in &mut self.values[len..self.len] {
            *slot = Secret::empty();
        }
        self.len = len;
    }

    fn wipe_checked(&mut self) -> bool {
        let verified = self.values[..self.len]
            .iter_mut()
            .fold(true, |ok, secret| secret.wipe_checked() & ok);
        self.len = 0;
        verified
    }
}
fn rand<const N: usize>() -> Result<[u8; N]> {
    let mut v = [0; N];
    getrandom::fill(&mut v).map_err(|_| Error)?;
    Ok(v)
}
fn ensure(b: bool) -> Result<()> {
    b.then_some(()).ok_or(Error)
}
fn one<'a>(p: Payloads<'a>, kind: u8) -> Result<&'a [u8]> {
    let mut it = p.iter().filter(|x| x.kind == kind);
    let v = it.next().ok_or(Error)?;
    ensure(it.next().is_none())?;
    Ok(v.body)
}
fn note<'a>(p: Payloads<'a>, code: u16) -> Result<Option<&'a [u8]>> {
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
fn share<'a>(p: Payloads<'a>, g: Group) -> Result<&'a [u8]> {
    let (id, data) = wire::key_exchange(one(p, 34)?).map_err(|_| Error)?;
    ensure(id == g as u16)?;
    Ok(data)
}
pub struct Ppk {
    pub id: Vec<u8>,
    pub key: Secret,
    pub mandatory: bool,
}
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum EspIv {
    #[default]
    Implicit,
    Explicit,
}
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum EspIvPolicy {
    #[default]
    ImplicitOnly,
    PreferImplicit,
    ExplicitOnly,
}
impl EspIvPolicy {
    fn modes(self) -> &'static [EspIv] {
        match self {
            Self::ImplicitOnly => &[EspIv::Implicit],
            Self::PreferImplicit => &[EspIv::Implicit, EspIv::Explicit],
            Self::ExplicitOnly => &[EspIv::Explicit],
        }
    }
    fn selected(mode: EspIv) -> Self {
        match mode {
            EspIv::Implicit => Self::ImplicitOnly,
            EspIv::Explicit => Self::ExplicitOnly,
        }
    }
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
    fn transforms(&self, ike: bool, ke: bool, iv: EspIv) -> ([Transform<'static>; 11], usize) {
        self.transforms_for(ike, ke, iv, &self.groups)
    }
    fn transforms_for(
        &self,
        ike: bool,
        ke: bool,
        iv: EspIv,
        groups: &[Group],
    ) -> ([Transform<'static>; 11], usize) {
        let cipher = match self.cipher {
            Cipher::Aes256Gcm => Transform {
                kind: 1,
                id: if ike || iv == EspIv::Explicit { 20 } else { 30 },
                attributes: &[128, 14, 1, 0],
            },
            Cipher::ChaCha20Poly1305 => Transform {
                kind: 1,
                id: if ike || iv == EspIv::Explicit { 28 } else { 31 },
                attributes: &[],
            },
        };
        let mut t = [cipher; 11];
        let mut len = 1;
        let mut push = |value| {
            t[len] = value;
            len += 1;
        };
        if ike {
            push(Transform {
                kind: 2,
                id: match self.prf {
                    Prf::Sha384 => 6,
                    Prf::Sha512 => 7,
                },
                attributes: &[],
            })
        }
        if ke {
            for (j, g) in groups.iter().enumerate() {
                push(Transform {
                    kind: if j == 0 { 4 } else { 5 + j as u8 },
                    id: *g as u16,
                    attributes: &[],
                })
            }
        }
        if !ike {
            push(Transform {
                kind: 5,
                id: 1,
                attributes: &[],
            })
        }
        (t, len)
    }
    fn push_sa(
        &self,
        b: &mut Bodies,
        ike: bool,
        spi: &[u8],
        ke: bool,
        policy: EspIvPolicy,
        number: u8,
    ) -> Result<()> {
        let modes = policy.modes();
        let (mut transforms, mut n) = self.transforms(ike, ke, modes[0]);
        if !ike && modes.len() == 2 {
            transforms.copy_within(1..n, 2);
            transforms[1] = self.transforms(false, false, modes[1]).0[0];
            n += 1;
        }
        let mut bytes = [0; 112];
        let n = wire::encode_proposal_into(
            number,
            if ike { 1 } else { 3 },
            spi,
            &transforms[..n],
            false,
            &mut bytes,
        )
        .map_err(|_| Error)?;
        b.push(33, &[&bytes[..n]])
    }
    fn check_sa<'a>(
        &self,
        p: Payloads<'a>,
        ike: bool,
        n: usize,
        ke: bool,
        policy: EspIvPolicy,
        response: bool,
    ) -> Result<(&'a [u8], EspIv, u8)> {
        let b = one(p, 33)?;
        let mut selected = None;
        let mut proposals = 0;
        wire::visit_proposals(b, |number, protocol, data, got| {
            proposals += 1;
            if selected.is_none()
                && proposals <= 16
                && protocol == if ike { 1 } else { 3 }
                && data.len() == n
            {
                selected = self
                    .select_transforms(&got, ike, ke, policy, response)
                    .map(|iv| (data, iv, number));
            }
        })
        .map_err(|_| Error)?;
        let (spi, iv, number) = selected.ok_or(Error)?;
        ensure(proposals <= 16 && number as usize <= proposals && (!response || proposals == 1))?;
        if n > 0 {
            ensure(spi.iter().any(|b| *b != 0))?
        }
        if n == 4 {
            ensure(u32::from_be_bytes(spi.try_into().map_err(|_| Error)?) >= 256)?
        }
        Ok((spi, iv, number))
    }
    fn select_transforms(
        &self,
        got: &wire::Transforms<'_>,
        ike: bool,
        ke: bool,
        policy: EspIvPolicy,
        response: bool,
    ) -> Option<EspIv> {
        for &iv in policy.modes() {
            let (expected, count) = self.transforms(ike, ke, iv);
            if policy::accepts(got, &expected[..count], response) {
                return Some(iv);
            }
        }
        None
    }
}

pub enum Command {
    Start,
    CreateChild,
    CreateTunnel(u8),
    RekeyChild,
    RekeySpi(u32),
    /// Close just the Child identified by its current local inbound SPI.
    DeleteSpi(u32),
    RekeyIke,
    Ping,
    Delete,
}
/// Experimental draft-ietf-ipsecme-ikev2-reliable-transport-10 profile.
/// IANA has not assigned SEPARATE_TRANSPORTS a Notify number. This private-use
/// value is deliberately never enabled by default.
pub const PRIVATE_SEPARATE_TRANSPORTS: u16 = 40960;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IkeTransport {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeparateStart {
    UdpDiscovery,
    TcpFirst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspTransport {
    DirectIp,
    Udp4500,
    Tcp,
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
    /// A record from a different TCP stream for an existing responder SA.
    TcpPathPacket {
        bytes: &'a [u8],
        proof: &'a mut TcpPathProof,
    },
    /// Transport-tagged IKE input required by the separate-transport profile.
    PacketOn {
        bytes: &'a [u8],
        source: SocketAddr,
        half_open: usize,
        transport: IkeTransport,
    },
    /// Host-observed ESP probe result for TCP-first separate transport.
    EspReachability {
        transport: EspTransport,
        reachable: bool,
    },
    Timer(u64),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audit {
    InvalidKem,
    AuthenticationFailed,
    ChildRejected(u16),
    InstallFailed,
    StateNotFound,
    FragmentExpired,
    SoftQueued,
    ChildActivated,
    ChildErased,
    ChildExpiredErased,
    ChildKeymatErased,
    RekeyInputsErased,
    IkeRotated,
    SessionErased,
}
pub enum Action {
    Audit(Audit),
    ActivateChildSa(u32),
    SetFragmentTimer {
        token: u64,
        ms: u64,
    },
    ConnectTcp,
    /// Responder has replied to UDP IKE_SA_INIT and awaits TCP for later IKE.
    AwaitTcp,
    /// Direct-IP ESP did not work; verify UDP/4500 before continuing.
    ProbeEspUdp,
    /// A failed ESP probe closed the SA. Start a new RFC 9329 combined-TCP SA.
    RestartCombinedTcp,
    FloatTo4500,
    SendPackets(Vec<Vec<u8>>),
    SetTimer {
        token: u64,
        ms: u64,
    },
    InstallChildSa(Child),
    DeleteChildSa(u32),
    Closed,
}
/// Heap-backed KEYMAT for an owned Child SA. Moving the owner transfers
/// allocation metadata, and dropping it wipes the key bytes.
pub struct ChildKeymat(Secret);

impl ChildKeymat {
    /// Import both 36-byte directional keys and salts into wiping storage.
    pub fn new(bytes: &[u8]) -> Result<Self> {
        ensure(bytes.len() == 72)?;
        Ok(Self(Secret::new(bytes)))
    }

    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    pub(crate) fn as_secret(&self) -> &Secret {
        &self.0
    }
}

pub struct Child {
    pub inbound: u32,
    pub outbound: u32,
    pub initiator: bool,
    pub cipher: Cipher,
    pub iv: EspIv,
    pub keymat: ChildKeymat,
    pub tsi: Vec<u8>,
    pub tsr: Vec<u8>,
}
/// Callback-scoped selectors and key material for a Child SA installation.
pub struct ChildInstall<'a> {
    pub inbound: u32,
    pub outbound: u32,
    pub initiator: bool,
    pub cipher: Cipher,
    pub iv: EspIv,
    pub keymat: &'a Secret,
    pub tsi: &'a [u8],
    pub tsr: &'a [u8],
}
impl ChildInstall<'_> {
    fn into_owned(self) -> Result<Child> {
        Ok(Child {
            inbound: self.inbound,
            outbound: self.outbound,
            initiator: self.initiator,
            cipher: self.cipher,
            iv: self.iv,
            keymat: ChildKeymat::new(self.keymat.expose())?,
            tsi: self.tsi.to_vec(),
            tsr: self.tsr.to_vec(),
        })
    }
}
#[derive(Clone, Copy)]
struct InstalledChild {
    binding: Binding,
    local: u32,
    remote: u32,
    iv: EspIv,
}
impl InstalledChild {
    fn spis(self) -> (u32, u32) {
        (self.local, self.remote)
    }
}
struct StagedChild {
    inbound: u32,
    outbound: u32,
    iv: EspIv,
}
pub const DEFAULT_CHILD_CAPACITY: usize = 32;
#[derive(Clone, Copy, PartialEq, Debug)]
enum Stage {
    Idle,
    Init,
    Intermediate(usize),
    Auth,
    Ready,
    Create,
    Follow(usize),
    RekeyAbandoned,
    Info(bool),
    ReverseDelete,
    Installing {
        local: u32,
        remote: u32,
        iv: EspIv,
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
    iv: EspIv,
    replace: Option<(u32, u32)>,
    local: Bytes<8>,
    remote: Bytes<8>,
    ni: Bytes<256>,
    nr: Bytes<256>,
    link: [u8; 16],
    secrets: SharedSecrets,
}
#[derive(Default)]
struct Session {
    i: u64,
    r: u64,
    ni: Bytes<256>,
    nr: Bytes<256>,
    keys: Option<Keys>,
    iv: u64,
}
struct Successor {
    i: u64,
    r: u64,
    keys: Keys,
}
struct RekeyTransition<'a> {
    peer: &'a mut PeerState,
    committed: bool,
}
impl Drop for RekeyTransition<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.peer.successor = None;
        }
    }
}
struct NegotiationRollback<'a> {
    peer: &'a mut PeerState,
    committed: bool,
}
impl Drop for NegotiationRollback<'_> {
    fn drop(&mut self) {
        if !self.committed {
            // The attempted negotiation is terminal. Neither a reply to the
            // failed round nor an earlier flight is valid after key erasure.
            self.peer.clear_session();
            self.peer.flight.clear();
            self.peer.staging.clear();
            self.peer.last.clear();
            self.peer.id = u32::MAX;
            self.peer.token += 1;
        }
    }
}
struct InitiatorRekeyRollback<'a> {
    peer: &'a mut PeerState,
    resume: Option<(u32, Stage)>,
    committed: bool,
}
impl Drop for InitiatorRekeyRollback<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.peer.private = None;
            self.peer.pending = Pending::default();
            if let Some((id, stage)) = self.resume {
                self.peer.flight.clear();
                self.peer.staging.clear();
                self.peer.token += 1;
                self.peer.id = id;
                self.peer.stage = stage;
            }
        }
    }
}
struct ResponderRekeyReply<'a> {
    peer: &'a mut PeerState,
    state: RekeyReplyState,
}
enum RekeyReplyState {
    Sealing(usize),
    Completing,
    Committed,
}
impl Drop for ResponderRekeyReply<'_> {
    fn drop(&mut self) {
        match self.state {
            RekeyReplyState::Sealing(previous_len) => {
                self.peer.pending.secrets.truncate(previous_len);
            }
            RekeyReplyState::Completing => {
                self.peer.staging.clear();
                self.peer.token += 1;
                self.peer.stage = Stage::Ready;
            }
            RekeyReplyState::Committed => (),
        }
    }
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
const MAX_PARTS: usize = wire::MAX_FRAGMENTS;
const MAX_PLAIN: usize = 65531;
const MAX_SIGNED_OCTETS: usize = 65535 + 256 + 3 * 64 + 4;
struct Fragments {
    header: Option<Header>,
    count: usize,
    parts: [Option<(usize, usize)>; MAX_PARTS],
    storage: zeroize::Zeroizing<Vec<u8>>,
    assembled: zeroize::Zeroizing<Vec<u8>>,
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
            assembled: zeroize::Zeroizing::new(Vec::with_capacity(MAX_PLAIN)),
            inner: 0,
            first: Vec::with_capacity(65535),
        }
    }
    fn reset(&mut self) {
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
type Opened = ([u8; 32], Zeroizing<Vec<u8>>, u8);

/// Reassembly and acceptance state belonging to one unselected TCP stream.
#[derive(Default)]
pub struct TcpPathProof {
    fragments: Option<Box<Fragments>>,
    accepted: bool,
}
impl TcpPathProof {
    pub fn accepted(&self) -> bool {
        self.accepted
    }

    pub fn assembling(&self) -> bool {
        self.fragments
            .as_ref()
            .is_some_and(|parts| parts.header.is_some())
    }
}
/// One message's packets, borrowing the peer's preallocated flight cache.
#[derive(Clone, Copy)]
pub struct PacketBatch<'a> {
    bytes: &'a [u8],
    ends: &'a [usize],
}
impl<'a> PacketBatch<'a> {
    pub fn get(self, index: usize) -> Option<&'a [u8]> {
        let end = *self.ends.get(index)?;
        let start = index.checked_sub(1).map_or(0, |n| self.ends[n]);
        self.bytes.get(start..end)
    }
    pub fn iter(self) -> impl ExactSizeIterator<Item = &'a [u8]> {
        (0..self.ends.len()).map(move |index| {
            let start = index.checked_sub(1).map_or(0, |n| self.ends[n]);
            &self.bytes[start..self.ends[index]]
        })
    }
}
pub enum Delivery<'a> {
    Send(PacketBatch<'a>),
    Control(Action),
    Install(ChildInstall<'a>),
}
enum Queued {
    Cached,
    Transient,
    DeleteChildren,
    Install(StagedChild),
    Control(Action),
}
#[derive(Default)]
struct Actions(Vec<Queued>, Secret);
impl Actions {
    fn push(&mut self, action: Action) {
        self.0.push(Queued::Control(action))
    }
    fn cached(&mut self) {
        self.0.push(Queued::Cached)
    }
    fn unsend(&mut self) {
        self.0.retain(|action| !matches!(action, Queued::Cached))
    }
}
// Dispatch borrows the whole peer. Return its preallocated queue on every exit,
// including a panic from the provider or the host delivery callback.
struct DeliveryQueue<'a> {
    peer: &'a mut PeerState,
    out: Actions,
}

impl<'a> DeliveryQueue<'a> {
    fn take(peer: &'a mut PeerState) -> Self {
        let out = std::mem::take(&mut peer.actions);
        Self { peer, out }
    }
}

impl Drop for DeliveryQueue<'_> {
    fn drop(&mut self) {
        self.out.0.clear();
        if self.out.1.expose().is_empty() {
            self.out.1.zeroize();
        } else {
            self.peer.keymat_erasure = Some(self.out.1.wipe_checked());
        }
        std::mem::swap(&mut self.peer.actions, &mut self.out);
    }
}

struct Flight {
    bytes: Vec<u8>,
    ends: [usize; MAX_PARTS],
    count: usize,
}
impl Flight {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(65535 + MAX_PARTS * 61),
            ends: [0; MAX_PARTS],
            count: 0,
        }
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.count = 0
    }
    fn view(&self) -> PacketBatch<'_> {
        PacketBatch {
            bytes: &self.bytes,
            ends: &self.ends[..self.count],
        }
    }
    fn append(&mut self, len: usize) -> Result<&mut [u8]> {
        ensure(self.count < MAX_PARTS && len <= self.bytes.capacity() - self.bytes.len())?;
        let start = self.bytes.len();
        self.bytes.resize(start + len, 0);
        self.ends[self.count] = self.bytes.len();
        self.count += 1;
        Ok(&mut self.bytes[start..])
    }
    fn encode<'a>(
        &mut self,
        header: Header,
        payloads: impl Iterator<Item = Payload<'a>> + Clone,
    ) -> Result<()> {
        let len = 28 + wire::chain_len(payloads.clone()).map_err(|_| Error)?;
        ensure(len <= 65535)?;
        self.clear();
        wire::encode_into(header, payloads, self.append(len)?).map_err(|_| Error)?;
        Ok(())
    }
}
struct PacketKeys<'a> {
    key: &'a [u8],
    salt: &'a [u8],
}
impl<'a> PacketKeys<'a> {
    fn new(keys: &'a Keys, initiator: bool) -> Result<Self> {
        let material = if initiator { &keys.ei } else { &keys.er };
        ensure(material.expose().len() == 36)?;
        let (key, salt) = material.expose().split_at(32);
        Ok(Self { key, salt })
    }
    #[inline(never)]
    fn crypt(
        &self,
        p: &dyn Provider,
        cipher: Cipher,
        encrypt: bool,
        aad: &[u8],
        iv: &[u8],
        body: &mut [u8],
    ) -> Result<()> {
        // The provider can exit before its own cleanup boundary. Clear volatile
        // registers after the nonce owner is wiped on return and unwind.
        let _registers = aes_gcm::aes::ExitRegisters::new();
        let mut nonce = Zeroizing::new([0; 12]);
        secret_bytes::copy(&mut nonce[..4], self.salt);
        nonce[4..].copy_from_slice(iv);
        p.aead_with_key_bytes(cipher, encrypt, self.key, &nonce, aad, body)
    }
}
fn seal_part(
    packet: &mut [u8],
    part: &wire::EncryptedPart<'_>,
    header: Header,
    iv: [u8; 8],
    keys: PacketKeys<'_>,
    cfg: &Config,
) -> Result<[u8; 32]> {
    struct StagedPacket<'a> {
        bytes: &'a mut [u8],
        sealed: bool,
    }
    impl Drop for StagedPacket<'_> {
        fn drop(&mut self) {
            if !self.sealed {
                self.bytes.zeroize();
            }
        }
    }
    let mut staged = StagedPacket {
        bytes: packet,
        sealed: false,
    };
    let (aad, body) = part
        .encode_into(header, &iv, staged.bytes)
        .map_err(|_| Error)?;
    keys.crypt(cfg.provider.as_ref(), cfg.cipher, true, aad, &iv, body)?;
    let aad = aad[..32].try_into().map_err(|_| Error)?;
    staged.sealed = true;
    Ok(aad)
}
/// An IKE peer whose live protocol state stays at its original address.
pub struct Peer(Box<PeerState>);

impl Peer {
    /// Take the checked cleanup results from the most recent delivery.
    /// The booleans indicate whether key material and rekey inputs were present.
    pub fn take_transient_erasure(&mut self) -> Result<(bool, bool)> {
        let keymat = self.0.keymat_erasure.take();
        let rekey = std::mem::take(&mut self.0.rekey_inputs_erased);
        ensure(keymat != Some(false))?;
        Ok((keymat == Some(true), rekey))
    }
    /// Verify the final authenticated close and wipe the daemon's fixed credentials.
    /// The caller must discard this peer after this terminal operation.
    pub fn erase_closed(&mut self) -> Result<bool> {
        let p = &mut *self.0;
        ensure(p.stage == Stage::Closed && p.children.is_empty())?;
        if !(std::mem::take(&mut p.close_wiped) & std::mem::take(&mut p.authenticated_close)) {
            return Ok(false);
        }
        ensure(p.c.ppk.is_none())?;
        ensure(p.c.signing.wipe_checked() & p.c.cookie_key.wipe_checked())?;
        Ok(true)
    }
    /// Create a peer using the same configuration allocation as the caller.
    /// Box the configuration before populating any inline credentials.
    pub fn new(c: Box<Config>, initiator: bool) -> Result<Self> {
        Self::with_child_capacity(c, initiator, DEFAULT_CHILD_CAPACITY)
    }
    /// Reserve the Child table and lifetime queue. Rekey needs a spare slot
    /// while the old and replacement Child SAs overlap. As with [`Self::new`],
    /// populate inline credentials only after boxing the configuration.
    pub fn with_child_capacity(
        c: Box<Config>,
        initiator: bool,
        child_limit: usize,
    ) -> Result<Self> {
        PeerState::with_child_capacity(c, initiator, child_limit).map(Self)
    }

    /// Select the local ESP IV policy before starting IKE.
    pub fn set_esp_iv_policy(&mut self, policy: EspIvPolicy) -> Result<()> {
        ensure(self.0.stage == Stage::Idle)?;
        self.0.esp_iv_policy = policy;
        Ok(())
    }
    pub fn endpoints(&mut self, local: SocketAddr, remote: SocketAddr) {
        self.0.endpoints = Some((local, remote))
    }
    pub fn datagram_limit(&mut self, limit: usize) -> Result<()> {
        ensure((576..=65507).contains(&limit))?;
        self.0.mtu = limit;
        Ok(())
    }
    pub fn use_tcp(&mut self) {
        self.0.tcp = true
    }
    /// Enable draft-10 negotiation under a private-use Notify number.
    /// The host must tag every inbound IKE packet with its actual transport.
    pub fn separate_transports(&mut self, start: SeparateStart) -> Result<()> {
        ensure(self.0.stage == Stage::Idle)?;
        self.0.separate_start = Some(start);
        self.0.tcp = start == SeparateStart::TcpFirst;
        Ok(())
    }
    /// Candidate ESP path from negotiation and NAT detection. A TCP-first
    /// initiator must verify reachability before using it as a stable path.
    pub fn preferred_esp_transport(&self) -> EspTransport {
        if let Some(selected) = self.0.esp_selected {
            return selected;
        }
        if self.0.separate_negotiated {
            if self.0.nat_detected {
                EspTransport::Udp4500
            } else {
                EspTransport::DirectIp
            }
        } else if self.0.tcp {
            EspTransport::Tcp
        } else if self.0.nat_detected {
            EspTransport::Udp4500
        } else {
            EspTransport::DirectIp
        }
    }
    /// Whether NAT detection found this endpoint behind a NAT.
    pub fn local_nat_detected(&self) -> bool {
        self.0.local_nat
    }
    pub fn established(&self) -> bool {
        self.0.established()
    }
    /// Post-AUTH states in which a host can await or request orderly teardown.
    pub fn authenticated(&self) -> bool {
        matches!(
            self.0.stage,
            Stage::Ready
                | Stage::Create
                | Stage::Follow(_)
                | Stage::RetireIke
                | Stage::RetireChild { .. }
                | Stage::Info(_)
                | Stage::ReverseDelete
        )
    }
    pub fn spis(&self) -> (u64, u64) {
        (self.0.sa.i, self.0.sa.r)
    }

    /// Discard an incomplete message when switching receive streams.
    pub fn discard_tcp_fragments(&mut self) {
        self.0.fragments.reset();
    }

    /// Move authenticated fragment assemblies with their streams. A partial
    /// message becoming active receives a fresh timer generation.
    pub fn switch_tcp_fragments(&mut self, alternate: &mut TcpPathProof) -> Option<u64> {
        let peer = &mut self.0;
        if alternate.fragments.is_none() && peer.fragments.header.is_some() {
            alternate.fragments = Some(Box::new(Fragments::new()));
        }
        if let Some(fragments) = &mut alternate.fragments {
            std::mem::swap(&mut peer.fragments, fragments.as_mut());
        }
        if peer.fragments.header.is_some() {
            peer.fragment_token = peer.fragment_token.wrapping_add(1);
            Some(peer.fragment_token)
        } else {
            None
        }
    }

    /// Answer an exact duplicate on a probationary TCP socket without moving
    /// the send path or advancing the receive window.
    pub fn tcp_reconnect_cached_response(&self, bytes: &[u8]) -> Option<&[u8]> {
        let peer = &self.0;
        if !peer.tcp || peer.initiator || !self.authenticated() || !matches_tag(&peer.last, bytes) {
            return None;
        }
        let request = MessageView::parse(bytes).ok()?.header;
        let response = peer.flight.view().get(0)?;
        let header = MessageView::parse(response).ok()?.header;
        (peer.flight.count == 1
            && header.flags & 0x28 == 32
            && header.initiator == request.initiator
            && header.responder == request.responder
            && header.id == request.id
            && header.exchange == request.exchange)
            .then_some(response)
    }

    pub fn handle(&mut self, event: Event<'_>) -> Result<Vec<Action>> {
        self.0.handle(event)
    }

    /// Deliver actions in order after a successful transition. Packet views,
    /// selectors and key material are valid only during the callback.
    /// Feed acknowledgements in a later call. If a teardown callback unwinds,
    /// retry with `Event::Control(Command::Delete)` before any other event.
    /// An interrupted deletion can be delivered again and must be idempotent.
    pub fn handle_with(
        &mut self,
        event: Event<'_>,
        mut emit: impl FnMut(Delivery<'_>),
    ) -> Result<()> {
        self.0.deliver(event, |action, _, _| {
            emit(action);
            Ok(())
        })
    }
}

struct PeerState {
    extra: Vec<TunnelPolicy>,
    narrow: bool,
    binding: Binding,
    both: bool,
    proposal: u8,
    esp_iv_policy: EspIvPolicy,
    close_pending: bool,
    close_wiped: bool,
    authenticated_close: bool,
    keymat_erasure: Option<bool>,
    rekey_inputs_erased: bool,
    missing: u8,
    successor: Option<Successor>,
    soft: Vec<u32>,
    child_limit: usize,
    fragment_token: u64,
    // Responder keeps the previous outbound path active until protected Delete.
    replacement: Option<((u32, u32), (u32, u32))>,

    fragments: Fragments,
    mtu: usize,
    negotiated_frag: bool,
    endpoints: Option<(SocketAddr, SocketAddr)>,
    tcp: bool,
    separate_start: Option<SeparateStart>,
    separate_negotiated: bool,
    nat_detected: bool,
    local_nat: bool,
    esp_selected: Option<EspTransport>,
    direct_probe_failed: bool,
    fallback_after_delete: bool,
    restart_after_close: bool,

    c: Box<Config>,
    initiator: bool,
    stage: Stage,
    sa: Session,
    transcript: IntAuth,
    private: Option<Secret>,
    pending: Pending,
    id: u32,
    flight: Flight,
    staging: Flight,
    actions: Actions,
    bodies: Bodies,
    signed: zeroize::Zeroizing<Vec<u8>>,
    decrypted: zeroize::Zeroizing<Vec<u8>>,
    last: Vec<u8>,
    attempt: u8,
    token: u64,
    request_aad: [u8; 32],
    request_plain: zeroize::Zeroizing<Vec<u8>>,
    children: Vec<InstalledChild>,
    negotiated_ppk: bool,
    unmixed: Option<Keys>,
    cookie: Bytes<64>,
    first_ke: Bytes<MAX_KE_BYTES>,
    init_i: Vec<u8>,
    init_r: Vec<u8>,
}
impl PeerState {
    fn with_child_capacity(
        c: Box<Config>,
        initiator: bool,
        child_limit: usize,
    ) -> Result<Box<Self>> {
        ensure(child_limit > 0)?;
        let mut children = Vec::new();
        let mut soft = Vec::new();
        children.try_reserve_exact(child_limit).map_err(|_| Error)?;
        soft.try_reserve_exact(child_limit).map_err(|_| Error)?;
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
        Ok(Box::new(Self {
            extra: Vec::new(),
            narrow: false,
            binding: Binding::default(),
            both: false,
            proposal: 1,
            missing: 0,
            close_pending: false,
            close_wiped: false,
            authenticated_close: false,
            keymat_erasure: None,
            rekey_inputs_erased: false,
            successor: None,
            soft,
            child_limit,
            esp_iv_policy: EspIvPolicy::default(),
            fragment_token: 0,
            replacement: None,
            c,
            initiator,
            stage: Stage::Idle,
            sa: Session::default(),
            transcript: IntAuth::default(),
            private: None,
            pending: Pending::default(),
            id: 0,
            flight: Flight::new(),
            staging: Flight::new(),
            actions: Actions(Vec::with_capacity(16), Secret::empty()),
            bodies: Bodies::new(),
            signed: zeroize::Zeroizing::new(vec![0; MAX_SIGNED_OCTETS]),
            decrypted: zeroize::Zeroizing::new(Vec::with_capacity(65535)),
            last: Vec::with_capacity(if initiator { 0 } else { 65535 }),
            attempt: 0,
            token: 0,
            request_aad: [0; 32],
            request_plain: zeroize::Zeroizing::new(Vec::with_capacity(MAX_PLAIN)),
            children,
            negotiated_ppk: false,
            unmixed: None,
            cookie: Bytes::default(),
            first_ke: Bytes::default(),
            init_i: Vec::with_capacity(65535),
            init_r: Vec::with_capacity(65535),
            fragments: Fragments::new(),
            mtu: 1200,
            negotiated_frag: false,
            endpoints: None,
            tcp: false,
            separate_start: None,
            separate_negotiated: false,
            nat_detected: false,
            local_nat: false,
            esp_selected: None,
            direct_probe_failed: false,
            fallback_after_delete: false,
            restart_after_close: false,
        }))
    }
    fn established(&self) -> bool {
        self.stage == Stage::Ready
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
    fn send_staged(&mut self, out: &mut Actions) {
        self.cache_staged();
        out.cached();
        if self.initiator {
            out.push(self.timer(500));
        }
    }
    fn cache_staged(&mut self) {
        self.attempt = 0;
        std::mem::swap(&mut self.flight, &mut self.staging);
    }
    fn clear_session(&mut self) {
        self.sa = Session::default();
        self.transcript.clear();
        self.fragments.reset();
        self.request_plain.zeroize();
        self.request_aad.zeroize();
        self.pending = Pending::default();
        self.unmixed = None;
        self.private = None;
        self.stage = Stage::Closed;
        self.successor = None;
        self.soft.clear();
        self.replacement = None;
        self.separate_negotiated = false;
        self.nat_detected = false;
        self.local_nat = false;
        self.esp_selected = None;
        self.direct_probe_failed = false;
        self.fallback_after_delete = false;
    }

    fn close(&mut self, out: &mut Actions) {
        self.close_with_reason(out, false);
    }

    fn close_with_reason(&mut self, out: &mut Actions, authenticated: bool) {
        let restart_combined_tcp = self.fallback_after_delete || self.restart_after_close;
        let active = self.sa.keys.as_mut().is_some_and(Keys::wipe_checked);
        let pending = self
            .successor
            .as_mut()
            .is_none_or(|next| next.keys.wipe_checked());
        self.close_wiped = active && pending;
        self.authenticated_close = authenticated;
        self.clear_session();
        self.restart_after_close = restart_combined_tcp;
        self.close_pending = true;
        // Pop acknowledged deletes from the end while preserving delivery order.
        self.children.reverse();
        out.0.push(Queued::DeleteChildren);
        out.push(Action::Closed);
        if restart_combined_tcp {
            out.push(Action::RestartCombinedTcp);
        }
    }

    fn close_exhausted(&mut self, out: &mut Actions) {
        self.flight.clear();
        self.staging.clear();
        self.last.clear();
        self.close(out);
    }
    fn handle(&mut self, event: Event<'_>) -> Result<Vec<Action>> {
        let mut actions = Vec::new();
        self.deliver(event, |action, count, _| {
            if actions.is_empty() {
                actions.reserve(count);
            }
            match action {
                Delivery::Control(action) => actions.push(action),
                Delivery::Install(child) => {
                    actions.push(Action::InstallChildSa(child.into_owned()?))
                }
                Delivery::Send(packets) => {
                    actions.push(Action::SendPackets(
                        packets.iter().map(<[u8]>::to_vec).collect(),
                    ));
                }
            }
            Ok(())
        })?;
        Ok(actions)
    }

    fn deliver(
        &mut self,
        event: Event<'_>,
        mut emit: impl FnMut(Delivery<'_>, usize, Option<u8>) -> Result<()>,
    ) -> Result<()> {
        let DeliveryQueue { peer, out } = &mut DeliveryQueue::take(self);
        peer.keymat_erasure = None;
        peer.rekey_inputs_erased = false;
        let result = peer.dispatch(event, out).and_then(|()| {
            let count = out.0.len() + peer.children.len();
            for action in out.0.drain(..) {
                let delivery = match action {
                    Queued::Control(action) => Delivery::Control(action),
                    Queued::Cached => Delivery::Send(peer.flight.view()),
                    Queued::Transient => Delivery::Send(peer.staging.view()),
                    Queued::Install(child) => Delivery::Install(ChildInstall {
                        inbound: child.inbound,
                        outbound: child.outbound,
                        initiator: peer.initiator,
                        cipher: peer.c.cipher,
                        iv: child.iv,
                        keymat: &out.1,
                        tsi: peer.binding.pair(&peer.c, &peer.extra).0,
                        tsr: peer.binding.pair(&peer.c, &peer.extra).1,
                    }),
                    Queued::DeleteChildren => {
                        while let Some(child) = peer.children.last() {
                            // Retain the SPI until the host callback returns.
                            emit(
                                Delivery::Control(Action::DeleteChildSa(child.local)),
                                count,
                                None,
                            )?;
                            peer.children.pop();
                        }
                        continue;
                    }
                };
                let tunnel = matches!(delivery, Delivery::Install(_)).then_some(peer.binding.index);
                emit(delivery, count, tunnel)?;
            }
            Ok(())
        });
        if result.is_ok() {
            peer.close_pending = false;
            peer.restart_after_close = false;
        }
        result
    }

    fn dispatch(&mut self, e: Event<'_>, out: &mut Actions) -> Result<()> {
        if self.close_pending {
            ensure(matches!(e, Event::Control(Command::Delete)))?;
            out.0.push(Queued::DeleteChildren);
            out.push(Action::Closed);
            if self.restart_after_close {
                out.push(Action::RestartCombinedTcp);
            }
            return Ok(());
        }
        match e {
            Event::Activated { spi, success } => self.activated(spi, success, out)?,
            Event::Installed { spi, success } => self.installed(spi, success, out)?,
            Event::Control(cmd) => self.control(cmd, out)?,
            Event::Lifetime(expiry) => self.lifetime(expiry, out),
            Event::Timer(t) if t == self.token => self.timeout(out),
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
            } => {
                ensure(self.separate_start.is_none())?;
                self.packet(bytes, source, half_open, out)?
            }
            Event::TcpPathPacket { bytes, proof } => self.tcp_path_packet(bytes, proof, out)?,
            Event::PacketOn {
                bytes,
                source,
                half_open,
                transport,
            } => {
                if self.separate_start.is_some() {
                    if self.stage == Stage::Idle && !self.initiator {
                        self.tcp = transport == IkeTransport::Tcp;
                    } else {
                        let duplicate_init = self.separate_negotiated
                            && !self.initiator
                            && transport == IkeTransport::Udp
                            && bytes.get(18) == Some(&34)
                            && matches_tag(&self.last, bytes);
                        ensure(self.tcp == (transport == IkeTransport::Tcp) || duplicate_init)?;
                    }
                } else if self.tcp {
                    ensure(transport == IkeTransport::Tcp)?;
                }
                self.packet(bytes, source, half_open, out)?
            }
            Event::EspReachability {
                transport,
                reachable,
            } => self.esp_reachability(transport, reachable, out)?,
        }
        if self.initiator
            && self.established()
            && self.children.len() < self.child_limit
            && !self.soft.is_empty()
        {
            let spi = self.soft.remove(0);
            self.control(Command::RekeySpi(spi), out)?
        }
        Ok(())
    }
    fn lifetime(&mut self, e: crate::esp_dataplane::Expiry, out: &mut Actions) {
        use crate::esp_dataplane::Expiry;
        match e {
            Expiry::Soft(spi)
                if self.initiator
                    && self.children.iter().any(|x| x.local == spi)
                    && self.pending.replace.map(|p| p.0) != Some(spi)
                    && !self.soft.contains(&spi) =>
            {
                let index = self.soft.partition_point(|queued| *queued < spi);
                self.soft.insert(index, spi);
                out.push(Action::Audit(Audit::SoftQueued))
            }
            Expiry::Soft(_) => (),
            Expiry::Hard(spi) => self.remove_child(spi, out),
        }
    }
    fn remove_child(&mut self, spi: u32, out: &mut Actions) {
        self.soft.retain(|queued| *queued != spi);
        self.children.retain(|x| x.local != spi);
        out.push(Action::DeleteChildSa(spi))
    }
    fn timeout(&mut self, out: &mut Actions) {
        match self.stage {
            Stage::Ready
            | Stage::Idle
            | Stage::Closed
            | Stage::RekeyAbandoned
            | Stage::Installing { .. }
            | Stage::Activating { .. } => (),
            Stage::Follow(_) if !self.initiator => {
                self.pending = Pending::default();
                self.fragments.reset();
                self.stage = Stage::Ready
            }
            _ if (!self.initiator && self.stage != Stage::ReverseDelete) || self.attempt >= 5 => {
                self.close(out)
            }
            _ => {
                self.attempt += 1;
                if self.attempt == 3 && !self.tcp {
                    out.push(Action::ConnectTcp)
                }
                out.cached();
                out.push(self.timer(500 << self.attempt))
            }
        }
    }
    fn packet(
        &mut self,
        bytes: &[u8],
        source: SocketAddr,
        half: usize,
        out: &mut Actions,
    ) -> Result<()> {
        if matches!(
            self.stage,
            Stage::Installing { .. } | Stage::Activating { .. } | Stage::RekeyAbandoned
        ) || (self.stage == Stage::Closed && self.id == u32::MAX)
        {
            return Ok(());
        }
        if !self.initiator && self.stage != Stage::ReverseDelete && matches_tag(&self.last, bytes) {
            out.cached();
            return Ok(());
        }
        let Some(m) = self.decode_packet(bytes, out)? else {
            return Ok(());
        };
        let h = m.header;
        let reverse = h.id == 0 && h.flags & 0x28 == if self.initiator { 0 } else { 0x28 };
        let crossing = self.stage == Stage::ReverseDelete && h.flags & 0x28 == 8 && h.id == self.id;
        if h.exchange == 37 && (reverse || crossing) {
            return self.terminal_exchange(&m, bytes, out);
        }
        ensure(self.stage != Stage::ReverseDelete)?;
        ensure(h.flags & 0x28 == if self.initiator { 32 } else { 8 } && h.id == self.id)?;
        if h.exchange == 34 {
            ensure(matches!(self.stage, Stage::Idle | Stage::Init))?;
            self.init_packet(&m, bytes, source, half, out)?;
        } else {
            ensure(h.initiator == self.sa.i && h.responder == self.sa.r)?;
            let empty = self.fragments.header.is_none();
            let Some((aad, mut plain, inner)) = self.open(&m, bytes)? else {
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
            plain.zeroize();
            if bytes[16] == 53 {
                self.fragments.assembled = plain;
            } else {
                self.decrypted = plain;
            }
            result?;
        }
        if !self.initiator
            && self.stage != Stage::Idle
            && !(self.stage == Stage::Closed && self.id == u32::MAX)
        {
            if bytes[16] == 53 {
                std::mem::swap(&mut self.last, &mut self.fragments.first)
            } else {
                self.last.clear();
                self.last.extend_from_slice(bytes)
            }
        }
        Ok(())
    }
    fn tcp_path_packet(
        &mut self,
        bytes: &[u8],
        proof: &mut TcpPathProof,
        out: &mut Actions,
    ) -> Result<()> {
        proof.accepted = false;
        let message = MessageView::parse(bytes).map_err(|_| Error)?;
        let header = message.header;
        ensure(
            self.tcp
                && !self.initiator
                && (header.initiator, header.responder) == (self.sa.i, self.sa.r)
                && self.sa.r != 0
                && header.flags & 0x28 == 8
                && header.id == self.id
                && (self.id != u32::MAX || self.stage == Stage::RetireIke)
                && !matches_tag(&self.last, bytes)
                && matches!(
                    (self.stage, header.exchange),
                    (Stage::Ready, 36 | 37 | 44)
                        | (Stage::Follow(_), 37 | 44)
                        | (
                            Stage::RetireIke | Stage::RetireChild { .. } | Stage::Info(_),
                            37
                        )
                ),
        )?;
        let fragmented = message.payloads.first().is_some_and(|p| p.kind == 53);
        let fragments = if fragmented {
            Some(
                proof
                    .fragments
                    .get_or_insert_with(|| Box::new(Fragments::new()))
                    .as_mut(),
            )
        } else {
            None
        };
        let Some((aad, mut plain, inner)) = self.open_packet(&message, bytes, fragments)? else {
            return Ok(());
        };
        let result = Payloads::parse(inner, &plain, true)
            .map_err(|_| Error)
            .and_then(|p| self.process(header.exchange, p, &aad, &plain, out));
        plain.zeroize();
        if fragmented {
            let fragments = proof.fragments.as_mut().ok_or(Error)?;
            fragments.assembled = plain;
            if result.is_ok() {
                std::mem::swap(&mut self.last, &mut fragments.first);
            }
        } else {
            self.decrypted = plain;
            if result.is_ok() {
                self.last.clear();
                self.last.extend_from_slice(bytes);
            }
        }
        result?;
        self.fragments.reset();
        proof.accepted = true;
        Ok(())
    }

    fn decode_packet<'a>(
        &mut self,
        bytes: &'a [u8],
        out: &mut Actions,
    ) -> Result<Option<MessageView<'a>>> {
        let m = match MessageView::parse(bytes) {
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
        out: &mut Actions,
    ) -> Result<()> {
        // A retirement response can finish switching to a new IKE SA, which
        // has its own counter. Other exchanges need room to advance this SA.
        if self.id == u32::MAX && !(self.stage == Stage::RetireIke && x == 37) {
            self.close_exhausted(out);
            return Ok(());
        }
        let decoded = Payloads::parse(inner, plain, true);
        let expected = match (self.stage, x) {
            (Stage::Intermediate(n), 43) | (Stage::Follow(n), 44) => Some(self.c.groups[n]),
            (Stage::Create, 36) => Some(self.c.groups[0]),
            _ => None,
        };
        if self.initiator
            && let Some(g @ (Group::Kem768 | Group::Kem1024)) = expected
        {
            let invalid = match &decoded {
                Ok(p) if p.iter().any(|q| q.kind == 34) => share(*p, g)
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
            Ok(p) => self.process(x, p, aad, plain, out),
            Err(code) if !self.initiator && code != wire::NotifyError::UnsupportedCritical => {
                self.seal_notify(x, code as u16, out)?;
                self.close(out);
                Ok(())
            }
            Err(_) => Err(Error),
        }
    }
    fn kem_failure(&mut self, x: u8, out: &mut Actions) -> Result<()> {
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
    // RFC 7296 §§1.4.1 and 2.2. The only responder-originated request
    // in this profile is terminal, so its independent counter starts at zero.
    fn terminal_exchange(
        &mut self,
        m: &MessageView,
        bytes: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        ensure(
            m.header.initiator == self.sa.i
                && m.header.responder == self.sa.r
                && m.header.responder != 0,
        )?;
        ensure(if self.initiator {
            matches!(
                self.stage,
                Stage::Ready
                    | Stage::Create
                    | Stage::Follow(_)
                    | Stage::Info(_)
                    | Stage::RetireChild { .. }
                    | Stage::RetireIke
            )
        } else {
            self.stage == Stage::ReverseDelete
        })?;
        ensure(m.payloads.first().is_some_and(|x| x.kind == 46))?;
        let (_, mut plain, inner) = self.open(m, bytes)?.ok_or(Error)?;
        let request = m.header.flags & 32 == 0;
        let valid = if request {
            Payloads::parse(inner, &plain, true)
                .is_ok_and(|p| p.len() == 1 && one(p, 42).is_ok_and(|v| v == [1, 0, 0, 0]))
        } else {
            inner == 0 && plain.is_empty()
        };
        plain.zeroize();
        self.decrypted = plain;
        ensure(valid)?;
        // RFC 7296 §2.25.2: answer a crossing close, abandoning our request.
        if request {
            let h = Header {
                flags: if self.initiator { 0x28 } else { 32 },
                id: m.header.id,
                ..self.header(37)
            };
            self.encode_for_header(h, 0, &[])?;
            self.cache_staged();
            out.cached();
        }
        self.close_with_reason(out, true);
        Ok(())
    }

    fn control(&mut self, cmd: Command, out: &mut Actions) -> Result<()> {
        if !self.initiator {
            ensure(matches!(cmd, Command::Delete) && self.established())?;
            let h = Header {
                flags: 0,
                id: 0,
                ..self.header(37)
            };
            self.encode_for_header(h, 42, &[0, 0, 0, 8, 1, 0, 0, 0])?;
            self.stage = Stage::ReverseDelete;
            self.last.clear();
            self.send_staged(out);
            out.push(self.timer(500));
            return Ok(());
        }
        if self.stage == Stage::RekeyAbandoned && matches!(cmd, Command::Delete) {
            // A wire DELETE could be mistaken for retirement of a successor.
            self.close(out);
            return Ok(());
        }
        if matches!(cmd, Command::Start) {
            ensure(self.stage == Stage::Idle)?;
            ensure(self.separate_start.is_none() || self.endpoints.is_some())?;
            self.sa.i = u64::from_be_bytes(rand()?).max(1);
            self.sa.ni = Bytes::from_slice(&rand::<32>()?)?;
            self.first_ke = self.offer(0)?;
            self.stage = Stage::Init;
            return self.send_init(out);
        }
        ensure(self.established())?;
        if self.id == u32::MAX {
            self.close_exhausted(out);
            return Ok(());
        }
        match cmd {
            Command::Start => Err(Error),
            Command::DeleteSpi(local) => {
                let remote = self
                    .children
                    .iter()
                    .find(|c| c.local == local)
                    .ok_or(Error)?
                    .remote;
                // Seal first so local failure leaves the active binding untouched.
                self.seal_payloads(37, [Payload::new(42, &delete_body(local))].into_iter(), out)?;
                self.stage = Stage::RetireChild {
                    local,
                    remote,
                    rollback: true,
                    replacement: None,
                };
                self.remove_child(local, out);
                Ok(())
            }
            Command::Ping | Command::Delete => {
                let del = matches!(cmd, Command::Delete);
                self.stage = Stage::Info(del);
                let payload = del.then(|| Payload::new(42, &[1, 0, 0, 0]));
                self.seal_payloads(37, payload.into_iter(), out)
            }
            _ => self.begin_create(cmd, out),
        }
    }
    fn esp_reachability(
        &mut self,
        transport: EspTransport,
        reachable: bool,
        out: &mut Actions,
    ) -> Result<()> {
        ensure(
            self.established()
                && !self.children.is_empty()
                && self.tcp
                && self.separate_negotiated
                && self.esp_selected.is_none(),
        )?;
        if self.nat_detected {
            ensure(transport == EspTransport::Udp4500)?;
        } else {
            ensure(matches!(
                transport,
                EspTransport::DirectIp | EspTransport::Udp4500
            ))?;
        }
        if reachable {
            self.esp_selected = Some(transport);
        } else if transport == EspTransport::DirectIp {
            ensure(self.initiator)?;
            ensure(!self.direct_probe_failed)?;
            self.direct_probe_failed = true;
            out.push(Action::ProbeEspUdp);
        } else {
            ensure(self.initiator && (self.nat_detected || self.direct_probe_failed))?;
            if self.id == u32::MAX {
                self.fallback_after_delete = true;
                self.close_exhausted(out);
                return Ok(());
            }
            struct FallbackDelete<'a> {
                peer: &'a mut PeerState,
                out: &'a mut Actions,
                committed: bool,
            }
            impl Drop for FallbackDelete<'_> {
                fn drop(&mut self) {
                    if !self.committed {
                        self.peer.fallback_after_delete = true;
                        self.peer.close(self.out);
                    }
                }
            }
            let mut delete = FallbackDelete {
                peer: self,
                out,
                committed: false,
            };
            if delete.peer.control(Command::Delete, delete.out).is_ok() {
                delete.peer.fallback_after_delete = true;
                delete.committed = true;
            }
        }
        Ok(())
    }
    fn begin_create(&mut self, cmd: Command, out: &mut Actions) -> Result<()> {
        let ike = matches!(cmd, Command::RekeyIke);
        ensure(ike || self.children.len() < self.child_limit)?;
        let replace = match cmd {
            Command::RekeyChild => Some(*self.children.last().ok_or(Error)?),
            Command::RekeySpi(spi) => {
                Some(*self.children.iter().find(|c| c.local == spi).ok_or(Error)?)
            }
            _ => None,
        };
        let index = match cmd {
            Command::CreateTunnel(id) => {
                ensure(
                    usize::from(id) <= self.extra.len()
                        && !self.children.iter().any(|x| x.binding.index == id),
                )?;
                id
            }
            Command::CreateChild if !self.extra.is_empty() => return Err(Error),
            _ => 0,
        };
        self.binding = replace.map_or(
            Binding {
                index,
                ..Default::default()
            },
            |old| old.binding,
        );
        let policy = replace.map_or(self.esp_iv_policy, |old| EspIvPolicy::selected(old.iv));
        self.pending = Pending {
            ike,
            replace: replace.map(InstalledChild::spis),
            iv: replace.map_or_default(|old| old.iv),
            local: new_spi(ike)?,
            ni: Bytes::from_slice(&rand::<32>()?)?,
            ..Default::default()
        };
        self.with_bodies(|peer, b| {
            let mut request = InitiatorRekeyRollback {
                peer,
                resume: None,
                committed: false,
            };
            let peer = &mut *request.peer;
            if let Some(old) = replace {
                b.push(41, &[&[3, 4, 64, 9], &old.local.to_be_bytes()])?;
            }
            peer.c
                .push_sa(b, ike, &peer.pending.local, true, policy, 1)?;
            b.push(40, &[&peer.pending.ni])?;
            b.ke(peer.c.groups[0], &peer.offer(0)?)?;
            if !ike {
                peer.selectors(b)?
            }
            peer.seal(36, b, out)?;
            peer.stage = Stage::Create;
            request.committed = true;
            Ok(())
        })
    }
    fn offer(&mut self, n: usize) -> Result<Bytes<MAX_KE_BYTES>> {
        let mut public = Bytes::default();
        let mut private = ResetOnDrop::new(&mut self.private);
        let len = self.c.provider.initiate_into(
            self.c.groups[n],
            &mut public.data,
            private.value.insert(Secret::empty()),
        )?;
        ensure(len <= MAX_KE_BYTES)?;
        public.len = len;
        private.committed = true;
        Ok(public)
    }
    fn send_init(&mut self, out: &mut Actions) -> Result<()> {
        self.with_bodies(|peer, b| {
            if !peer.cookie.is_empty() {
                b.notify(16390, &peer.cookie)?
            }
            peer.push_init(b)?;
            b.ke(peer.c.groups[0], &peer.first_ke)?;
            b.push(
                40,
                &[if peer.initiator {
                    &peer.sa.ni
                } else {
                    &peer.sa.nr
                }],
            )?;
            b.notify(16431, &[0, 5])?;
            if peer.initiator || peer.negotiated_frag {
                b.notify(16430, &[])?
            }
            if let Some((local, remote)) = peer.endpoints {
                for (code, addr) in [(16388, local), (16389, remote)] {
                    b.notify(
                        code,
                        &crate::transport::nat_detection(peer.sa.i, peer.sa.r, addr),
                    )?;
                }
            }
            if peer.c.groups.len() > 1 || (peer.initiator && peer.both) {
                b.notify(16438, &[])?
            }
            if peer.c.ppk.is_some() && (peer.initiator || peer.negotiated_ppk) {
                b.notify(16435, &[])?
            }
            if peer.separate_start.is_some() && (peer.initiator || peer.separate_negotiated) {
                b.notify(PRIVATE_SEPARATE_TRANSPORTS, &[])?
            }
            peer.staging.encode(peer.header(34), b.views())?;
            let transcript = if peer.initiator {
                &mut peer.init_i
            } else {
                &mut peer.init_r
            };
            transcript.clear();
            transcript.extend_from_slice(peer.staging.view().get(0).ok_or(Error)?);
            peer.send_staged(out);
            Ok(())
        })
    }
    fn init_error(
        &mut self,
        h: Header,
        code: wire::NotifyError,
        data: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        ensure(!self.initiator)?;
        self.send_init_notify(
            Header {
                flags: 32,
                responder: 0,
                ..h
            },
            code as u16,
            data,
            out,
        )
    }
    fn send_init_notify(
        &mut self,
        header: Header,
        code: u16,
        data: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        let mut body = [0; 68];
        let end = 4 + data.len();
        let body = body.get_mut(..end).ok_or(Error)?;
        body[2..4].copy_from_slice(&code.to_be_bytes());
        body[4..].copy_from_slice(data);
        self.staging
            .encode(header, [Payload::new(41, body)].into_iter())?;
        out.0.push(Queued::Transient);
        Ok(())
    }
    fn init_packet(
        &mut self,
        m: &MessageView,
        raw: &[u8],
        source: SocketAddr,
        half: usize,
        out: &mut Actions,
    ) -> Result<()> {
        let p = m.payloads;
        let h = m.header;
        if !self.admit(p, h, source, half, out)? {
            return Ok(());
        }
        self.init_negotiated(m, raw, source, out)
    }
    fn init_negotiated(
        &mut self,
        m: &MessageView,
        raw: &[u8],
        source: SocketAddr,
        out: &mut Actions,
    ) -> Result<()> {
        let p = m.payloads;
        let h = m.header;
        if self.choose_init(p).is_err() {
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
        one(p, 40)?;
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
        let mut rollback = NegotiationRollback {
            peer: self,
            committed: false,
        };
        rollback.peer.finish_init(m, raw, float, out)?;
        rollback.committed = true;
        Ok(())
    }

    fn finish_init(
        &mut self,
        m: &MessageView,
        raw: &[u8],
        float: bool,
        out: &mut Actions,
    ) -> Result<()> {
        let h = m.header;
        let nonce = one(m.payloads, 40)?;
        let g = self.c.groups[0];
        let v = share(m.payloads, g)?;
        let mut secret = Secret::empty();
        if self.initiator {
            Self::finish_exchange(
                self.c.provider.as_ref(),
                &mut self.private,
                g,
                v,
                &mut secret,
            )?;
            self.sa.r = h.responder;
            self.sa.nr = Bytes::from_slice(nonce)?;
            self.init_r.clear();
            self.init_r.extend_from_slice(raw);
        } else {
            let mut pk = Bytes::default();
            let Ok(len) = self
                .c
                .provider
                .respond_into(g, v, &mut pk.data, &mut secret)
            else {
                return self.init_error(h, wire::NotifyError::InvalidSyntax, &[], out);
            };
            self.sa.i = h.initiator;
            self.sa.r = u64::from_be_bytes(rand()?).max(1);
            self.sa.ni = Bytes::from_slice(nonce)?;
            self.sa.nr = Bytes::from_slice(&rand::<32>()?)?;
            self.init_i.clear();
            self.init_i.extend_from_slice(raw);
            ensure(len <= MAX_KE_BYTES)?;
            pk.len = len;
            self.first_ke = pk;
        }
        let schedule = Schedule {
            provider: self.c.provider.as_ref(),
            prf: self.c.prf,
            ni: &self.sa.ni,
            nr: &self.sa.nr,
            spi_i: self.sa.i,
            spi_r: self.sa.r,
        };
        let mut keys = ResetOnDrop::new(&mut self.sa.keys);
        schedule.initial_into(&secret, keys.value.insert(Keys::default()))?;
        keys.committed = true;
        drop(keys);
        if !self.initiator {
            self.send_init(out)?;
        }
        if self.tcp && !self.separate_negotiated {
            self.esp_selected = Some(EspTransport::Tcp);
        } else if !self.tcp && self.separate_negotiated {
            self.esp_selected = Some(if self.nat_detected {
                EspTransport::Udp4500
            } else {
                EspTransport::DirectIp
            });
        }
        if self.separate_negotiated && !self.tcp {
            self.tcp = true;
            out.push(if self.initiator {
                Action::ConnectTcp
            } else {
                Action::AwaitTcp
            });
        }
        if float && !self.separate_negotiated {
            out.push(Action::FloatTo4500)
        }
        self.advance(1, out)
    }
    fn admit(
        &mut self,
        p: Payloads<'_>,
        h: Header,
        source: SocketAddr,
        half: usize,
        out: &mut Actions,
    ) -> Result<bool> {
        if self.initiator {
            ensure(h.initiator == self.sa.i)?;
            if let Some(cookie) = note(p, 16390)? {
                ensure(h.responder == 0 && p.len() == 1 && self.cookie.is_empty())?;
                self.cookie = Bytes::from_slice(cookie)?;
                self.send_init(out)?;
                return Ok(false);
            }
            ensure(h.responder != 0)?;
        } else {
            ensure(h.responder == 0)?;
            if half >= self.c.half_open_limit {
                let v4;
                let v6;
                let address: &[u8] = match source.ip() {
                    std::net::IpAddr::V4(ip) => {
                        v4 = ip.octets();
                        &v4
                    }
                    std::net::IpAddr::V6(ip) => {
                        v6 = ip.octets();
                        &v6
                    }
                };
                let mut cookie = Secret::empty();
                self.c.provider.prf_into(
                    self.c.prf,
                    self.c.cookie_key.expose(),
                    &[&h.initiator.to_be_bytes(), address, one(p, 40)?],
                    &mut cookie,
                );
                ensure(cookie.expose().len() == self.c.prf.output_len())?;
                if !matches_tag(cookie.expose(), note(p, 16390)?.unwrap_or_default()) {
                    self.send_init_notify(Header { flags: 32, ..h }, 16390, cookie.expose(), out)?;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn capabilities(&mut self, p: Payloads<'_>, h: Header, source: SocketAddr) -> Result<bool> {
        self.negotiated_frag = note(p, 16430)?.is_some();
        let mut float = false;
        let src = note(p, 16388)?;
        let dst = note(p, 16389)?;
        if self.separate_start.is_some() {
            ensure(self.endpoints.is_some() && src.is_some() && dst.is_some())?;
        }
        if let (Some((local, _)), Some(src), Some(dst)) = (self.endpoints, src, dst) {
            let hash = |addr| crate::transport::nat_detection(h.initiator, h.responder, addr);
            self.local_nat = dst != hash(local);
            self.nat_detected = src != hash(source) || self.local_nat;
            float = !self.tcp && self.nat_detected;
        }
        let separate = p
            .iter()
            .filter(|item| item.kind == 41)
            .try_fold(None, |found, item| {
                let notify = wire::notification(item.body).map_err(|_| Error)?;
                if notify.code != PRIVATE_SEPARATE_TRANSPORTS {
                    return Ok(found);
                }
                ensure(found.is_none() && notify.protocol == 0 && notify.spi.is_empty())?;
                Ok(Some(()))
            })?;
        self.separate_negotiated = self.separate_start.is_some() && separate.is_some();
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
    fn advance(&mut self, n: usize, out: &mut Actions) -> Result<()> {
        self.id = self.id.checked_add(1).ok_or(Error)?;
        if n < self.c.groups.len() {
            self.stage = Stage::Intermediate(n);
            if self.initiator {
                self.with_bodies(|peer, b| {
                    b.ke(peer.c.groups[n], &peer.offer(n)?)?;
                    peer.seal(43, b, out)
                })?
            }
        } else {
            self.stage = Stage::Auth;
            if self.negotiated_ppk {
                let mut mixed = Keys::default();
                self.sa.keys()?.copy_to(&mut mixed)?;
                let ppk = self.c.ppk.as_ref().ok_or(Error)?;
                self.sa
                    .schedule(&self.c)
                    .mix_ppk_in_place(&mut mixed, &ppk.key)?;
                let active = self.sa.keys.as_mut().ok_or(Error)?;
                active.copy_to(self.unmixed.insert(Keys::default()))?;
                mixed.copy_to(self.sa.keys.insert(Keys::default()))?;
            }
            if self.initiator {
                self.send_auth(None, out)?
            }
        }
        if !self.initiator {
            out.push(self.timer(30000))
        }
        Ok(())
    }
    fn with_bodies<T>(
        &mut self,
        run: impl FnOnce(&mut Self, &mut Bodies) -> Result<T>,
    ) -> Result<T> {
        let mut bodies = std::mem::take(&mut self.bodies);
        let result = run(self, &mut bodies);
        bodies.reset();
        self.bodies = bodies;
        result
    }
    fn signed_operation<T>(
        &mut self,
        initiator: bool,
        fallback: bool,
        id: &[u8],
        run: impl FnOnce(&Config, &[u8]) -> Result<T>,
    ) -> Result<T> {
        struct WipeScratch<'a>(&'a mut [u8]);
        impl Drop for WipeScratch<'_> {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        let keys = if fallback {
            self.unmixed.as_ref().ok_or(Error)?
        } else {
            self.sa.keys()?
        };
        let init = if initiator {
            &self.init_i
        } else {
            &self.init_r
        };
        let scratch = WipeScratch(self.signed.as_mut_slice());
        self.transcript
            .signed_into(
                &self.sa.schedule(&self.c),
                keys,
                initiator,
                init,
                id,
                self.id,
                scratch.0,
            )
            .and_then(|len| run(&self.c, &scratch.0[..len]))
    }
    fn sign_into(&mut self, id: &[u8], fallback: bool, output: &mut [u8]) -> Result<usize> {
        self.signed_operation(self.initiator, fallback, id, |cfg, data| {
            cfg.provider
                .sign_into(cfg.scheme, &cfg.signing, data, output)
        })
    }
    fn send_auth(&mut self, rejection: Option<u16>, out: &mut Actions) -> Result<()> {
        self.with_bodies(|peer, b| {
            b.push(
                if peer.initiator { 35 } else { 36 },
                &[&[11, 0, 0, 0], &peer.c.local_id],
            )?;
            peer.auth_payloads(b)?;
            if let Some(code) = rejection {
                b.notify(code, &[])?;
            } else {
                peer.pending.local = new_spi(false)?;
                let policy = if peer.initiator {
                    peer.esp_iv_policy
                } else {
                    EspIvPolicy::selected(peer.pending.iv)
                };
                peer.c.push_sa(
                    b,
                    false,
                    &peer.pending.local,
                    false,
                    policy,
                    if peer.initiator { 1 } else { peer.proposal },
                )?;
                peer.selectors(b)?;
            }
            peer.seal(35, b, out)
        })
    }
    fn auth_payloads(&mut self, b: &mut Bodies) -> Result<()> {
        let (algorithm, expected) = wire::auth_algorithm(self.c.scheme);
        let mut sig = [0; MAX_SIGNATURE_BYTES];
        let len = self.sign_into(b.body(0), false, &mut sig)?;
        ensure(len == expected)?;
        b.push(39, &[&[14, 0, 0, 0], &algorithm, &sig[..len]])?;
        if self.negotiated_ppk {
            let ppk = self.c.ppk.as_ref().ok_or(Error)?;
            if self.initiator {
                let optional = !ppk.mandatory;
                b.push(41, &[&[0, 0, 64, 52, 2], &ppk.id])?;
                if optional {
                    let len = self.sign_into(b.body(0), true, &mut sig)?;
                    ensure(len == expected)?;
                    b.push(41, &[&[0, 0, 64, 53], &algorithm, &sig[..len]])?;
                }
            } else {
                b.notify(16436, &[])?;
            }
        }
        Ok(())
    }
    fn verify_auth(&mut self, p: Payloads<'_>, id: &[u8]) -> Result<bool> {
        let mut signature = wire::authentication(one(p, 39)?).map_err(|_| Error)?;
        let mut fallback = false;
        if self.negotiated_ppk {
            let ppk = self.c.ppk.as_ref().ok_or(Error)?;
            let identity = note(p, 16436)?;
            let accepted = if self.initiator {
                identity.is_some()
            } else {
                identity.ok_or(Error)?.strip_prefix(&[2]) == Some(ppk.id.as_slice())
            };
            if !accepted {
                ensure(!ppk.mandatory)?;
                if !self.initiator {
                    signature = wire::authentication_data(note(p, 16437)?.ok_or(Error)?)
                        .map_err(|_| Error)?;
                }
                fallback = true;
            }
        }
        let (scheme, sig) = signature;
        ensure(scheme as u8 == self.c.scheme as u8)?;
        self.signed_operation(!self.initiator, fallback, id, |cfg, data| {
            cfg.provider.verify(scheme, &cfg.peer_key, data, sig)
        })?;
        Ok(fallback)
    }
    fn auth(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        let id = one(p, if self.initiator { 36 } else { 35 })?;
        ensure(id[0] == 11 && id[4..] == self.c.peer_id)?;
        let fallback = self.verify_auth(p, id)?;
        if fallback {
            let previous = self.unmixed.as_ref().ok_or(Error)?;
            previous.copy_to(self.sa.keys.insert(Keys::default()))?;
            self.negotiated_ppk = false;
        }
        self.unmixed = None;
        self.auth_child(p, out)
    }
    fn auth_child(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        // The AUTH signature was verified. A protected Child-only error
        // does not invalidate the authenticated IKE SA (RFC 7296 §2.21.2).
        if self.initiator {
            let mut rejected = None;
            for payload in p.iter().filter(|item| item.kind == 41) {
                let n = wire::notification(payload.body).map_err(|_| Error)?;
                if n.code < 16384 {
                    ensure(
                        matches!(n.code, 14 | 34 | 36 | 37 | 38 | 43)
                            && n.spi.is_empty()
                            && n.data.is_empty(),
                    )?;
                    rejected = Some(n.code);
                }
            }
            if let Some(code) = rejected {
                return self.reject_auth_child(code, out);
            }
        }
        let Ok((spi, iv, number)) =
            self.c
                .check_sa(p, false, 4, false, self.esp_iv_policy, self.initiator)
        else {
            return self.reject_auth_child(wire::NotifyError::NoProposalChosen as u16, out);
        };
        let Ok(binding) = self.select_pair(p, None) else {
            return self.reject_auth_child(wire::NotifyError::TsUnacceptable as u16, out);
        };
        self.binding = binding;
        self.proposal = number;
        self.pending.remote = Bytes::from_slice(spi)?;
        self.pending.iv = iv;
        if !self.initiator {
            self.send_auth(None, out)?
        }
        self.pending.ni = self.sa.ni;
        self.pending.nr = self.sa.nr;
        self.complete(out)
    }
    fn reject_auth_child(&mut self, code: u16, out: &mut Actions) -> Result<()> {
        if !self.initiator {
            self.send_auth(Some(code), out)?
        }
        self.pending = Pending::default();
        out.push(Action::Audit(Audit::ChildRejected(code)));
        self.finish_auth()
    }
    fn seal_notify(&mut self, exchange: u8, code: u16, out: &mut Actions) -> Result<()> {
        let [hi, lo] = code.to_be_bytes();
        self.seal_payloads(
            exchange,
            [Payload::new(41, &[0, 0, hi, lo])].into_iter(),
            out,
        )
    }
    fn seal(&mut self, exchange: u8, b: &Bodies, out: &mut Actions) -> Result<()> {
        self.seal_payloads(exchange, b.views(), out)
    }
    fn seal_payloads<'a>(
        &mut self,
        exchange: u8,
        payloads: impl Iterator<Item = Payload<'a>> + Clone,
        out: &mut Actions,
    ) -> Result<()> {
        self.stage_payloads(exchange, payloads)?;
        self.send_staged(out);
        Ok(())
    }
    fn stage_payloads<'a>(
        &mut self,
        exchange: u8,
        payloads: impl Iterator<Item = Payload<'a>> + Clone,
    ) -> Result<()> {
        let mut plain = std::mem::take(&mut self.request_plain);
        plain.zeroize();
        let result = (|| {
            let len = wire::chain_len(payloads.clone()).map_err(|_| Error)?;
            ensure(len <= wire::MAX_OUTBOUND_PLAIN)?;
            plain.resize(len, 0);
            let inner = payloads.clone().next().map_or(0, |p| p.kind);
            wire::encode_chain_into(payloads, &mut plain).map_err(|_| Error)?;
            self.stage_encoded(exchange, inner, &plain)
        })();
        if exchange != 43 || result.is_err() {
            plain.zeroize();
            self.request_aad.zeroize();
        }
        self.request_plain = plain;
        result
    }
    fn stage_encoded(&mut self, exchange: u8, inner: u8, plain: &[u8]) -> Result<()> {
        self.encode_for_header(self.header(exchange), inner, plain)
    }
    fn encode_for_header(&mut self, header: Header, inner: u8, plain: &[u8]) -> Result<()> {
        let parts = wire::encrypted_parts(
            inner,
            plain,
            (!self.tcp).then_some(self.mtu),
            self.negotiated_frag,
        )
        .map_err(|_| Error)?;
        self.staging.clear();
        for (index, part) in parts.enumerate() {
            let iv = self.sa.iv.to_be_bytes();
            self.sa.iv = self.sa.iv.checked_add(1).ok_or(Error)?;
            let key = PacketKeys::new(self.sa.keys()?, self.initiator)?;
            let packet = self.staging.append(part.encoded_len())?;
            let aad = seal_part(packet, &part, header, iv, key, &self.c)?;
            if index == 0 {
                self.request_aad = aad;
                self.request_aad[16] = 46;
            }
        }
        Ok(())
    }
    fn open(&mut self, m: &MessageView, raw: &[u8]) -> Result<Option<Opened>> {
        let opened = self.open_packet(m, raw, None)?;
        if m.payloads.first().is_some_and(|p| p.kind == 46) {
            self.fragments.reset();
        }
        Ok(opened)
    }

    fn open_packet(
        &mut self,
        m: &MessageView,
        raw: &[u8],
        probation: Option<&mut Fragments>,
    ) -> Result<Option<Opened>> {
        // Keep the packet allocation in the peer if the provider unwinds.
        struct WipeScratch<'a>(&'a mut zeroize::Zeroizing<Vec<u8>>);
        impl Drop for WipeScratch<'_> {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }
        let scratch = WipeScratch(&mut self.decrypted);
        let keys = PacketKeys::new(self.sa.keys()?, !self.initiator)?;
        ensure(m.payloads.len() == 1)?;
        let payload = m.payloads.first().ok_or(Error)?;
        let frag = payload.kind == 53;
        ensure(payload.kind == 46 || (frag && self.negotiated_frag))?;
        let offset = if frag { 4 } else { 0 };
        let b = &payload.body[offset..];
        ensure(b.len() >= 25)?;
        scratch.0.extend_from_slice(&b[8..]);
        keys.crypt(
            self.c.provider.as_ref(),
            self.c.cipher,
            false,
            &raw[..32 + offset],
            &b[..8],
            scratch.0,
        )?;
        let body_len = scratch.0.len() - 16;
        let pad = scratch.0[body_len - 1] as usize;
        let len = (body_len - 1).checked_sub(pad).ok_or(Error)?;
        if !frag {
            let aad = raw[..32].try_into().map_err(|_| Error)?;
            scratch.0[len..].zeroize();
            scratch.0.truncate(len);
            return Ok(Some((aad, std::mem::take(scratch.0), payload.inner)));
        }
        let b = payload.body;
        let index = u16::from_be_bytes([b[0], b[1]]) as usize - 1;
        let count = u16::from_be_bytes([b[2], b[3]]) as usize;
        let f = probation.unwrap_or(&mut self.fragments);
        if f.insert(m.header, index, count, &scratch.0[..len])? && index == 0 {
            f.inner = payload.inner;
            f.first.clear();
            f.first.extend_from_slice(raw)
        }
        Ok(f.assemble())
    }
    fn finish_exchange(
        provider: &dyn Provider,
        private: &mut Option<Secret>,
        g: Group,
        share: &[u8],
        shared: &mut Secret,
    ) -> Result<()> {
        let private = ResetOnDrop::new(private);
        provider.finish_into(g, private.value.as_ref().ok_or(Error)?, share, shared)
    }
    fn exchange(
        provider: &dyn Provider,
        private: &mut Option<Secret>,
        initiator: bool,
        g: Group,
        p: Payloads<'_>,
        b: &mut Bodies,
        shared: &mut Secret,
    ) -> Result<()> {
        let share = Self::exchange_share(p, g, initiator)?;
        if initiator {
            Self::finish_exchange(provider, private, g, share, shared)
        } else {
            let mut public = [0; MAX_KE_BYTES];
            let len = provider.respond_into(g, share, &mut public, shared)?;
            b.ke(g, public.get(..len).ok_or(Error)?)
        }
    }
    fn exchange_share(p: Payloads<'_>, g: Group, initiator: bool) -> Result<&[u8]> {
        let share = share(p, g)?;
        if matches!(g, Group::Kem768 | Group::Kem1024) {
            wire::check_kem(g as u16, initiator, share).map_err(|_| Error)?;
        }
        Ok(share)
    }
    fn exchange_pending(&mut self, n: usize, p: Payloads<'_>, b: &mut Bodies) -> Result<()> {
        self.pending.secrets.push_with(|shared| {
            Self::exchange(
                self.c.provider.as_ref(),
                &mut self.private,
                self.initiator,
                self.c.groups[n],
                p,
                b,
                shared,
            )
        })
    }
    fn process(
        &mut self,
        x: u8,
        p: Payloads<'_>,
        aad: &[u8],
        plain: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        match (self.stage, x) {
            (Stage::Intermediate(n), 43) => self.intermediate(n, p, aad, plain, out),
            (Stage::Auth, 35) => self.authenticate(p, out),
            (Stage::Ready, 44) if !self.initiator => {
                self.seal_notify(44, 47, out)?;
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
                self.seal_notify(36, 43, out)?;
                self.next()
            }
            (Stage::Ready, 36) if !self.initiator => self.create(p, out),
            (Stage::Create, 36)
                if self.initiator
                    && p.len() == 1
                    && (note(p, 38)? == Some(&[]) || note(p, 14)? == Some(&[])) =>
            {
                self.private = None;
                self.pending = Pending::default();
                out.push(Action::Audit(Audit::ChildRejected(
                    if note(p, 38)?.is_some() { 38 } else { 14 },
                )));
                self.next()
            }
            (Stage::Create, 36) => self.create(p, out),
            (Stage::Follow(n), 44) => {
                if !self.initiator {
                    ensure(note(p, 16441)? == Some(&self.pending.link))?;
                }
                self.with_bodies(|peer, b| peer.rekey_round(n, p, b, out))
            }
            (_, 37) => self.informational(p, out),
            _ => Err(Error),
        }
    }
    fn informational(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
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
                    let other = self
                        .children
                        .iter()
                        .find(|c| c.local == spi)
                        .ok_or(Error)?
                        .remote;
                    self.remove_child(spi, out);
                    out.push(Action::Audit(Audit::InstallFailed));
                    self.next()?;
                    return self.retire(spi, other, None, out);
                }
                // RFC 7296 §2.25.1 permits an empty reply for an absent Child.
                ensure((rollback && p.is_empty()) || one(p, 42)? == delete_body(remote))?;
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
                self.seal_payloads(37, std::iter::empty(), out)?;
                if del {
                    self.close_with_reason(out, true)
                } else {
                    self.next()?
                }
                Ok(())
            }
            Stage::Info(del) => {
                ensure(p.is_empty())?;
                if del {
                    self.close_with_reason(out, true)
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
        p: Payloads<'_>,
        aad: &[u8],
        plain: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        let mut rollback = NegotiationRollback {
            peer: self,
            committed: false,
        };
        rollback.peer.finish_intermediate(n, p, aad, plain, out)?;
        rollback.committed = true;
        Ok(())
    }

    fn finish_intermediate(
        &mut self,
        n: usize,
        p: Payloads<'_>,
        aad: &[u8],
        plain: &[u8],
        out: &mut Actions,
    ) -> Result<()> {
        let mut shared = Secret::empty();
        self.with_bodies(|peer, b| {
            Self::exchange(
                peer.c.provider.as_ref(),
                &mut peer.private,
                peer.initiator,
                peer.c.groups[n],
                p,
                b,
                &mut shared,
            )?;
            if !peer.initiator {
                peer.stage_payloads(43, b.views())?;
            }
            Ok(())
        })?;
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
        let s = Schedule {
            provider: self.c.provider.as_ref(),
            prf: self.c.prf,
            ni: &self.sa.ni,
            nr: &self.sa.nr,
            spi_i: self.sa.i,
            spi_r: self.sa.r,
        };
        self.transcript
            .record(&s, self.sa.keys.as_ref().ok_or(Error)?, i, r)?;
        self.request_plain.zeroize();
        self.request_aad.zeroize();

        let mut next = Keys::default();
        s.stir_into(self.sa.keys.as_ref().ok_or(Error)?, &shared, &mut next)?;
        next.copy_to(self.sa.keys.insert(Keys::default()))?;
        self.sa.iv = 0;
        if !self.initiator {
            out.cached();
        }
        self.advance(n + 1, out)?;
        if !self.initiator {
            self.cache_staged();
        }
        Ok(())
    }
    fn authenticate(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        if self.auth(p, out).is_err() {
            out.unsend();
            if !self.initiator {
                self.seal_notify(35, wire::NotifyError::AuthenticationFailed as u16, out)?;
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
    fn finish_auth(&mut self) -> Result<()> {
        // Keep the AUTH inputs through any signed Child rejection. Once the
        // outcome is fixed, retransmissions use the cached protected flight.
        self.sa.keys.as_mut().ok_or(Error)?.retire_auth();
        self.transcript.clear();
        self.next()
    }
    fn create(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        let mut protocol = None;
        wire::visit_proposals(one(p, 33)?, |_, kind, _, _| {
            protocol = protocol.or(Some(kind));
        })
        .map_err(|_| Error)?;
        let ike = protocol == Some(1);
        if !ike && !self.initiator && self.children.len() >= self.child_limit {
            self.seal_notify(36, 43, out)?;
            return self.next();
        }
        let old = if self.initiator {
            None
        } else {
            self.rekey_target(p, ike)?
        };
        let mut policy = self.esp_iv_policy;
        if let Some(old) = old {
            policy = EspIvPolicy::selected(old.iv)
        }
        if self.initiator && self.pending.replace.is_some() {
            policy = EspIvPolicy::selected(self.pending.iv)
        }
        let Ok((remote, iv, number)) = self.c.check_sa(
            p,
            ike,
            if ike { 8 } else { 4 },
            true,
            policy,
            self.initiator,
        ) else {
            ensure(!self.initiator)?;
            self.seal_notify(36, 14, out)?;
            return self.next();
        };
        let remote = Bytes::from_slice(remote)?;
        let nonce = one(p, 40)?;
        ensure(
            nonce.len()
                >= match self.c.prf {
                    Prf::Sha384 => 24,
                    Prf::Sha512 => 32,
                },
        )?;
        if !ike {
            let Ok(binding) = self.select_pair(p, old) else {
                ensure(!self.initiator)?;
                self.seal_notify(36, 38, out)?;
                return self.next();
            };
            if !self.initiator
                && !self.extra.is_empty()
                && old.is_none()
                && self
                    .children
                    .iter()
                    .any(|x| x.binding.index == binding.index)
            {
                self.seal_notify(36, 38, out)?;
                return self.next();
            }
            self.binding = binding;
        }
        self.with_bodies(|peer, b| {
            if peer.initiator {
                ensure(ike == peer.pending.ike)?;
                peer.pending.nr = Bytes::from_slice(nonce)?;
            } else {
                peer.pending = Pending {
                    ike,
                    replace: old.map(InstalledChild::spis),
                    ni: Bytes::from_slice(nonce)?,
                    nr: Bytes::from_slice(&rand::<32>()?)?,
                    local: new_spi(ike)?,
                    ..Default::default()
                };
                peer.c.push_sa(
                    b,
                    ike,
                    &peer.pending.local,
                    true,
                    EspIvPolicy::selected(iv),
                    number,
                )?;
                b.push(40, &[&peer.pending.nr])?;
            }
            peer.pending.remote = remote;
            peer.pending.iv = iv;
            peer.rekey_round(0, p, b, out)
        })
    }
    fn rekey_target(&self, p: Payloads<'_>, ike: bool) -> Result<Option<InstalledChild>> {
        let mut old = None;
        for payload in p.iter().filter(|v| v.kind == 41) {
            let n = wire::notification(payload.body).map_err(|_| Error)?;
            if n.code == 16393 {
                ensure(!ike && n.protocol == 3 && old.is_none() && n.data.is_empty())?;
                old = Some(
                    *self
                        .children
                        .iter()
                        .find(|child| n.spi == child.remote.to_be_bytes())
                        .ok_or(Error)?,
                );
            }
        }
        Ok(old)
    }
    fn rekey_round(
        &mut self,
        n: usize,
        p: Payloads<'_>,
        b: &mut Bodies,
        out: &mut Actions,
    ) -> Result<()> {
        let next = n + 1;
        let link = if self.initiator {
            // Reject the response while the outstanding request is still retryable.
            let link = note(p, 16441)?;
            ensure(link.is_some() == (next < self.c.groups.len()))?;
            let g = self.c.groups[n];
            let share = Self::exchange_share(p, g, true)?;
            let id = self.id.checked_add(1).ok_or(Error)?;
            // A final reply may already have staged a successor on the responder.
            // Keep the data plane usable and stop IKE until the host retires it.
            let stage = if link.is_some() {
                Stage::Ready
            } else {
                Stage::RekeyAbandoned
            };
            let mut response = InitiatorRekeyRollback {
                peer: self,
                resume: Some((id, stage)),
                committed: false,
            };
            let peer = &mut *response.peer;
            peer.pending.secrets.push_with(|shared| {
                Self::finish_exchange(
                    peer.c.provider.as_ref(),
                    &mut peer.private,
                    g,
                    share,
                    shared,
                )
            })?;
            if link.is_none() {
                peer.complete(out)?;
                response.committed = true;
                return Ok(());
            }
            response.committed = true;
            link
        } else {
            let previous_len = self.pending.secrets.len;
            let mut reply = ResponderRekeyReply {
                peer: self,
                state: RekeyReplyState::Sealing(previous_len),
            };
            reply.peer.exchange_pending(n, p, b)?;
            if n == 0 && !reply.peer.pending.ike {
                reply.peer.selectors(b)?;
            }
            // Keep earlier rounds eligible for retry. Failed seals consume an IV.
            reply.peer.stage_rekey_reply(next, b)?;
            if next == reply.peer.c.groups.len() {
                reply.state = RekeyReplyState::Completing;
                // Child SA installation can defer the send. Leave the old
                // cached flight intact until the local key derivation succeeds.
                out.cached();
                reply.peer.complete(out)?;
                reply.peer.cache_staged();
                reply.state = RekeyReplyState::Committed;
                return Ok(());
            }
            reply.peer.send_staged(out);
            reply.state = RekeyReplyState::Committed;
            None
        };
        self.advance_rekey(next, link, b, out)
    }
    fn stage_rekey_reply(&mut self, n: usize, b: &mut Bodies) -> Result<()> {
        let link: Option<[u8; 16]> = if n < self.c.groups.len() {
            let link = rand()?;
            b.notify(16441, &link)?;
            Some(link)
        } else {
            None
        };
        self.stage_payloads(if n == 1 { 36 } else { 44 }, b.views())?;
        if let Some(link) = link {
            self.pending.link = link;
        }
        Ok(())
    }
    fn advance_rekey(
        &mut self,
        n: usize,
        link: Option<&[u8]>,
        b: &mut Bodies,
        out: &mut Actions,
    ) -> Result<()> {
        self.id = self.id.checked_add(1).ok_or(Error)?;
        if self.initiator {
            // The preceding response consumed its message ID. If this request
            // fails, abandon the rekey and keep the next ID on the active SA.
            let mut request = InitiatorRekeyRollback {
                resume: Some((self.id, Stage::Ready)),
                peer: self,
                committed: false,
            };
            let peer = &mut *request.peer;
            b.reset();
            b.ke(peer.c.groups[n], &peer.offer(n)?)?;
            b.notify(16441, link.ok_or(Error)?)?;
            peer.seal(44, b, out)?;
            peer.stage = Stage::Follow(n);
            request.committed = true;
        } else {
            self.stage = Stage::Follow(n);
            out.push(self.timer(15000))
        }
        Ok(())
    }
    fn complete(&mut self, out: &mut Actions) -> Result<()> {
        self.missing = 0;
        if self.pending.ike {
            return self.complete_ike_rekey(out);
        }
        let pending = ResetOnDrop::new(&mut self.pending);
        let mut schedule = self.sa.schedule(&self.c);
        schedule.ni = &pending.value.ni;
        schedule.nr = &pending.value.nr;
        schedule.child_into(
            &self.sa.keys()?.d,
            pending.value.secrets.as_slice(),
            &mut out.1,
        )?;
        let (local, remote, replace, iv) = (
            pending.value.local,
            pending.value.remote,
            pending.value.replace,
            pending.value.iv,
        );
        drop(pending);
        self.stage_child(local, remote, replace, iv, out)
    }

    fn complete_ike_rekey(&mut self, out: &mut Actions) -> Result<()> {
        let mut transition = RekeyTransition {
            peer: self,
            committed: false,
        };
        let peer = &mut *transition.peer;
        let pending = ResetOnDrop::new(&mut peer.pending);
        let (i, r) = if peer.initiator {
            (&pending.value.local, &pending.value.remote)
        } else {
            (&pending.value.remote, &pending.value.local)
        };
        let mut schedule = peer.sa.schedule(&peer.c);
        schedule.ni = &pending.value.ni;
        schedule.nr = &pending.value.nr;
        schedule.spi_i = u64::from_be_bytes((&**i).try_into().map_err(|_| Error)?);
        schedule.spi_r = u64::from_be_bytes((&**r).try_into().map_err(|_| Error)?);
        let destination = peer.successor.insert(Successor {
            i: schedule.spi_i,
            r: schedule.spi_r,
            keys: Keys::default(),
        });
        schedule.rekey_traffic_into(
            peer.c.prf,
            &peer.sa.keys()?.d,
            pending.value.secrets.as_slice(),
            &mut destination.keys,
        )?;
        ensure(pending.value.secrets.wipe_checked())?;
        peer.rekey_inputs_erased = true;
        drop(pending);
        peer.next()?;
        peer.stage = Stage::RetireIke;
        if peer.initiator {
            peer.seal_payloads(37, [Payload::new(42, &[1, 0, 0, 0])].into_iter(), out)?;
        } else {
            out.push(peer.timer(30000));
        }
        transition.committed = true;
        Ok(())
    }

    fn stage_child(
        &mut self,
        local: Bytes<8>,
        remote: Bytes<8>,
        old: Option<(u32, u32)>,
        iv: EspIv,
        out: &mut Actions,
    ) -> Result<()> {
        let inbound = u32::from_be_bytes((&*local).try_into().map_err(|_| Error)?);
        let outbound = u32::from_be_bytes((&*remote).try_into().map_err(|_| Error)?);
        let exchange = match self.stage {
            Stage::Auth => 35,
            Stage::Follow(_) => 44,
            _ => 36,
        };
        // Keep the complete encrypted reply in flight until the host confirms installation.
        if !self.initiator {
            out.unsend()
        }
        self.stage = Stage::Installing {
            local: inbound,
            remote: outbound,
            iv,
            old,
            exchange,
        };
        self.token += 1;
        out.0.push(Queued::Install(StagedChild {
            inbound,
            outbound,
            iv,
        }));
        Ok(())
    }
    fn finish_ike(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        if self.initiator {
            ensure(p.is_empty())?
        } else {
            ensure(one(p, 42)? == [1, 0, 0, 0])?;
            self.seal_payloads(37, std::iter::empty(), out)?
        }
        let successor = ResetOnDrop::new(&mut self.successor);
        let next = successor.value.as_mut().ok_or(Error)?;
        self.transcript.clear();
        let mut active = ResetOnDrop::new(&mut self.sa);
        ensure(active.value.keys.as_mut().is_some_and(Keys::wipe_checked))?;
        *active.value = Session::default();
        active.value.i = next.i;
        active.value.r = next.r;
        next.keys
            .copy_traffic_to(active.value.keys.insert(Keys::default()))?;
        ensure(next.keys.wipe_checked())?;
        active.committed = true;
        self.stage = Stage::Ready;
        self.token += 1;
        self.id = 0;
        out.push(Action::Audit(Audit::IkeRotated));
        Ok(())
    }
    fn installed(&mut self, spi: u32, success: bool, out: &mut Actions) -> Result<()> {
        let Stage::Installing {
            local,
            remote,
            iv,
            old,
            exchange,
        } = self.stage
        else {
            return Err(Error);
        };
        ensure(local == spi)?;
        if !success {
            out.push(Action::Audit(Audit::InstallFailed));
            if exchange == 35 {
                if self.initiator {
                    self.finish_auth()?;
                    self.control(Command::Delete, out)?;
                } else {
                    self.reject_auth_child(43, out)?;
                }
                return Ok(());
            }
            if !self.initiator {
                self.seal_notify(exchange, 43, out)?
            }
            self.next()?;
            if self.initiator {
                self.retire(local, remote, None, out)?
            }
            return Ok(());
        }
        ensure(self.children.len() < self.child_limit)?;
        self.children.push(InstalledChild {
            local,
            remote,
            iv,
            binding: self.binding,
        });
        if let Some(previous) = old
            && !self.initiator
        {
            self.replacement = Some((previous, (local, remote)));
            out.cached();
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
    fn activated(&mut self, spi: u32, success: bool, out: &mut Actions) -> Result<()> {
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
                self.seal_notify(37, 43, out)?;
                return self.next();
            }
            let iv = self
                .children
                .iter()
                .find(|child| child.local == local)
                .ok_or(Error)?
                .iv;
            self.remove_child(local, out);
            self.stage = Stage::Installing {
                local,
                remote,
                iv,
                old,
                exchange,
            };
            return self.installed(local, false, out);
        }
        out.push(Action::Audit(Audit::ChildActivated));
        if !self.initiator {
            if let Some((previous, _)) = old {
                self.remove_child(previous, out);
                self.seal_payloads(
                    37,
                    [Payload::new(42, &delete_body(previous))].into_iter(),
                    out,
                )?;
            } else {
                out.cached()
            }
        }
        if exchange == 35 {
            self.finish_auth()?;
        } else {
            self.next()?;
        }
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
        out: &mut Actions,
    ) -> Result<()> {
        self.stage = Stage::RetireChild {
            local,
            remote,
            rollback: replacement.is_none(),
            replacement,
        };
        self.seal_payloads(37, [Payload::new(42, &delete_body(local))].into_iter(), out)
    }
    fn child_delete(&mut self, p: Payloads<'_>, out: &mut Actions) -> Result<()> {
        let body = one(p, 42)?;
        ensure(body.len() == 8 && body[..4] == [3, 4, 0, 1] && body[4..] != [0; 4])?;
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
            new.0
        } else {
            let Some(child) = self
                .children
                .iter()
                .find(|child| body == delete_body(child.remote))
            else {
                self.seal_payloads(37, std::iter::empty(), out)?;
                return self.next();
            };
            child.local
        };
        // Retain both the binding and previous cached reply if sealing fails.
        self.seal_payloads(37, [Payload::new(42, &delete_body(local))].into_iter(), out)?;
        self.replacement = None;
        self.remove_child(local, out);
        self.next()
    }
}
fn delete_body(spi: u32) -> [u8; 8] {
    let [a, b, c, d] = spi.to_be_bytes();
    [3, 4, 0, 1, a, b, c, d]
}
fn new_spi(ike: bool) -> Result<Bytes<8>> {
    if ike {
        Bytes::from_slice(&u64::from_be_bytes(rand()?).max(1).to_be_bytes())
    } else {
        Bytes::from_slice(&u32::from_be_bytes(rand()?).max(256).to_be_bytes())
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
        assert!(data.iter().copied().eq(0..MAX_PARTS as u8));
    }
}

#[cfg(all(test, panic = "unwind"))]
#[test]
fn pending_secret_output_is_reset_on_unwind() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut pending = SharedSecrets::default();
    let result = catch_unwind(AssertUnwindSafe(|| {
        pending.push_with(|slot| {
            slot.inline_output(32)?.fill(0xa5);
            panic!("fixture interrupted a pending write");
        })
    }));
    assert!(result.is_err());
    assert!(pending.as_slice().is_empty());
    assert!(pending.values[0].expose().is_empty());
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    #[test]
    fn interrupted_delivery_restores_empty_queue_and_wipes_staged_key() {
        let mut peer = fixture(true);
        let storage = peer.actions.0.as_ptr();
        let capacity = peer.actions.0.capacity();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut queue = DeliveryQueue::take(&mut peer);
            queue.out.1.set_inline(&[0xa5; 72]).unwrap();
            queue.out.push(Action::Closed);
            panic!("interrupt staged delivery");
        }));
        assert!(result.is_err());
        assert!(peer.actions.0.is_empty());
        assert_eq!(peer.actions.0.as_ptr(), storage);
        assert_eq!(peer.actions.0.capacity(), capacity);
        assert!(peer.actions.1.inline_is_wiped());
    }

    #[test]
    fn child_alternatives_and_selector_bounds() {
        let mut peer = fixture(true);
        let (t, n) = peer.c.transforms(false, false, EspIv::Explicit);
        let mut image = [0; 224];
        let mut bad = t;
        bad[0].id = 65535;
        let mut used =
            wire::encode_proposal_into(1, 3, &[0, 0, 1, 1], &bad[..n], true, &mut image).unwrap();
        used += wire::encode_proposal_into(2, 3, &[0, 0, 1, 2], &t[..n], false, &mut image[used..])
            .unwrap();
        let mut b = Bodies::new();
        b.push(33, &[&image[..used]]).unwrap();
        let mut wire = [0; 256];
        let size = wire::encode_chain_into(b.views(), &mut wire).unwrap();
        let p = Payloads::parse(33, &wire[..size], true).unwrap();
        assert_eq!(
            peer.c
                .check_sa(p, false, 4, false, EspIvPolicy::ExplicitOnly, false)
                .unwrap(),
            (&[0, 0, 1, 2][..], EspIv::Explicit, 2)
        );
        assert!(
            peer.c
                .check_sa(p, false, 4, false, EspIvPolicy::ExplicitOnly, true)
                .is_err()
        );
        peer.narrow = true;
        peer.c.tsi[15] = 10;
        let mut offered = peer.c.tsi.clone();
        offered[15] = 9;
        b.reset();
        b.push(44, &[&offered]).unwrap();
        b.push(45, &[&peer.c.tsr]).unwrap();
        let n = wire::encode_chain_into(b.views(), &mut wire).unwrap();
        let p = Payloads::parse(44, &wire[..n], true).unwrap();
        assert!(peer.select_pair(p, None).is_err());
        peer.initiator = false;
        peer.c.tsi[5] = 6;
        let mut other = peer.c.tsr.clone();
        other[5] = 17;
        b.reset();
        b.push(44, &[&offered]).unwrap();
        b.push(45, &[&other]).unwrap();
        let n = wire::encode_chain_into(b.views(), &mut wire).unwrap();
        assert!(
            peer.select_pair(Payloads::parse(44, &wire[..n], true).unwrap(), None)
                .is_err()
        );
    }

    fn fixture(i: bool) -> Box<PeerState> {
        let ts = wire::encode_selectors(&[wire::Selector {
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: &[0; 4],
            end: &[255; 4],
        }])
        .unwrap();
        let c = Box::new(Config {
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
        });
        let Peer(mut p) = Peer::new(c, i).unwrap();
        p.sa.i = 1;
        p.sa.r = 2;
        p.sa.ni = Bytes::from_slice(&[1; 32]).unwrap();
        p.sa.nr = Bytes::from_slice(&[2; 32]).unwrap();
        p.sa.keys = Some(p.sa.schedule(&p.c).initial(&Secret::new(&[7; 48])).unwrap());
        p.id = 2;
        p.stage = Stage::Ready;
        p
    }
    #[test]
    fn rekey_message_id_exhaustion_closes_without_sending_or_retaining_keys() {
        for initiator in [false, true] {
            for ike in [false, true] {
                let mut peer = fixture(initiator);
                let mut remote = fixture(!initiator);
                peer.c.groups = vec![Group::P384, Group::X25519, Group::Kem768];
                remote.c.groups = peer.c.groups.clone();
                peer.id = u32::MAX;
                remote.id = u32::MAX;
                peer.stage = Stage::Follow(1);
                peer.pending.ike = ike;
                peer.pending.link = [1; 16];
                peer.pending
                    .secrets
                    .push_with(|slot| slot.set_inline(&[8; 32]))
                    .unwrap();
                peer.private
                    .insert(Secret::empty())
                    .set_inline(&[7; 32])
                    .unwrap();
                let private = peer.private.as_ref().unwrap().expose();
                let shared = peer.pending.secrets.as_slice()[0].expose();
                let slots = [private.as_ptr().addr(), shared.as_ptr().addr()];
                peer.flight.append(1).unwrap()[0] = 1;
                peer.staging.append(1).unwrap()[0] = 2;
                peer.last.push(3);
                let token = peer.token;

                let mut bodies = Bodies::new();
                bodies.ke(Group::X25519, &[9; 32]).unwrap();
                bodies.notify(16441, &[1; 16]).unwrap();
                remote.seal(44, &bodies, &mut Actions::default()).unwrap();
                let bytes = remote.flight.view().get(0).unwrap();
                let event = || Event::Packet {
                    bytes,
                    source: "127.0.0.1:500".parse().unwrap(),
                    half_open: 0,
                };
                let actions = peer.handle(event()).unwrap();
                assert!(matches!(actions.as_slice(), [Action::Closed]));
                assert_eq!(peer.stage, Stage::Closed);
                assert_eq!(peer.id, u32::MAX);
                assert!(peer.private.is_none());
                assert!(
                    peer.pending
                        .secrets
                        .values
                        .iter()
                        .all(Secret::inline_is_wiped)
                );
                assert!(peer.flight.bytes.is_empty() && peer.staging.bytes.is_empty());
                assert!(peer.last.is_empty());
                assert!(peer.handle(Event::Timer(token)).unwrap().is_empty());
                assert!(peer.handle(event()).unwrap().is_empty());
                let command = if ike {
                    Command::RekeyIke
                } else {
                    Command::RekeyChild
                };
                assert!(peer.handle(Event::Control(command)).is_err());

                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::FileExt;

                    let memory = std::fs::File::open("/proc/self/mem").unwrap();
                    for address in slots {
                        let mut erased = [0xff; 32];
                        memory.read_exact_at(&mut erased, address as u64).unwrap();
                        assert_eq!(erased, [0; 32]);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                std::hint::black_box(slots);
                std::hint::black_box(peer);
            }
        }
    }

    #[test]
    fn rekey_message_id_exhaustion_allows_final_ike_retirement() {
        let mut initiator = fixture(true);
        let mut responder = fixture(false);
        let mut out = Actions::default();
        for peer in [&mut initiator, &mut responder] {
            peer.id = u32::MAX;
            peer.stage = Stage::RetireIke;
            let mut keys = Keys::default();
            peer.sa.keys().unwrap().copy_traffic_to(&mut keys).unwrap();
            peer.successor = Some(Successor { i: 3, r: 4, keys });
        }
        initiator
            .seal_payloads(37, [Payload::new(42, &[1, 0, 0, 0])].into_iter(), &mut out)
            .unwrap();
        fn packet(bytes: &[u8]) -> Event<'_> {
            Event::Packet {
                bytes,
                source: "127.0.0.1:500".parse().unwrap(),
                half_open: 0,
            }
        }
        let response = responder
            .handle(packet(initiator.flight.view().get(0).unwrap()))
            .unwrap();
        let [
            Action::SendPackets(packets),
            Action::Audit(Audit::IkeRotated),
        ] = response.as_slice()
        else {
            panic!("expected retirement response and IKE rotation");
        };
        let response_header = MessageView::parse(&packets[0]).unwrap().header;
        assert_eq!(response_header.id, u32::MAX);
        assert_eq!(
            (response_header.initiator, response_header.responder),
            (1, 2)
        );
        let actions = initiator.handle(packet(&packets[0])).unwrap();
        assert!(matches!(
            actions.as_slice(),
            [Action::Audit(Audit::IkeRotated)]
        ));
        for peer in [&initiator, &responder] {
            assert!(peer.established());
            assert_eq!(peer.id, 0);
            assert_eq!((peer.sa.i, peer.sa.r), (3, 4));
        }
    }

    #[test]
    fn unexpected_final_rekey_link_preserves_private_key() {
        let mut peer = fixture(true);
        peer.c.groups = vec![Group::P384, Group::P384, Group::P384];
        peer.stage = Stage::Follow(2);
        peer.private = Some(Secret::random(48).unwrap());
        let before = peer.private.as_ref().unwrap().expose().to_vec();
        let mut bodies = Bodies::new();
        bodies.ke(Group::P384, &[0; 96]).unwrap();
        bodies.notify(16441, &[1]).unwrap();
        let mut encoded = [0; 256];
        let length = wire::encode_chain_into(bodies.views(), &mut encoded).unwrap();
        let response = Payloads::parse(34, &encoded[..length], true).unwrap();
        let mut actions = Actions::default();
        assert!(
            peer.rekey_round(2, response, &mut Bodies::new(), &mut actions)
                .is_err()
        );
        assert_eq!(peer.private.as_ref().unwrap().expose(), before);
        assert!(peer.pending.secrets.as_slice().is_empty());
        assert!(actions.0.is_empty());
    }
    #[test]
    fn failed_ike_rekey_discards_derived_successor() {
        let mut peer = fixture(true);
        peer.pending.ike = true;
        peer.pending.local = Bytes::from_slice(&3u64.to_be_bytes()).unwrap();
        peer.pending.remote = Bytes::from_slice(&4u64.to_be_bytes()).unwrap();
        peer.pending.ni = peer.sa.ni;
        peer.pending.nr = peer.sa.nr;
        peer.pending
            .secrets
            .push_with(|slot| slot.set_inline(&[8; 32]))
            .unwrap();
        let old_d = Secret::new(peer.sa.keys().unwrap().d.expose());

        // Force the retirement packet to fail after deriving the next keys.
        peer.sa.iv = u64::MAX;
        assert!(peer.complete(&mut Actions::default()).is_err());
        assert!(peer.successor.is_none());
        assert!(peer.pending.secrets.as_slice().is_empty());
        assert_eq!(peer.sa.keys().unwrap().d.expose(), old_d.expose());
    }

    #[test]
    fn auth_keys_retire_and_stay_empty_across_ike_rekey() {
        for prf in [Prf::Sha384, Prf::Sha512] {
            let mut peer = fixture(true);
            peer.c.prf = prf;
            let mut initial = Keys::default();
            peer.sa
                .schedule(&peer.c)
                .initial_into(&Secret::new(&[7; 48]), &mut initial)
                .unwrap();
            initial
                .copy_to(peer.sa.keys.insert(Keys::default()))
                .unwrap();
            let keys = peer.sa.keys().unwrap();
            assert!(!keys.pi.expose().is_empty() && !keys.pr.expose().is_empty());
            let old_d = Secret::new(keys.d.expose());
            peer.stage = Stage::Auth;
            peer.finish_auth().unwrap();
            let keys = peer.sa.keys().unwrap();
            assert!(keys.pi.inline_is_wiped() && keys.pr.inline_is_wiped());
            assert_eq!(keys.d.expose(), old_d.expose());

            peer.pending.ike = true;
            peer.pending.local = Bytes::from_slice(&3u64.to_be_bytes()).unwrap();
            peer.pending.remote = Bytes::from_slice(&4u64.to_be_bytes()).unwrap();
            peer.pending.ni = peer.sa.ni;
            peer.pending.nr = peer.sa.nr;
            peer.pending
                .secrets
                .push_with(|slot| slot.set_inline(&[8; 32]))
                .unwrap();
            let mut out = Actions::default();
            peer.complete(&mut out).unwrap();
            let next = peer.successor.as_ref().unwrap();
            assert!(next.keys.pi.inline_is_wiped() && next.keys.pr.inline_is_wiped());

            let schedule = Schedule {
                spi_i: 3,
                spi_r: 4,
                ..peer.sa.schedule(&peer.c)
            };
            let mut inputs = KexInputs::new(1).unwrap();
            inputs.slot(0).unwrap().set_inline(&[8; 32]).unwrap();
            let expected = schedule.rekey(prf, &old_d, inputs).unwrap();
            assert!(!expected.pi.expose().is_empty() && !expected.pr.expose().is_empty());
            peer.finish_ike(Payloads::parse(0, &[], true).unwrap(), &mut out)
                .unwrap();
            let keys = peer.sa.keys().unwrap();
            assert!(keys.pi.inline_is_wiped() && keys.pr.inline_is_wiped());
            assert_eq!(keys.d.expose(), expected.d.expose());
            assert_eq!(keys.ei.expose(), expected.ei.expose());
            assert_eq!(keys.er.expose(), expected.er.expose());
        }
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
            b.tcp = true;
            if x == 36 {
                a.c.groups = vec![Group::Kem768]
            }
            a.stage = stage;
            a.private = Some(Secret::random(64).unwrap());
            a.pending
                .secrets
                .push_with(|slot| {
                    *slot = Secret::new(&[7; 32]);
                    Ok(())
                })
                .unwrap();
            let mut response = Actions::default();
            let mut bodies = Bodies::new();
            bodies.ke(Group::Kem768, &[1; 1184]).unwrap();
            b.seal(x, &bodies, &mut response).unwrap();
            let out = a.handle(packet(b.flight.view().get(0).unwrap())).unwrap();
            assert!(a.private.is_none() && a.pending.secrets.as_slice().is_empty());
            assert!(matches!(out[0], Action::Audit(Audit::InvalidKem)));
            assert!(!out.iter().any(|v| matches!(v, Action::InstallChildSa(_))));
            if x == 43 {
                assert!(a.sa.keys.is_none());
                assert_eq!(a.stage, Stage::Closed);
                continue;
            }
            b.next().unwrap();
            assert_eq!(a.flight.view().get(0).unwrap()[18], 37);
            b.handle(packet(a.flight.view().get(0).unwrap())).unwrap();
            a.handle(packet(b.flight.view().get(0).unwrap())).unwrap();
            assert!(a.sa.keys.is_none() && b.sa.keys.is_none())
        }
    }
    #[test]
    fn authenticated_child_error_ignores_protocol_when_spi_is_absent() {
        let mut peer = fixture(true);
        peer.stage = Stage::Auth;
        let mut out = Actions::default();
        let body = [0, 0, 0, 8, 3, 0, 0, 14];
        let payloads = Payloads::parse(41, &body, true).unwrap();
        peer.auth_child(payloads, &mut out).unwrap();
        assert!(peer.established());
        assert!(matches!(
            out.0.as_slice(),
            [Queued::Control(Action::Audit(Audit::ChildRejected(14)))]
        ));
    }

    fn packet(bytes: &[u8]) -> Event<'_> {
        Event::Packet {
            bytes,
            source: "127.0.0.1:500".parse().unwrap(),
            half_open: 0,
        }
    }
}
