use serde::Deserialize;
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};
use usg_ipe::crypto::Group;

#[cfg(any(target_os = "linux", test))]
#[path = "credentials.rs"]
mod credentials;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod linux;

pub const MAX_BYTES: u64 = 256 * 1024;
type Check<T> = Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u16,
    limits: Limits,
    peers: Vec<Peer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    peers: u16,
    tunnels_per_peer: u16,
    child_slots: u16,
    half_open: u16,
    tcp_connections: u16,
    queue_per_peer: u16,
    buffer_bytes: u64,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Profile {
    #[default]
    Pure,
    Hybrid,
    Both,
}

impl Profile {
    fn suites(&self) -> &'static [&'static [Group]] {
        match self {
            Self::Pure => &[&[Group::Kem1024]],
            Self::Hybrid => &[&[Group::P384, Group::Kem1024]],
            Self::Both => &[&[Group::Kem1024], &[Group::P384, Group::Kem1024]],
        }
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Tcp,
    Udp,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Initiator,
    Responder,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    id: String,
    role: Role,
    local: SocketAddr,
    remote: SocketAddr,
    local_id: String,
    peer_id: String,
    signing_ref: String,
    pin_ref: String,
    transport: Transport,
    #[serde(default = "default_budget")]
    udp_budget: u16,
    #[serde(default)]
    profile: Profile,
    #[serde(default)]
    ike_rekey_secs: Option<u32>,
    tunnels: Vec<Tunnel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tunnel {
    id: String,
    interface: String,
    local: String,
    remote: String,
    mtu: u16,
    #[serde(default)]
    protocol: u8,
    local_port: Option<u16>,
    remote_port: Option<u16>,
    soft_secs: u32,
    hard_secs: u32,
    soft_bytes: u64,
    hard_bytes: u64,
}

pub struct Validated {
    config: Config,
    pub both: usize,
    pub tunnels: usize,
    pub pure: usize,
}

fn default_budget() -> u16 {
    2048
}

fn label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

impl Limits {
    // Additional space for the boxed peer, transcript, fragment/retry caches,
    // configuration and metadata (including about 320 KiB of TCP candidate
    // framing and fragment buffers in the 2 MiB allowance), plus a selector-rich SAD per generation.
    fn entry_budget(&self) -> u64 {
        (6 + u64::from(self.queue_per_peer)) * 65536
            + (2 << 20)
            + 2 * u64::from(self.tunnels_per_peer) * 32768
    }

    fn validate(&self, peers: usize) -> Check<()> {
        if !(1..=128).contains(&self.peers)
            || peers == 0
            || peers > usize::from(self.peers)
            || !(1..=32).contains(&self.tunnels_per_peer)
            || !(1..=128).contains(&self.half_open)
            || self.tcp_connections > self.peers + self.half_open
            || usize::from(self.half_open) < peers
            || !(1..=256).contains(&self.queue_per_peer)
        {
            return Err("invalid peer or queue limits");
        }
        // Reserve one replacement per tunnel, including under simultaneous rekey.
        let generations = self
            .peers
            .checked_mul(self.tunnels_per_peer)
            .and_then(|n| n.checked_mul(2))
            .ok_or("invalid limits.child_slots")?;
        if !(generations..=8192).contains(&self.child_slots) {
            return Err("invalid limits.child_slots for two generations");
        }
        // One authenticated and one provisional slot per configured peer.
        // Remaining capacity is unassigned. Reserve two control entries
        // per slot separately from normal work (rekey and teardown).
        let slots = u64::from(self.peers) + u64::from(self.half_open);
        let required = slots
            .checked_mul(6 + u64::from(self.queue_per_peer))
            .and_then(|n| n.checked_mul(65536))
            .ok_or("buffer budget overflow")?;
        if !(required..=1 << 30).contains(&self.buffer_bytes) {
            return Err("invalid limits.buffer_bytes");
        }
        if self.entry_budget() * u64::from(self.peers) > 1 << 30 {
            return Err("registry reservation exceeds 1 GiB");
        }
        Ok(())
    }
}

impl Peer {
    fn add_policies<'a>(&'a self, policies: &mut Vec<Policy<'a>>) -> Check<()> {
        let mut tunnels = BTreeSet::new();
        let mut pairs = BTreeSet::new();
        for tunnel in &self.tunnels {
            let policy = tunnel.policy()?;
            if !pairs.insert((
                policy.local.network,
                policy.local.length,
                policy.remote.network,
                policy.remote.length,
                tunnel.protocol,
                tunnel.local_port,
                tunnel.remote_port,
            )) {
                return Err("duplicate tunnel selectors");
            }
            if !tunnels.insert(&tunnel.id) {
                return Err("duplicate tunnel id within peer");
            }
            if policies
                .iter()
                .any(|p| p.interface == policy.interface && p.mtu != policy.mtu)
            {
                return Err("conflicting interface MTU");
            }
            if policies.iter().any(|p| {
                p.interface == policy.interface
                    && (p.protocol == 0 || policy.protocol == 0 || p.protocol == policy.protocol)
                    && !matches!((p.local_port,policy.local_port),(Some(a),Some(b)) if a!=b)
                    && !matches!((p.remote_port,policy.remote_port),(Some(a),Some(b)) if a!=b)
                    && p.local.overlaps(&policy.local)
                    && p.remote.overlaps(&policy.remote)
            }) {
                return Err("ambiguous tunnel selectors");
            }
            policies.push(policy);
        }
        Ok(())
    }

    fn validate(&self, limits: &Limits) -> Check<()> {
        if self.ike_rekey_secs.is_some_and(|secs| {
            !(2..=86400).contains(&secs) || !matches!(self.role, Role::Initiator)
        }) {
            return Err("invalid initiator IKE rekey interval");
        }
        if ![
            &self.id,
            &self.local_id,
            &self.peer_id,
            &self.signing_ref,
            &self.pin_ref,
        ]
        .iter()
        .all(|s| label(s))
            || self.local_id == self.peer_id
            || self.signing_ref == self.pin_ref
        {
            return Err("invalid peer identity or credential reference");
        }
        if self.local == self.remote
            || self.local.is_ipv4() != self.remote.is_ipv4()
            || [self.local, self.remote].iter().any(|addr| {
                addr.port() == 0
                    || addr.ip().is_unspecified()
                    || addr.ip().is_multicast()
                    || addr.ip().to_canonical() != addr.ip()
                    || matches!(addr.ip(), IpAddr::V4(ip) if ip.is_broadcast())
            })
        {
            return Err("invalid peer endpoint");
        }
        let listener = match self.role {
            Role::Initiator => self.remote,
            Role::Responder => self.local,
        };
        if listener.port()
            != match self.transport {
                Transport::Udp => 500,
                Transport::Tcp => 4500,
            }
        {
            return Err("invalid transport listener port");
        }
        if self.tunnels.is_empty() || self.tunnels.len() > usize::from(limits.tunnels_per_peer) {
            return Err("invalid peer tunnel count");
        }
        Ok(())
    }
}

struct Prefix {
    network: IpAddr,
    length: u8,
}

impl Prefix {
    fn parse(value: &str) -> Check<Self> {
        let error = "invalid tunnel CIDR";
        let (addr, bits) = value.split_once('/').ok_or(error)?;
        let network: IpAddr = addr.parse().map_err(|_| error)?;
        let length: u8 = bits.parse().map_err(|_| error)?;
        let aligned = match network {
            IpAddr::V4(ip) => {
                length <= 32 && ip.to_bits().trailing_zeros() >= 32 - u32::from(length)
            }
            IpAddr::V6(ip) => {
                length <= 128 && ip.to_bits().trailing_zeros() >= 128 - u32::from(length)
            }
        };
        if network.to_canonical() != network || !aligned {
            return Err(error);
        }
        Ok(Self { network, length })
    }
    fn overlaps(&self, other: &Self) -> bool {
        let length = self.length.min(other.length);
        let common = match (self.network, other.network) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        common >= u32::from(length)
    }
}

struct Policy<'a> {
    protocol: u8,
    local_port: Option<u16>,
    remote_port: Option<u16>,
    mtu: u16,
    interface: &'a str,
    local: Prefix,
    remote: Prefix,
}

impl Tunnel {
    fn policy(&self) -> Check<Policy<'_>> {
        if !label(&self.id) || !label(&self.interface) || self.interface.len() > 15 {
            return Err("invalid tunnel id or interface");
        }
        if self.soft_secs == 0
            || self.soft_secs >= self.hard_secs
            || self.soft_bytes == 0
            || self.soft_bytes >= self.hard_bytes
        {
            return Err("invalid tunnel lifetime");
        }
        if (self.local_port.is_some() || self.remote_port.is_some())
            && !matches!(self.protocol, 6 | 17 | 132)
        {
            return Err("ports require TCP, UDP or SCTP");
        }
        let local = Prefix::parse(&self.local)?;
        let remote = Prefix::parse(&self.remote)?;
        if local.network.is_ipv4() != remote.network.is_ipv4() || !(1280..=9000).contains(&self.mtu)
        {
            return Err("invalid tunnel family or MTU");
        }
        Ok(Policy {
            protocol: self.protocol,
            local_port: self.local_port,
            remote_port: self.remote_port,
            interface: &self.interface,
            local,
            remote,
            mtu: self.mtu,
        })
    }
}

fn choose_transports(cfg: &mut Config) -> Check<()> {
    for peer in &mut cfg.peers {
        if !(576..=65507).contains(&peer.udp_budget) {
            return Err("invalid UDP budget");
        }
        // Conservative upper bounds include NAT fingerprints and COOKIE.
        let init = if matches!(peer.profile, Profile::Hybrid) {
            576
        } else {
            1920
        };
        // ESP header + explicit IV + tag + two trailer octets + up to three padding octets.
        if peer.transport == Transport::Udp
            && (peer.udp_budget < init
                || peer
                    .tunnels
                    .iter()
                    .any(|t| u32::from(t.mtu) + 37 > u32::from(peer.udp_budget)))
        {
            peer.transport = Transport::Tcp;
            peer.local.set_port(4500);
            peer.remote.set_port(4500);
        }
    }
    Ok(())
}

pub fn validate(text: &str) -> Check<Validated> {
    if text.len() as u64 > MAX_BYTES {
        return Err("configuration exceeds size limit");
    }
    let mut cfg: Config = toml::from_str(text).map_err(|_| "invalid TOML or schema")?;
    if cfg.version != 1 {
        return Err("unsupported configuration version");
    }
    cfg.limits.validate(cfg.peers.len())?;
    let mut signing = std::collections::BTreeMap::new();
    let mut pins = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut sockets = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let mut policies: Vec<Policy> = Vec::new();
    let mut pure = 0;
    let mut tcp = 0;
    choose_transports(&mut cfg)?;
    for peer in &cfg.peers {
        peer.validate(&cfg.limits)?;
        if !sockets.insert((peer.transport == Transport::Tcp, peer.local, peer.remote)) {
            return Err("duplicate connected peer endpoints");
        }
        if !ids.insert(&peer.id) || !identities.insert(&peer.peer_id) {
            return Err("duplicate peer id or identity");
        }
        if signing
            .insert(&peer.local_id, &peer.signing_ref)
            .is_some_and(|old| old != &peer.signing_ref)
            || !pins.insert(&peer.pin_ref)
        {
            return Err("inconsistent signing_ref or duplicate pin_ref");
        }
        pure += usize::from(peer.profile.suites() == [&[Group::Kem1024][..]]);
        tcp += u16::from(peer.transport == Transport::Tcp);
        peer.add_policies(&mut policies)?;
    }
    if tcp > cfg.limits.tcp_connections {
        return Err("insufficient limits.tcp_connections");
    }
    if signing.values().any(|handle| pins.contains(handle))
        || signing.keys().any(|id| identities.contains(id))
    {
        return Err("conflicting local and peer identities or credential roles");
    }
    Ok(Validated {
        both: cfg
            .peers
            .iter()
            .filter(|p| matches!(p.profile, Profile::Both))
            .count(),
        tunnels: policies.len(),
        config: cfg,
        pure,
    })
}

impl Validated {
    pub fn peers(&self) -> usize {
        self.config.peers.len()
    }

    pub fn outer(self, forwarding: bool) -> Check<()> {
        #[cfg(target_os = "linux")]
        {
            linux::outer(&self.config, forwarding)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = forwarding;
            Err("network service requires Linux")
        }
    }

    pub fn run(self) -> Check<()> {
        #[cfg(target_os = "linux")]
        {
            linux::preflight(&self.config)?;
            Err("startup checks passed but session loop unavailable")
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("run requires Linux")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_order() {
        assert_eq!(
            Profile::Both.suites(),
            &[&[Group::Kem1024][..], &[Group::P384, Group::Kem1024]]
        );
        assert_eq!(
            Profile::Hybrid.suites(),
            &[&[Group::P384, Group::Kem1024][..]]
        );
    }
}

#[cfg(any(target_os = "linux", test))]
#[path = "session.rs"]
pub mod session;

#[cfg(test)]
mod network_policy_tests {
    use super::*;
    const SAMPLE: &str = include_str!("../config/example.toml");
    #[test]
    fn domains_and_pre_init_transport() {
        let mut c = validate(SAMPLE).unwrap().config;
        let t = &mut c.peers[0].tunnels[1];
        t.interface = "tun9".into();
        t.local = "10.0.0.0/24".into();
        t.remote = "10.1.0.0/24".into();
        assert!(c.peers[0].add_policies(&mut vec![]).is_err());
        let mut c = validate(SAMPLE).unwrap().config;
        c.peers[1].tunnels[0].remote = "10.1.0.0/24".into();
        c.peers[1].tunnels[0].interface = "tun2".into();
        let mut policies = vec![];
        for p in &c.peers {
            p.add_policies(&mut policies).unwrap()
        }
        let udp = SAMPLE
            .replace(":4500", ":500")
            .replace("\"tcp\"", "\"udp\"\nudp_budget = 1200");
        let v = validate(&udp).unwrap();
        assert!(
            v.config
                .peers
                .iter()
                .all(|p| p.transport == Transport::Tcp && p.remote.port() == 4500)
        );
        assert!(
            validate(&udp.replace("1200\n", "1920\n"))
                .unwrap()
                .config
                .peers
                .iter()
                .all(|p| p.transport == Transport::Udp)
        );
    }
}
