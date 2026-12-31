//! Two-node lab host for the project's own Implicit IV IKEv2 and ESP stack.
//! Run each role in a separate Linux container or VM with ephemeral credentials.
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::{
    collections::VecDeque,
    env, fmt, fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Child, Stdio},
    thread,
    time::{Duration, Instant},
};
use usg_ipe::{
    crypto::{Cipher, Group, Prf, Provider, RustCrypto, Scheme, Secret},
    esp_dataplane::{Limits, Plane},
    ike_fsm::{
        Action, Command, Config, EspIv, EspTransport, Event, IkeTransport, Peer, SeparateStart,
    },
    transport::{Frame, Stream as IkeStream, TCP_PREFIX, udp4500},
    wire::{Selector, encode_selectors},
};
use zeroize::Zeroizing;

#[derive(Debug)]
struct LabError(String);
impl fmt::Display for LabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for LabError {}
impl From<&str> for LabError {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}
impl From<String> for LabError {
    fn from(value: String) -> Self {
        Self(value)
    }
}
impl From<io::Error> for LabError {
    fn from(value: io::Error) -> Self {
        Self(value.to_string())
    }
}
impl From<std::net::AddrParseError> for LabError {
    fn from(value: std::net::AddrParseError) -> Self {
        Self(value.to_string())
    }
}
impl From<usg_ipe::crypto::Error> for LabError {
    fn from(_: usg_ipe::crypto::Error) -> Self {
        Self("cryptographic or state operation failed".to_string())
    }
}
impl From<usg_ipe::wire::NotifyError> for LabError {
    fn from(_: usg_ipe::wire::NotifyError) -> Self {
        Self("selector encoding failed".to_string())
    }
}
impl From<getrandom::Error> for LabError {
    fn from(_: getrandom::Error) -> Self {
        Self("entropy acquisition failed".to_string())
    }
}
type LabResult<T> = Result<T, LabError>;
const LIMITS: Limits = Limits {
    soft_bytes: 1 << 36,
    hard_bytes: 1 << 37,
    soft_secs: 300,
    hard_secs: 600,
};
const DEADLINE: Duration = Duration::from_secs(90);
const PROBE_LEN: usize = 60;
const DIRECT_HEAD_START: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EspIngress {
    Tcp,
    Udp(SocketAddr),
    DirectIp,
}

impl EspIngress {
    fn transport(self) -> EspTransport {
        match self {
            Self::Tcp => EspTransport::Tcp,
            Self::Udp(_) => EspTransport::Udp4500,
            Self::DirectIp => EspTransport::DirectIp,
        }
    }
}

#[cfg(target_os = "linux")]
struct RawEsp {
    file: fs::File,
    local: Ipv4Addr,
    remote: Ipv4Addr,
}

#[cfg(target_os = "linux")]
fn raw_esp_payload(
    packet: &[u8],
    local: Ipv4Addr,
    remote: Ipv4Addr,
) -> Option<std::ops::Range<usize>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 15) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let fragments = u16::from_be_bytes([packet[6], packet[7]]);
    if header_len < 20
        || header_len > packet.len()
        || total_len != packet.len()
        || total_len < header_len
        || fragments & 0x3fff != 0
        || packet[9] != 50
        || packet[12..16] != remote.octets()
        || packet[16..20] != local.octets()
    {
        return None;
    }
    Some(header_len..total_len)
}

#[cfg(target_os = "linux")]
impl RawEsp {
    fn new(local: IpAddr, remote: IpAddr) -> LabResult<Self> {
        let (IpAddr::V4(local), IpAddr::V4(remote)) = (local, remote) else {
            return Err("raw ESP lab requires IPv4".into());
        };
        // SAFETY: socket returns an owned descriptor or an error; no caller buffer is passed.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ESP,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: fd is a fresh successful socket result and ownership moves once.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = |ip: Ipv4Addr| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };
        let local_address = address(local);
        let remote_address = address(remote);
        let size = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: both sockaddr values are initialized, fixed-size local structures.
        let bound = unsafe { libc::bind(fd.as_raw_fd(), (&raw const local_address).cast(), size) };
        if bound < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: remote_address is an initialized, fixed-size local structure.
        let connected =
            unsafe { libc::connect(fd.as_raw_fd(), (&raw const remote_address).cast(), size) };
        if connected < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            file: fs::File::from(fd),
            local,
            remote,
        })
    }

    fn send(&mut self, packet: &[u8]) -> LabResult<()> {
        if self.file.write(packet)? != packet.len() {
            return Err("short raw ESP send".into());
        }
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> LabResult<Option<(usize, usize)>> {
        let len = match self.file.read(buffer) {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(
            raw_esp_payload(&buffer[..len], self.local, self.remote)
                .map_or((0, 0), |range| (range.start, range.end)),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
struct RawEsp;

#[cfg(not(target_os = "linux"))]
impl RawEsp {
    fn new(_: IpAddr, _: IpAddr) -> LabResult<Self> {
        Err("raw ESP lab requires Linux".into())
    }
    fn send(&mut self, _: &[u8]) -> LabResult<()> {
        Err("raw ESP lab requires Linux".into())
    }
    fn receive(&mut self, _: &mut [u8]) -> LabResult<Option<(usize, usize)>> {
        Err("raw ESP lab requires Linux".into())
    }
}

fn selector(last: u8) -> LabResult<Vec<u8>> {
    let ip = [10, 80, 0, last];
    Ok(encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: u16::MAX,
        start: &ip,
        end: &ip,
    }])?)
}

fn keygen(dir: &Path) -> LabResult<()> {
    let mut seed = Secret::empty();
    let public = RustCrypto.signing_key_into(Scheme::Ml87, &mut seed)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("local.seed"))?;
    file.write_all(seed.expose())?;
    fs::write(dir.join("local.pub"), public)?;
    println!("generated ephemeral ML-DSA-87 credential");
    Ok(())
}

fn ipv4(src: u8, dst: u8, marker: u8) -> [u8; 31] {
    let mut bytes = [
        0x45, 0, 0, 31, 0, 1, 0, 0, 64, 17, 0, 0, 10, 80, 0, src, 10, 80, 0, dst, 4, 0, 0, 53, 0,
        11, 0, 0, 1, 2, marker,
    ];
    let sum: u32 = bytes[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair) as u32)
        .sum();
    bytes[10..12].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());
    bytes
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Initiator,
    Responder,
}

struct LabMode {
    routed: bool,
    separate: bool,
    tcp_first: bool,
    standalone: bool,
    fallback_test: bool,
    raw_esp: bool,
    block_direct: bool,
    race_test: bool,
    nat_test: bool,
    nat_expiry: bool,
    nat_multi: bool,
}

struct Node {
    role: Role,
    peer: Peer,
    plane: Plane,
    ike: UdpSocket,
    floating: UdpSocket,
    raw_esp: Option<RawEsp>,
    tcp_listener: Option<TcpListener>,
    tcp: Option<TcpStream>,
    tcp_decoder: Option<IkeStream>,
    ike_tcp: bool,
    separate: bool,
    tcp_first: bool,
    init_transport: IkeTransport,
    init_seen: bool,
    fallback_test: bool,
    block_direct: bool,
    race_test: bool,
    nat_test: bool,
    nat_expiry: bool,
    nat_multi: bool,
    old_floating: Option<UdpSocket>,
    old_child_packet: Option<Zeroizing<Vec<u8>>>,
    child_spis: [Option<u32>; 2],
    child_deletes: usize,
    keepalives: usize,
    restart_combined: bool,
    probe_due: Option<Instant>,
    direct_probe_due: Option<Instant>,
    esp_probe_committed: bool,
    first_probe_path: Option<EspTransport>,
    pending_direct_echo: Option<(Instant, Vec<u8>)>,
    late_direct_seen: bool,
    remote_ike: SocketAddr,
    remote_floating: SocketAddr,
    floated: bool,
    exchange_timer: Option<(u64, Instant)>,
    fragment_timer: Option<(u64, Instant)>,
    keepalive_due: Instant,
    start: Instant,
    installs: usize,
    closed: bool,
    echo: Option<u8>,
    bad_tags: usize,
    replays: usize,
    good_packets: usize,
    tun: Option<UdpSocket>,
    ping: Option<Child>,
    tun_to_esp: usize,
    esp_to_tun: usize,
}

impl Node {
    fn new(
        role: Role,
        local: IpAddr,
        remote: IpAddr,
        dir: &Path,
        mode: LabMode,
    ) -> LabResult<Self> {
        let LabMode {
            routed,
            separate,
            tcp_first,
            standalone,
            fallback_test,
            raw_esp,
            block_direct,
            race_test,
            nat_test,
            nat_expiry,
            nat_multi,
        } = mode;
        #[cfg(target_os = "linux")]
        println!("netns={}", fs::read_link("/proc/self/ns/net")?.display());
        let local_ike = SocketAddr::new(local, 500);
        let remote_ike = SocketAddr::new(remote, 500);
        let local_floating = SocketAddr::new(local, 4500);
        let remote_floating = SocketAddr::new(remote, 4500);
        let ike = UdpSocket::bind(local_ike)?;
        let floating = UdpSocket::bind(local_floating)?;
        let raw_esp = if raw_esp {
            Some(RawEsp::new(local, remote)?)
        } else {
            None
        };
        let tcp_listener = if (separate || tcp_first) && role == Role::Responder {
            let listener = TcpListener::bind(local_floating)?;
            listener.set_nonblocking(true)?;
            Some(listener)
        } else {
            None
        };
        let tun = if routed {
            let socket = UdpSocket::bind("127.0.0.1:46000")?;
            socket.set_nonblocking(true)?;
            Some(socket)
        } else {
            None
        };
        ike.set_nonblocking(true)?;
        floating.set_nonblocking(true)?;

        let mut config = Box::new(Config {
            provider: Box::new(RustCrypto),
            cipher: Cipher::Aes256Gcm,
            prf: Prf::Sha384,
            groups: if standalone {
                vec![Group::Kem1024]
            } else {
                vec![Group::P384, Group::Kem1024]
            },
            scheme: Scheme::Ml87,
            signing: Secret::empty(),
            peer_key: fs::read(dir.join("peer.pub"))?,
            local_id: if role == Role::Initiator {
                b"ipe".to_vec()
            } else {
                b"peer".to_vec()
            },
            peer_id: if role == Role::Initiator {
                b"peer".to_vec()
            } else {
                b"ipe".to_vec()
            },
            tsi: selector(1)?,
            tsr: selector(2)?,
            ppk: None,
            cookie_key: Secret::empty(),
            half_open_limit: 16,
        });
        let seed = Zeroizing::new(fs::read(dir.join("local.seed"))?);
        if seed.len() != 32 || config.peer_key.len() != 2592 {
            return Err("unexpected credential length".into());
        }
        config
            .signing
            .inline_output(seed.len())?
            .copy_from_slice(&seed);
        getrandom::fill(config.cookie_key.inline_output(32)?)?;
        let mut peer = Peer::new(config, role == Role::Initiator)?;
        if separate {
            peer.separate_transports(if role == Role::Initiator && tcp_first {
                SeparateStart::TcpFirst
            } else {
                SeparateStart::UdpDiscovery
            })?;
            if !tcp_first {
                peer.endpoints(local_floating, remote_floating);
            }
        } else {
            peer.endpoints(local_ike, remote_ike);
        }
        peer.datagram_limit(1200)?;
        Ok(Self {
            role,
            peer,
            plane: Plane::new(RustCrypto),
            ike,
            floating,
            raw_esp,
            tcp_listener,
            tcp: None,
            tcp_decoder: None,
            ike_tcp: false,
            separate,
            tcp_first,
            init_transport: if tcp_first {
                IkeTransport::Tcp
            } else {
                IkeTransport::Udp
            },
            init_seen: false,
            fallback_test,
            block_direct,
            race_test,
            nat_test,
            nat_expiry,
            nat_multi,
            old_floating: None,
            old_child_packet: None,
            child_spis: [None; 2],
            child_deletes: 0,
            keepalives: 0,
            restart_combined: false,
            probe_due: None,
            direct_probe_due: None,
            esp_probe_committed: false,
            first_probe_path: None,
            pending_direct_echo: None,
            late_direct_seen: false,
            remote_ike,
            remote_floating,
            floated: separate && !tcp_first,
            exchange_timer: None,
            fragment_timer: None,
            keepalive_due: Instant::now() + Duration::from_secs(20),
            start: Instant::now(),
            installs: 0,
            closed: false,
            echo: None,
            bad_tags: 0,
            replays: 0,
            good_packets: 0,
            tun,
            ping: None,
            tun_to_esp: 0,
            esp_to_tun: 0,
        })
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    fn event(&mut self, event: Event<'_>) -> LabResult<()> {
        let actions = self.peer.handle(event)?;
        self.actions(actions)
    }

    fn connect_tcp(&mut self) -> LabResult<()> {
        let mut connected = None;
        for _ in 0..10 {
            match TcpStream::connect_timeout(&self.remote_floating, Duration::from_secs(1)) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut
                    ) =>
                {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(error) => return Err(error.into()),
            }
        }
        let mut stream = connected.ok_or("TCP connection unavailable")?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let local = stream.local_addr()?;
        let remote = stream.peer_addr()?;
        stream.write_all(TCP_PREFIX)?;
        stream.set_nonblocking(true)?;
        self.peer.endpoints(local, remote);
        if !self.separate {
            self.peer.use_tcp();
        }
        self.tcp_decoder = Some(IkeStream::new(true));
        self.tcp = Some(stream);
        self.ike_tcp = true;
        println!("ike_tcp_connected");
        Ok(())
    }

    fn send_esp(&mut self, packet: &[u8]) -> LabResult<()> {
        self.send_esp_on(packet, self.peer.preferred_esp_transport())?;
        Ok(())
    }

    fn send_esp_on(&mut self, packet: &[u8], transport: EspTransport) -> LabResult<()> {
        match transport {
            EspTransport::Tcp => {
                println!("esp_transport=tcp");
                let stream = self.tcp.as_mut().ok_or("missing TCP connection")?;
                stream.set_nonblocking(false)?;
                let result = stream.write_all(&Frame::Esp(packet).tcp()?);
                stream.set_nonblocking(true)?;
                result?;
            }
            EspTransport::DirectIp if self.raw_esp.is_some() => {
                println!("esp_transport=direct");
                if self.block_direct {
                    println!("esp_direct_probe_blocked");
                } else {
                    self.raw_esp
                        .as_mut()
                        .ok_or("missing raw ESP socket")?
                        .send(packet)?;
                }
            }
            EspTransport::DirectIp if self.separate => {
                return Err("direct ESP path unavailable".into());
            }
            EspTransport::DirectIp | EspTransport::Udp4500 => {
                if self.separate {
                    println!("esp_transport=udp");
                }
                if self.fallback_test {
                    println!("esp_udp_probe_blocked");
                } else {
                    self.floating.send_to(packet, self.remote_floating)?;
                }
            }
        }
        Ok(())
    }

    fn actions(&mut self, actions: Vec<Action>) -> LabResult<()> {
        let mut queue = VecDeque::from(actions);
        while let Some(action) = queue.pop_front() {
            match action {
                Action::SendPackets(packets) => {
                    for packet in packets {
                        let udp_init = self.separate
                            && self.init_transport == IkeTransport::Udp
                            && packet[18] == 34;
                        if self.separate && packet[18] == 34 {
                            println!("init_transport={}", if udp_init { "udp" } else { "tcp" });
                        }
                        if udp_init {
                            self.floating
                                .send_to(&Frame::Ike(&packet).udp(), self.remote_floating)?;
                        } else if self.ike_tcp {
                            let stream = self.tcp.as_mut().ok_or("missing TCP connection")?;
                            stream.set_nonblocking(false)?;
                            let result = stream.write_all(&Frame::Ike(&packet).tcp()?);
                            stream.set_nonblocking(true)?;
                            result?;
                        } else if self.floated {
                            self.floating
                                .send_to(&Frame::Ike(&packet).udp(), self.remote_floating)?;
                        } else {
                            self.ike.send_to(&packet, self.remote_ike)?;
                        }
                    }
                }
                Action::SetTimer { token, ms } => {
                    self.exchange_timer = Some((token, Instant::now() + Duration::from_millis(ms)));
                }
                Action::SetFragmentTimer { token, ms } => {
                    self.fragment_timer = Some((token, Instant::now() + Duration::from_millis(ms)));
                }
                Action::FloatTo4500 => self.floated = true,
                Action::InstallChildSa(child) => {
                    if child.iv != EspIv::Implicit {
                        return Err("Child selected non-implicit IV".into());
                    }
                    let spi = child.inbound;
                    self.plane
                        .apply(Action::InstallChildSa(child), self.now(), LIMITS)?;
                    self.installs += 1;
                    if self.installs <= 2 {
                        self.child_spis[self.installs - 1] = Some(spi);
                    }
                    println!("child_install={} iv=implicit spi={spi}", self.installs);
                    if self.nat_test && self.installs == 1 {
                        let local_nat = self.peer.local_nat_detected();
                        let expected = self.role == Role::Initiator;
                        if local_nat != expected
                            || self.peer.preferred_esp_transport() != EspTransport::Udp4500
                        {
                            return Err("NAT detection or UDP ESP selection failed".into());
                        }
                        println!(
                            "nat_detected local={local_nat} esp=udp ike_peer={:?}",
                            self.tcp.as_ref().map(TcpStream::peer_addr).transpose()?
                        );
                    }
                    queue.extend(self.peer.handle(Event::Installed { spi, success: true })?);
                }
                Action::ActivateChildSa(spi) => {
                    self.plane
                        .apply(Action::ActivateChildSa(spi), self.now(), LIMITS)?;
                    queue.extend(self.peer.handle(Event::Activated { spi, success: true })?);
                }
                Action::DeleteChildSa(spi) => {
                    self.plane
                        .apply(Action::DeleteChildSa(spi), self.now(), LIMITS)?;
                    self.child_deletes += 1;
                    println!("child_delete spi={spi}");
                }
                Action::Audit(audit) => println!("audit {audit:?}"),
                Action::Closed => self.closed = true,
                Action::ConnectTcp if self.separate => self.connect_tcp()?,
                Action::AwaitTcp if self.separate => self.ike_tcp = true,
                Action::ProbeEspUdp if self.separate => {
                    self.send_probe_on(1, EspTransport::Udp4500)?;
                    self.probe_due = Some(Instant::now() + Duration::from_secs(3));
                }
                Action::RestartCombinedTcp if self.separate => {
                    self.restart_combined = true;
                }
                Action::ConnectTcp | Action::AwaitTcp => {
                    return Err("unexpected TCP transport".into());
                }
                Action::ProbeEspUdp | Action::RestartCombinedTcp => {
                    return Err("unexpected ESP transport action".into());
                }
            }
        }
        Ok(())
    }

    fn send_probe(&mut self, marker: u8) -> LabResult<()> {
        self.send_probe_on(marker, self.peer.preferred_esp_transport())
    }

    fn send_probe_on(&mut self, marker: u8, transport: EspTransport) -> LabResult<()> {
        let packet = if self.nat_multi && marker == 2 {
            self.old_child_packet
                .take()
                .ok_or("missing first Child ESP packet")?
        } else {
            Zeroizing::new(self.plane.protect(&ipv4(1, 2, marker), self.now())?)
        };
        if packet.len() != PROBE_LEN {
            return Err("implicit IV ESP packet has unexpected length".into());
        }
        let mut bad = packet.to_vec();
        *bad.last_mut().ok_or("empty ESP packet")? ^= 1;
        if self.separate && transport == EspTransport::Tcp {
            self.floating.send_to(&packet, self.remote_floating)?;
        }
        if self.raw_esp.is_some()
            && !self.block_direct
            && marker == 1
            && transport == EspTransport::Udp4500
        {
            self.send_esp_on(&packet, transport)?;
            println!(
                "esp_request marker={marker} bytes={} iv_octets=0",
                packet.len()
            );
            return Ok(());
        }
        self.send_esp_on(&bad, transport)?;
        self.send_esp_on(&packet, transport)?;
        if self.nat_test && !self.nat_expiry && marker == 2 && transport == EspTransport::Udp4500 {
            self.old_floating
                .as_ref()
                .ok_or("missing pre-remap UDP socket")?
                .send_to(&packet, self.remote_floating)?;
            println!("esp_replay_from_old_mapping marker={marker}");
        } else {
            self.send_esp_on(&packet, transport)?;
        }
        println!(
            "esp_request marker={marker} bytes={} iv_octets=0",
            packet.len()
        );
        Ok(())
    }

    fn inner_is_expected(&self, ip: &[u8], outbound: bool) -> bool {
        let (src, dst, icmp) = match (self.role, outbound) {
            (Role::Initiator, true) | (Role::Responder, false) => (1, 2, 8),
            (Role::Responder, true) | (Role::Initiator, false) => (2, 1, 0),
        };
        let offset = usize::from(ip.first().copied().unwrap_or(0) & 15) * 4;
        ip.len() >= 28
            && ip[0] >> 4 == 4
            && offset >= 20
            && ip.get(offset) == Some(&icmp)
            && ip[9] == 1
            && ip[12..16] == [10, 80, 0, src]
            && ip[16..20] == [10, 80, 0, dst]
    }

    fn receive_tun(&mut self, ip: &[u8], source: SocketAddr) -> LabResult<()> {
        if source != "127.0.0.1:46001".parse::<SocketAddr>()? {
            return Err("unexpected TUN relay source".into());
        }
        let Some(inner) = ip.strip_prefix(&[0, 0, 8, 0]) else {
            return Ok(());
        };
        if !self.inner_is_expected(inner, true) {
            return Ok(());
        }
        let packet = self.plane.protect(inner, self.now())?;
        let expected = 24 + (inner.len() + 2).next_multiple_of(4);
        if packet.len() != expected {
            return Err("routed ESP included an explicit IV".into());
        }
        self.send_esp(&packet)?;
        self.tun_to_esp += 1;
        println!(
            "tun_to_esp={} inner_bytes={} esp_bytes={} iv_octets=0",
            self.tun_to_esp,
            inner.len(),
            packet.len()
        );
        Ok(())
    }

    fn start_ping(&mut self, phase: u8) -> LabResult<()> {
        if self.ping.is_some() {
            return Err("previous routed ping still running".into());
        }
        self.ping = Some(
            std::process::Command::new("ping")
                .args(["-n", "-c", "1", "-W", "4", "-I", "10.80.0.1", "10.80.0.2"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        println!("routed_ping_started phase={phase}");
        Ok(())
    }

    fn phase_done(&mut self, phase: u8) -> LabResult<bool> {
        if let Some(child) = self.ping.as_mut() {
            let Some(status) = child.try_wait()? else {
                return Ok(false);
            };
            self.ping = None;
            if !status.success()
                || self.tun_to_esp < usize::from(phase)
                || self.esp_to_tun < usize::from(phase)
            {
                return Err(format!("routed ping failed in phase {phase}").into());
            }
            println!("routed_ping_pass phase={phase}");
            Ok(true)
        } else {
            Ok(self.echo == Some(phase))
        }
    }

    fn record_verified_esp_path(&mut self, ingress: EspIngress) -> LabResult<()> {
        if self.separate
            && self.role == Role::Responder
            && self.init_transport == IkeTransport::Tcp
            && !self.esp_probe_committed
            && self.peer.preferred_esp_transport() != EspTransport::Tcp
            && ingress.transport() != EspTransport::Tcp
        {
            self.event(Event::EspReachability {
                transport: ingress.transport(),
                reachable: true,
            })?;
            self.esp_probe_committed = true;
        }
        Ok(())
    }

    fn receive_esp(&mut self, packet: &[u8], ingress: EspIngress) -> LabResult<()> {
        if self.esp_probe_committed && ingress.transport() != self.peer.preferred_esp_transport() {
            if self.race_test
                && self.role == Role::Initiator
                && ingress.transport() == EspTransport::DirectIp
                && packet.len() == PROBE_LEN
                && self
                    .plane
                    .unprotect(packet, self.now())
                    .is_ok_and(|plain| plain == ipv4(2, 1, 1))
            {
                self.late_direct_seen = true;
                println!("esp_late_authenticated_echo_discarded");
            }
            println!("esp_late_path_discarded");
            return Ok(());
        }
        if self.tun.is_some() {
            let plaintext = self.plane.unprotect(packet, self.now())?;
            if !self.inner_is_expected(&plaintext, false)
                || packet.len() != 24 + (plaintext.len() + 2).next_multiple_of(4)
            {
                return Err("routed ESP plaintext or IV mode invalid".into());
            }
            self.record_verified_esp_path(ingress)?;
            if self.separate
                && !self.peer.local_nat_detected()
                && let EspIngress::Udp(source) = ingress
            {
                self.remote_floating = source;
            }
            let mut framed = Vec::with_capacity(plaintext.len() + 4);
            framed.extend_from_slice(&[0, 0, 8, 0]);
            framed.extend_from_slice(&plaintext);
            self.tun
                .as_ref()
                .ok_or("missing routed socket")?
                .send_to(&framed, "127.0.0.1:46001")?;
            self.esp_to_tun += 1;
            println!(
                "esp_to_tun={} inner_bytes={} esp_bytes={} iv_octets=0",
                self.esp_to_tun,
                plaintext.len(),
                packet.len()
            );
            return Ok(());
        }
        if packet.len() != PROBE_LEN {
            println!("esp_unexpected_length_discarded");
            return Ok(());
        }
        let plaintext = match self.plane.unprotect(packet, self.now()) {
            Ok(value) => value,
            Err(_) => {
                if self.role == Role::Responder {
                    if self.nat_test {
                        println!(
                            "esp_rejected ingress={ingress:?} saved_esp_peer={}",
                            self.remote_floating
                        );
                    }
                    if self.bad_tags == self.good_packets && self.replays == self.good_packets {
                        self.bad_tags += 1;
                        println!("bad_tag_rejected={}", self.bad_tags);
                    } else if self.bad_tags == self.good_packets
                        && self.replays + 1 == self.good_packets
                    {
                        self.replays += 1;
                        println!("replay_rejected={}", self.replays);
                    } else {
                        return Err("ESP rejection arrived outside expected phase".into());
                    }
                }
                return Ok(());
            }
        };
        if plaintext.len() != 31 || packet.len() != PROBE_LEN {
            return Err("invalid ESP plaintext or IV mode".into());
        }
        let marker = plaintext[30];
        match self.role {
            Role::Initiator if plaintext == ipv4(2, 1, marker) => {
                if self.nat_multi && marker == 2 {
                    let spi =
                        u32::from_be_bytes(packet[..4].try_into().map_err(|_| "invalid ESP SPI")?);
                    if self.installs != 2
                        || self.child_deletes != 0
                        || Some(spi) != self.child_spis[1]
                    {
                        return Err("second Child reply SPI or active count invalid".into());
                    }
                    println!(
                        "multi_child_reply_from_second_spi={spi} first_spi={:?}",
                        self.child_spis[0]
                    );
                }
                if self.separate
                    && !self.peer.local_nat_detected()
                    && let EspIngress::Udp(source) = ingress
                {
                    if self.nat_test {
                        println!(
                            "esp_authenticated_mapping old={} new={source} ike_peer={:?}",
                            self.remote_floating,
                            self.tcp.as_ref().map(TcpStream::peer_addr).transpose()?
                        );
                    }
                    self.remote_floating = source;
                }
                self.echo = Some(marker);
                if self.nat_expiry && marker == 1 {
                    println!("nat_idle_begin");
                }
                if self.separate
                    && self.tcp_first
                    && !self.esp_probe_committed
                    && self.peer.preferred_esp_transport() != EspTransport::Tcp
                {
                    self.event(Event::EspReachability {
                        transport: ingress.transport(),
                        reachable: true,
                    })?;
                    self.esp_probe_committed = true;
                    self.probe_due = None;
                    self.direct_probe_due = None;
                    println!("esp_path_selected={:?}", ingress.transport());
                }
                println!(
                    "esp_echo marker={marker} bytes={} iv_octets=0",
                    packet.len()
                );
            }
            Role::Responder if plaintext == ipv4(1, 2, marker) => {
                if self.nat_multi && marker == 2 {
                    let spi =
                        u32::from_be_bytes(packet[..4].try_into().map_err(|_| "invalid ESP SPI")?);
                    if self.installs != 2
                        || self.child_deletes != 0
                        || Some(spi) != self.child_spis[0]
                    {
                        return Err("first Child probe SPI or active count invalid".into());
                    }
                    println!(
                        "multi_child_authenticated_first_spi={spi} second_spi={:?}",
                        self.child_spis[1]
                    );
                }
                if self.raw_esp.is_some()
                    && marker == 1
                    && self.good_packets == 1
                    && self.first_probe_path != Some(ingress.transport())
                {
                    let response = self.plane.protect(&ipv4(2, 1, marker), self.now())?;
                    self.send_esp_on(&response, ingress.transport())?;
                    println!("esp_race_probe_echo={:?}", ingress.transport());
                    return Ok(());
                }
                if usize::from(marker) != self.good_packets + 1
                    || self.bad_tags != self.good_packets + 1
                    || self.replays != self.good_packets
                {
                    return Err("ESP phase ordering failed".into());
                }
                if self.raw_esp.is_some() && marker == 1 {
                    self.first_probe_path = Some(ingress.transport());
                } else {
                    self.record_verified_esp_path(ingress)?;
                }
                if self.separate
                    && !self.peer.local_nat_detected()
                    && let EspIngress::Udp(source) = ingress
                {
                    if self.nat_test {
                        println!(
                            "esp_authenticated_mapping old={} new={source} ike_peer={:?}",
                            self.remote_floating,
                            self.tcp.as_ref().map(TcpStream::peer_addr).transpose()?
                        );
                    }
                    self.remote_floating = source;
                }
                self.good_packets += 1;
                println!(
                    "esp_received marker={marker} bytes={} iv_octets=0",
                    packet.len()
                );
                let response = self.plane.protect(&ipv4(2, 1, marker), self.now())?;
                if response.len() != PROBE_LEN {
                    return Err("responder used explicit IV".into());
                }
                if self.race_test && marker == 1 && ingress == EspIngress::DirectIp {
                    self.pending_direct_echo =
                        Some((Instant::now() + Duration::from_millis(600), response));
                    println!("esp_direct_echo_delayed");
                } else {
                    self.send_esp_on(&response, ingress.transport())?;
                }
            }
            _ => return Err("unexpected ESP inner packet".into()),
        }
        Ok(())
    }

    fn receive(&mut self) -> LabResult<()> {
        let mut buffer = [0; 65535];
        if let Some(listener) = &self.tcp_listener {
            match listener.accept() {
                Ok((stream, source)) => {
                    if self.tcp.is_some() {
                        return Err("duplicate TCP connection".into());
                    }
                    stream.set_nodelay(true)?;
                    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                    stream.set_nonblocking(true)?;
                    self.peer.endpoints(stream.local_addr()?, source);
                    if !self.separate {
                        self.peer.use_tcp();
                    }
                    self.tcp_decoder = Some(IkeStream::new(false));
                    self.tcp = Some(stream);
                    self.ike_tcp = true;
                    println!("ike_tcp_accepted");
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error.into()),
            }
        }
        for _ in 0..32 {
            let Some(stream) = self.tcp.as_mut() else {
                break;
            };
            let len = match stream.read(&mut buffer) {
                Ok(0) if self.closed => break,
                Ok(0) => return Err("TCP connection closed".into()),
                Ok(len) => len,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            };
            let source = stream.peer_addr()?;
            let mut frames = Vec::new();
            self.tcp_decoder
                .as_mut()
                .ok_or("missing TCP decoder")?
                .feed(&buffer[..len], |frame| frames.push(frame.udp()))?;
            for frame in frames {
                match udp4500(&frame)? {
                    Frame::Ike(bytes) => self.receive_ike(bytes, source, IkeTransport::Tcp)?,
                    Frame::Esp(bytes) => self.receive_esp(bytes, EspIngress::Tcp)?,
                    Frame::Keepalive => (),
                }
            }
        }
        for _ in 0..32 {
            let Some(raw) = self.raw_esp.as_mut() else {
                break;
            };
            let Some((start, end)) = raw.receive(&mut buffer)? else {
                break;
            };
            if start != 0 {
                self.receive_esp(&buffer[start..end], EspIngress::DirectIp)?;
            }
        }
        loop {
            match self.ike.recv_from(&mut buffer) {
                Ok((len, source)) => {
                    if source != self.remote_ike {
                        return Err("unexpected IKE source".into());
                    }
                    if !self.tcp_first {
                        self.receive_ike(&buffer[..len], source, IkeTransport::Udp)?;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        loop {
            match self.floating.recv_from(&mut buffer) {
                Ok((len, source)) => {
                    if source != self.remote_floating && !self.separate {
                        return Err("unexpected floating source".into());
                    }
                    match udp4500(&buffer[..len])? {
                        Frame::Ike(bytes) => {
                            if !self.tcp_first || (self.separate && self.role == Role::Responder) {
                                self.receive_ike(bytes, source, IkeTransport::Udp)?;
                            }
                        }
                        Frame::Esp(_)
                            if self.peer.preferred_esp_transport() == EspTransport::Tcp =>
                        {
                            // RFC 9329 combined-TCP mode forbids UDP ESP.
                            println!("udp_esp_discarded");
                        }
                        Frame::Esp(bytes) => self.receive_esp(bytes, EspIngress::Udp(source))?,
                        Frame::Keepalive => (),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        if self.tun.is_some() {
            loop {
                match self
                    .tun
                    .as_ref()
                    .ok_or("missing routed socket")?
                    .recv_from(&mut buffer)
                {
                    Ok((len, source)) => self.receive_tun(&buffer[..len], source)?,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    fn receive_ike(
        &mut self,
        bytes: &[u8],
        source: SocketAddr,
        transport: IkeTransport,
    ) -> LabResult<()> {
        let first_init = self.separate
            && self.role == Role::Responder
            && !self.init_seen
            && bytes.get(18) == Some(&34);
        if first_init {
            self.init_transport = transport;
            let local = if transport == IkeTransport::Udp {
                self.remote_floating = source;
                self.floating.local_addr()?
            } else {
                self.remote_floating = SocketAddr::new(self.remote_ike.ip(), 4500);
                self.tcp
                    .as_ref()
                    .ok_or("missing TCP connection")?
                    .local_addr()?
            };
            self.peer.endpoints(local, source);
        }
        let result = if self.separate {
            self.event(Event::PacketOn {
                bytes,
                source,
                half_open: 0,
                transport,
            })
        } else {
            self.event(Event::Packet {
                bytes,
                source,
                half_open: 0,
            })
        };
        if result.is_ok() && first_init && self.peer.spis().1 != 0 {
            self.init_seen = true;
        }
        result
    }

    fn timers(&mut self) -> LabResult<()> {
        if let Some((due, _)) = &self.pending_direct_echo
            && Instant::now() >= *due
        {
            let (_, response) = self
                .pending_direct_echo
                .take()
                .ok_or("missing delayed ESP")?;
            self.raw_esp
                .as_mut()
                .ok_or("missing raw ESP socket")?
                .send(&response)?;
            println!("esp_direct_echo_released");
        }
        if self.separate
            && self.installs > 0
            && !self.closed
            && !self.nat_expiry
            && self.peer.preferred_esp_transport() == EspTransport::Udp4500
            && Instant::now() >= self.keepalive_due
        {
            self.floating
                .send_to(&Frame::Keepalive.udp(), self.remote_floating)?;
            self.keepalives += 1;
            if self.nat_test {
                println!(
                    "nat_keepalive count={} local={} remote={}",
                    self.keepalives,
                    self.floating.local_addr()?,
                    self.remote_floating
                );
            }
            self.keepalive_due = Instant::now() + Duration::from_secs(20);
        }
        if let Some((token, due)) = self.exchange_timer
            && Instant::now() >= due
        {
            self.exchange_timer = None;
            self.event(Event::Timer(token))?;
        }
        if let Some((token, due)) = self.fragment_timer
            && Instant::now() >= due
        {
            self.fragment_timer = None;
            self.event(Event::FragmentTimeout(token))?;
        }
        for expiry in self.plane.poll(self.now()) {
            self.event(Event::Lifetime(expiry))?;
        }
        Ok(())
    }

    fn run(&mut self) -> LabResult<bool> {
        let deadline = Instant::now()
            + if self.nat_test {
                Duration::from_secs(120)
            } else {
                DEADLINE
            };
        if self.role == Role::Initiator {
            if self.tcp_first {
                self.connect_tcp()?;
            }
            self.event(Event::Control(Command::Start))?;
        }
        let initial_spis = self.peer.spis();
        let mut old_ike_spis = initial_spis;
        let mut phase = 0;
        while Instant::now() < deadline {
            self.receive()?;
            self.timers()?;
            if self.restart_combined {
                println!("fallback_delete_complete");
                return Ok(true);
            }
            if self.role == Role::Initiator {
                if let Some(due) = self.direct_probe_due
                    && Instant::now() >= due
                    && !self.esp_probe_committed
                {
                    self.direct_probe_due = None;
                    println!("esp_direct_head_start_expired");
                    self.event(Event::EspReachability {
                        transport: EspTransport::DirectIp,
                        reachable: false,
                    })?;
                }
                if let Some(due) = self.probe_due
                    && Instant::now() >= due
                    && !self.esp_probe_committed
                {
                    self.probe_due = None;
                    self.event(Event::EspReachability {
                        transport: EspTransport::Udp4500,
                        reachable: false,
                    })?;
                }
                match phase {
                    0 if self.peer.established() && self.installs == 1 => {
                        if self.tun.is_some() {
                            self.start_ping(1)?;
                        } else if self.separate
                            && self.tcp_first
                            && self.peer.preferred_esp_transport() == EspTransport::DirectIp
                        {
                            if self.raw_esp.is_some() {
                                self.send_probe_on(1, EspTransport::DirectIp)?;
                                self.direct_probe_due = Some(Instant::now() + DIRECT_HEAD_START);
                            } else {
                                self.event(Event::EspReachability {
                                    transport: EspTransport::DirectIp,
                                    reachable: false,
                                })?;
                            }
                        } else {
                            self.send_probe(1)?;
                            if self.separate && self.tcp_first {
                                self.probe_due = Some(Instant::now() + Duration::from_secs(3));
                            }
                        }
                        phase = 1;
                    }
                    1 if self.phase_done(1)?
                        && (!self.race_test || self.late_direct_seen)
                        && (!self.nat_test
                            || self.keepalives >= 1
                            || self.nat_expiry
                                && self.start.elapsed() >= Duration::from_secs(32)) =>
                    {
                        if self.nat_expiry {
                            println!(
                                "nat_idle_expired seconds={}",
                                self.start.elapsed().as_secs()
                            );
                        }
                        if self.nat_multi {
                            self.old_child_packet = Some(Zeroizing::new(
                                self.plane.protect(&ipv4(1, 2, 2), self.now())?,
                            ));
                            println!(
                                "multi_child_cached_first_spi={}",
                                u32::from_be_bytes(
                                    self.old_child_packet
                                        .as_ref()
                                        .ok_or("missing first Child packet")?[..4]
                                        .try_into()
                                        .map_err(|_| "invalid first Child SPI")?
                                )
                            );
                            self.event(Event::Control(Command::CreateChild))?;
                        } else {
                            self.event(Event::Control(Command::RekeyChild))?;
                        }
                        phase = 2;
                    }
                    2 if self.installs == 2 => {
                        if self.nat_test && !self.nat_expiry {
                            let replacement = UdpSocket::bind(SocketAddr::new(
                                self.floating.local_addr()?.ip(),
                                4501,
                            ))?;
                            replacement.set_nonblocking(true)?;
                            self.old_floating =
                                Some(std::mem::replace(&mut self.floating, replacement));
                            println!("nat_udp_rebound local={}", self.floating.local_addr()?);
                        }
                        if self.tun.is_some() {
                            self.start_ping(2)?;
                        } else {
                            self.send_probe(2)?;
                        }
                        phase = 3;
                    }
                    3 if self.phase_done(2)?
                        && (!self.nat_test || self.nat_expiry || self.keepalives >= 2) =>
                    {
                        old_ike_spis = self.peer.spis();
                        self.event(Event::Control(Command::RekeyIke))?;
                        phase = 4;
                    }
                    4 if self.peer.spis() != old_ike_spis && self.peer.established() => {
                        println!("ike_rekey old={old_ike_spis:?} new={:?}", self.peer.spis());
                        if self.tun.is_some() {
                            self.start_ping(3)?;
                        } else {
                            self.send_probe(3)?;
                        }
                        phase = 5;
                    }
                    5 if self.phase_done(3)?
                        && (!self.nat_test || self.nat_expiry || self.keepalives >= 3) =>
                    {
                        self.event(Event::Control(Command::Delete))?;
                        if self.tun.is_some() {
                            println!("two_vm_routed_implicit_iv_pass");
                        } else if self.separate {
                            println!("two_node_private_transport_pass");
                        } else if self.tcp_first {
                            println!("two_node_combined_tcp_pass");
                        } else {
                            println!("two_node_implicit_iv_pass");
                        }
                        return Ok(false);
                    }
                    _ => (),
                }
            } else if self.closed {
                if self.fallback_test && self.installs == 1 && self.good_packets == 0 {
                    println!("fallback_responder_closed");
                    return Ok(true);
                }
                if self.tun.is_some() {
                    if self.installs != 2 || self.tun_to_esp < 3 || self.esp_to_tun < 3 {
                        return Err("responder missed routed traffic".into());
                    }
                    println!("two_vm_routed_responder_pass");
                } else {
                    if self.installs != 2
                        || self.good_packets != 3
                        || self.bad_tags != 3
                        || self.replays != 3
                    {
                        return Err("responder missed traffic or rejection checks".into());
                    }
                    println!("two_node_responder_pass");
                }
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(5));
        }
        Err(format!(
            "two-node deadline role={} phase={phase} installs={} echo={:?}",
            if self.role == Role::Initiator {
                "initiator"
            } else {
                "responder"
            },
            self.installs,
            self.echo
        )
        .into())
    }
}

fn main() -> LabResult<()> {
    let args: Vec<_> = env::args_os().collect();
    if args.len() == 3 && args[1] == "keygen" {
        return keygen(Path::new(&args[2]));
    }
    if args.len() != 6
        || (args[1] != "run"
            && args[1] != "run-tun"
            && args[1] != "run-separate"
            && args[1] != "run-separate-nat"
            && args[1] != "run-separate-nat-expiry"
            && args[1] != "run-separate-nat-multi"
            && args[1] != "run-separate-tcp-hybrid"
            && args[1] != "run-separate-udp"
            && args[1] != "run-no-echo"
            && args[1] != "run-separate-fallback"
            && args[1] != "run-separate-direct"
            && args[1] != "run-separate-direct-udp"
            && args[1] != "run-separate-direct-both"
            && args[1] != "run-separate-direct-race"
            && args[1] != "run-separate-direct-oneway"
            && args[1] != "run-combined")
    {
        return Err(
            "usage: ike_two_node keygen DIR | run|run-tun|run-separate|run-separate-nat|run-separate-tcp-hybrid|run-separate-udp|run-no-echo|run-separate-fallback|run-separate-direct|run-separate-direct-udp|run-separate-direct-both|run-separate-direct-race|run-separate-direct-oneway|run-combined initiator|responder LOCAL_IP REMOTE_IP DIR"
                .into(),
        );
    }
    let role = match args[2].to_str() {
        Some("initiator") => Role::Initiator,
        Some("responder") => Role::Responder,
        _ => return Err("unknown role".into()),
    };
    let local = args[3].to_str().ok_or("local IP")?.parse()?;
    let remote = args[4].to_str().ok_or("remote IP")?.parse()?;
    let mut combined = false;
    loop {
        let separate = !combined
            && (args[1] == "run-separate"
                || args[1] == "run-separate-nat"
                || args[1] == "run-separate-nat-expiry"
                || args[1] == "run-separate-nat-multi"
                || args[1] == "run-separate-fallback"
                || args[1] == "run-separate-direct"
                || args[1] == "run-separate-direct-udp"
                || args[1] == "run-separate-direct-both"
                || args[1] == "run-separate-direct-race"
                || args[1] == "run-separate-direct-oneway"
                || args[1] == "run-separate-tcp-hybrid"
                || args[1] == "run-separate-udp"
                || (args[1] == "run-no-echo" && role == Role::Initiator));
        let tcp_first = combined
            || args[1] == "run-separate"
            || args[1] == "run-separate-nat"
            || args[1] == "run-separate-nat-expiry"
            || args[1] == "run-separate-nat-multi"
            || args[1] == "run-separate-fallback"
            || args[1] == "run-separate-direct"
            || args[1] == "run-separate-direct-udp"
            || args[1] == "run-separate-direct-both"
            || args[1] == "run-separate-direct-race"
            || args[1] == "run-separate-direct-oneway"
            || args[1] == "run-separate-tcp-hybrid"
            || args[1] == "run-no-echo"
            || args[1] == "run-combined";
        let standalone = combined
            || args[1] == "run-separate"
            || args[1] == "run-separate-nat"
            || args[1] == "run-separate-nat-expiry"
            || args[1] == "run-separate-nat-multi"
            || args[1] == "run-separate-fallback"
            || args[1] == "run-separate-direct"
            || args[1] == "run-separate-direct-udp"
            || args[1] == "run-separate-direct-both"
            || args[1] == "run-separate-direct-race"
            || args[1] == "run-separate-direct-oneway"
            || args[1] == "run-no-echo"
            || args[1] == "run-combined";
        let restart = Node::new(
            role,
            local,
            remote,
            Path::new(&args[5]),
            LabMode {
                routed: args[1] == "run-tun",
                separate,
                tcp_first,
                standalone,
                fallback_test: !combined
                    && (args[1] == "run-separate-fallback"
                        || args[1] == "run-separate-direct-both"),
                race_test: !combined && args[1] == "run-separate-direct-race",
                nat_test: !combined
                    && (args[1] == "run-separate-nat"
                        || args[1] == "run-separate-nat-expiry"
                        || args[1] == "run-separate-nat-multi"),
                nat_expiry: !combined && args[1] == "run-separate-nat-expiry",
                nat_multi: !combined && args[1] == "run-separate-nat-multi",
                raw_esp: !combined
                    && separate
                    && args[1] != "run-no-echo"
                    && args[1] != "run-separate-nat"
                    && args[1] != "run-separate-nat-expiry"
                    && args[1] != "run-separate-nat-multi",
                block_direct: !combined
                    && (args[1] == "run-separate-direct-udp"
                        || args[1] == "run-separate-direct-both"
                        || args[1] == "run-separate-fallback"
                        || (args[1] == "run-separate-direct-oneway" && role == Role::Responder)),
            },
        )?
        .run()?;
        if !restart {
            return Ok(());
        }
        if combined {
            return Err("repeated combined-TCP fallback".into());
        }
        combined = true;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod raw_tests {
    use super::*;

    #[test]
    fn raw_esp_ipv4_rejects_truncated_misdirected_and_fragmented_packets() {
        let local = Ipv4Addr::new(10, 0, 0, 1);
        let remote = Ipv4Addr::new(10, 0, 0, 2);
        let mut packet = [0u8; 80];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&80u16.to_be_bytes());
        packet[9] = 50;
        packet[12..16].copy_from_slice(&remote.octets());
        packet[16..20].copy_from_slice(&local.octets());
        assert_eq!(raw_esp_payload(&packet, local, remote), Some(20..80));
        assert_eq!(raw_esp_payload(&packet[..19], local, remote), None);
        let mut bad = packet;
        bad[0] = 0x44;
        assert_eq!(raw_esp_payload(&bad, local, remote), None);
        bad = packet;
        bad[2..4].copy_from_slice(&81u16.to_be_bytes());
        assert_eq!(raw_esp_payload(&bad, local, remote), None);
        bad = packet;
        bad[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(raw_esp_payload(&bad, local, remote), None);
        bad = packet;
        bad[9] = 17;
        assert_eq!(raw_esp_payload(&bad, local, remote), None);
        bad = packet;
        bad[12] ^= 1;
        assert_eq!(raw_esp_payload(&bad, local, remote), None);
    }
}
