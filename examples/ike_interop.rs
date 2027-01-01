//! Loopback-only black-box lab driver. Uses the public Peer and Plane APIs.
use std::{
    env, fs,
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};
use usg_ipe::{
    crypto::{Cipher, Group, Prf, Provider, Result as CryptoResult, RustCrypto, Scheme, Secret},
    esp_dataplane::{Limits, Plane},
    ike_fsm::{Action, Audit, Command, Config, EspIvPolicy, Event, Peer},
    transport::{Frame, udp4500},
    wire::{MessageView, Selector, encode_selectors, notification, proposals},
};

type LabResult<T> = Result<T, Box<dyn std::error::Error>>;
const LIMITS: Limits = Limits {
    soft_bytes: 1 << 36,
    hard_bytes: 1 << 37,
    soft_secs: 300,
    hard_secs: 600,
};
// RFC 9881 SPKI, ML-DSA-87, with a 2592-byte public key.
const SPKI: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13, 3, 0x82,
    0x0a, 0x21, 0,
];
fn provision(path: &Path) -> LabResult<()> {
    let mut seed = Secret::empty();
    let public = RustCrypto
        .signing_key_into(Scheme::Ml87, &mut seed)
        .map_err(|_| "keygen")?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path.join("local.seed"))?
        .write_all(seed.expose())?;
    fs::write(path.join("local.der"), [&SPKI[..], &public].concat())?;
    Ok(())
}
fn selector(last: u8) -> LabResult<Vec<u8>> {
    let ip = [10, 80, 0, last];
    encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: u16::MAX,
        start: &ip,
        end: &ip,
    }])
    .map_err(|_| "selector".into())
}
/// Observe only the result of the library's real peer-signature verification.
struct ObservedVerification;
impl Provider for ObservedVerification {
    fn prf_into(&self, p: Prf, key: &[u8], parts: &[&[u8]], output: &mut Secret) {
        RustCrypto.prf_into(p, key, parts, output)
    }
    fn aead(
        &self,
        c: Cipher,
        enc: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        input: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        RustCrypto.aead(c, enc, key, nonce, aad, input)
    }
    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        enc: bool,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
    ) -> CryptoResult<()> {
        RustCrypto.aead_with_key_bytes(c, enc, key, nonce, aad, body)
    }
    fn initiate_into(
        &self,
        g: Group,
        output: &mut [u8],
        private: &mut Secret,
    ) -> CryptoResult<usize> {
        RustCrypto.initiate_into(g, output, private)
    }
    fn respond_into(
        &self,
        g: Group,
        peer: &[u8],
        public: &mut [u8],
        shared: &mut Secret,
    ) -> CryptoResult<usize> {
        RustCrypto.respond_into(g, peer, public, shared)
    }
    fn finish_into(
        &self,
        g: Group,
        private: &Secret,
        peer: &[u8],
        shared: &mut Secret,
    ) -> CryptoResult<()> {
        RustCrypto.finish_into(g, private, peer, shared)
    }
    fn signing_key_into(&self, s: Scheme, private: &mut Secret) -> CryptoResult<Vec<u8>> {
        RustCrypto.signing_key_into(s, private)
    }
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        RustCrypto.sign(s, sk, msg)
    }
    fn verify(&self, s: Scheme, pk: &[u8], msg: &[u8], sig: &[u8]) -> CryptoResult<()> {
        let result = RustCrypto.verify(s, pk, msg, sig);
        if matches!(s, Scheme::Ml87) {
            println!("pinned responder ML-DSA-87 verified={}", result.is_ok());
        }
        result
    }
}

struct Lab {
    peer: Peer,
    plane: Plane,
    sock: UdpSocket,
    remote: SocketAddr,
    floating: SocketAddr,
    nat: bool,
    now: Instant,
    timer: Option<u64>,
    installs: usize,
    rejected: Option<u16>,
}
impl Lab {
    fn new(path: &Path) -> LabResult<Self> {
        let der = fs::read(path.join("peer.der"))?;
        let raw = der
            .strip_prefix(SPKI.as_slice())
            .filter(|b| b.len() == 2592)
            .ok_or("unexpected peer SPKI")?;
        let mut seed = fs::read(path.join("local.seed"))?;
        let signing = Secret::new(&seed);
        use zeroize::Zeroize;
        seed.zeroize();
        let mut peer = Peer::new(
            Box::new(Config {
                provider: Box::new(ObservedVerification),
                cipher: Cipher::Aes256Gcm,
                prf: Prf::Sha384,
                groups: if env::var_os("IPE_PURE").is_some() {
                    vec![Group::Kem1024]
                } else {
                    vec![Group::P384, Group::Kem1024]
                },
                scheme: Scheme::Ml87,
                signing,
                peer_key: raw.to_vec(),
                local_id: b"ipe".to_vec(),
                peer_id: b"peer".to_vec(),
                tsi: selector(1)?,
                tsr: selector(2)?,
                ppk: None,
                cookie_key: Secret::random(32).map_err(|_| "entropy")?,
                half_open_limit: 16,
            }),
            true,
        )
        .map_err(|_| "peer config")?;
        if env::var_os("IPE_IMPLICIT_ONLY").is_none() {
            peer.set_esp_iv_policy(EspIvPolicy::PreferImplicit)
                .map_err(|_| "ESP IV policy")?;
        }
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(850)))?;
        let remote = "127.0.0.1:15000".parse()?;
        let floating = "127.0.0.1:14500".parse()?;
        peer.endpoints(sock.local_addr()?, remote);
        Ok(Self {
            peer,
            plane: Plane::new(RustCrypto),
            sock,
            remote,
            floating,
            nat: false,
            now: Instant::now(),
            timer: None,
            installs: 0,
            rejected: None,
        })
    }
    fn step(&mut self, event: Event<'_>) -> LabResult<()> {
        let actions = self
            .peer
            .handle(event)
            .map_err(|_| "IKE state machine rejected input")?;
        let mut queue = std::collections::VecDeque::from(actions);
        while let Some(action) = queue.pop_front() {
            let now = self.now.elapsed().as_secs();
            match action {
                Action::SendPackets(packets) => {
                    for packet in packets {
                        summarize("tx", &packet);
                        if self.nat {
                            self.sock
                                .send_to(&Frame::Ike(&packet).udp(), self.floating)?;
                        } else {
                            self.sock.send_to(&packet, self.remote)?;
                        }
                    }
                }
                Action::FloatTo4500 => self.nat = true,
                Action::SetTimer { token, .. } => self.timer = Some(token),
                Action::SetFragmentTimer { .. } => (),
                Action::Audit(audit) => {
                    if let Audit::ChildRejected(code) = audit {
                        self.rejected = Some(code)
                    }
                    println!("audit {audit:?}");
                }
                Action::InstallChildSa(child) => {
                    let spi = child.inbound;
                    println!("Child selected ESP IV {:?}", child.iv);
                    self.plane
                        .apply(Action::InstallChildSa(child), now, LIMITS)
                        .map_err(|_| "install")?;
                    self.installs += 1;
                    queue.extend(
                        self.peer
                            .handle(Event::Installed { spi, success: true })
                            .map_err(|_| "install acknowledgement")?,
                    )
                }
                Action::ActivateChildSa(spi) => {
                    self.plane
                        .apply(Action::ActivateChildSa(spi), now, LIMITS)
                        .map_err(|_| "activate")?;
                    queue.extend(
                        self.peer
                            .handle(Event::Activated { spi, success: true })
                            .map_err(|_| "activate acknowledgement")?,
                    )
                }
                Action::DeleteChildSa(_) => self
                    .plane
                    .apply(action, now, LIMITS)
                    .map_err(|_| "delete")?,
                Action::Closed => return Err("IKE SA closed before test completion".into()),
                Action::ConnectTcp
                | Action::AwaitTcp
                | Action::ProbeEspUdp
                | Action::RestartCombinedTcp => {
                    return Err("UDP exchange required TCP transport".into());
                }
            }
        }
        Ok(())
    }
    fn exchange(&mut self, command: Command) -> LabResult<()> {
        self.step(Event::Control(command))?;
        let mut buffer = [0; 65535];
        let expiry = Instant::now() + Duration::from_secs(15);
        while !self.peer.established() && Instant::now() < expiry {
            let (n, source) = match self.sock.recv_from(&mut buffer) {
                Ok(value) => value,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    if let Some(token) = self.timer {
                        self.step(Event::Timer(token))?
                    }
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            if source != self.remote && source != self.floating {
                continue;
            }
            let bytes = if source == self.floating {
                let Ok(Frame::Ike(bytes)) = udp4500(&buffer[..n]) else {
                    continue;
                };
                bytes
            } else {
                &buffer[..n]
            };
            summarize("rx", bytes);
            self.step(Event::Packet {
                bytes,
                source,
                half_open: 0,
            })?;
        }
        if !self.peer.established() {
            return Err("IKE deadline".into());
        }
        Ok(())
    }
    fn esp(&mut self, identifier: u16) -> LabResult<()> {
        let expected = echo(identifier, false);
        let request = echo(identifier, true);
        let packet = self
            .plane
            .protect(&request, self.now.elapsed().as_secs())
            .map_err(|_| "ESP protection failed")?;
        self.sock.send_to(&packet, self.floating)?;
        let mut buffer = [0; 2048];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let (n, source) = self.sock.recv_from(&mut buffer)?;
            if source != self.floating {
                continue;
            }
            let Ok(Frame::Esp(packet)) = udp4500(&buffer[..n]) else {
                continue;
            };
            let response = self
                .plane
                .unprotect(packet, self.now.elapsed().as_secs())
                .map_err(|_| "received ESP did not authenticate")?;
            if response.len() == expected.len() && response[12..] == expected[12..] {
                println!("authenticated ESP echo {identifier}");
                return Ok(());
            }
        }
        Err("ESP echo deadline".into())
    }
}
fn checksum(data: &[u8]) -> u16 {
    let mut sum = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u32::from(u16::from_be_bytes(*p)))
        .sum::<u32>();
    while sum > u16::MAX as u32 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
fn echo(identifier: u16, request: bool) -> [u8; 28] {
    let mut ip = [0; 28];
    ip[..12].copy_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0]);
    let (src, dst, t) = if request { (1, 2, 8) } else { (2, 1, 0) };
    ip[12..20].copy_from_slice(&[10, 80, 0, src, 10, 80, 0, dst]);
    let csum = checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip[20] = t;
    ip[24..26].copy_from_slice(&identifier.to_be_bytes());
    let csum = checksum(&ip[20..]);
    ip[22..24].copy_from_slice(&csum.to_be_bytes());
    ip
}
fn summarize(direction: &str, packet: &[u8]) {
    let Ok(message) = MessageView::parse(packet) else {
        println!("{direction} undecodable IKE packet length {}", packet.len());
        return;
    };
    let h = message.header;
    print!(
        "{direction} exchange={} id={} flags={:#04x}",
        h.exchange, h.id, h.flags
    );
    for item in message.payloads.iter() {
        match item.kind {
            33 => {
                if let Ok(proposals) = proposals(item.body) {
                    for p in proposals {
                        for t in p.transforms {
                            print!(" transform={}/{}", t.kind, t.id);
                        }
                    }
                }
            }
            41 => {
                if let Ok(notify) = notification(item.body) {
                    print!(" notify={}", notify.code);
                }
            }
            53 => {
                let b = item.body;
                print!(
                    " SKF={}/{}",
                    u16::from_be_bytes([b[0], b[1]]),
                    u16::from_be_bytes([b[2], b[3]])
                );
            }
            kind => print!(" payload={kind}"),
        }
    }
    println!();
}
fn main() -> LabResult<()> {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 3 {
        return Err("usage: ike_interop provision|run <ephemeral directory>".into());
    }
    let path = Path::new(&args[2]);
    if args[1] == "provision" {
        return provision(path);
    }
    if args[1] != "run" {
        return Err("unknown operation".into());
    }
    let mut lab = Lab::new(path)?;
    lab.exchange(Command::Start)?;
    if env::var_os("IPE_IMPLICIT_ONLY").is_some() {
        if lab.rejected != Some(14) || lab.installs != 0 {
            return Err("expected authenticated Child rejection".into());
        }
        let ike = lab.peer.spis();
        lab.exchange(Command::Ping)?;
        if lab.peer.spis() != ike {
            return Err("authenticated IKE SA was not preserved".into());
        }
        println!("authenticated IKE liveness passed after Child rejection");
        return Ok(());
    }
    if lab.installs != 1 {
        return Err("initial Child SA missing".into());
    }
    lab.esp(1)?;
    lab.exchange(Command::RekeyChild)?;
    if lab.installs != 2 {
        return Err("replacement Child SA missing".into());
    }
    lab.esp(2)?;
    let spis = lab.peer.spis();
    lab.exchange(Command::RekeyIke)?;
    if spis == lab.peer.spis() {
        return Err("IKE SPI pair did not rotate".into());
    }
    lab.esp(3)?;
    Ok(())
}
