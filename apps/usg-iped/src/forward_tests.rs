//! Real TCP, datagram socket pairs in place of the kernel TUNs.
use super::*;
use crate::config::Profile;
use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
use tun::{Devices, Pump};
use usg_ipe::crypto::Group;

struct Side {
    pump: Pump,
    device: UnixDatagram,
    links: Vec<Option<Link>>,
}

impl Side {
    fn new(r: &mut Registry, streams: Vec<TcpStream>, keys: [Key; 2]) -> Self {
        let (device, other) = UnixDatagram::pair().unwrap();
        device.set_nonblocking(true).unwrap();
        other.set_nonblocking(true).unwrap();
        let mut fd = Some(OwnedFd::from(other));
        let devices = Devices::compile(r.cfg, |_| Ok(fd.take().unwrap().into())).unwrap();
        let links = streams
            .into_iter()
            .zip(keys)
            .map(|(s, k)| Some(Link::attach(r, k, Sockets::Tcp(s)).unwrap()))
            .collect();
        Self {
            pump: Pump::install(r, devices),
            device,
            links,
        }
    }
    fn tick(&mut self, r: &mut Registry, ms: u64) {
        measure::TOTAL.set(Some(0));
        r.step(ms).unwrap();
        for link in self.links.iter_mut().flatten() {
            link.poll(r).unwrap()
        }
        self.pump.poll(r, &mut self.links).unwrap();
        assert_eq!(measure::TOTAL.take(), Some(0));
    }
    fn receive(&self) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut buf = [0; 1500];
        for _ in 0..10 {
            match self.device.recv(&mut buf) {
                Ok(n) => packets.push(buf[..n].to_vec()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        packets.sort();
        packets
    }
}
struct Path<'a> {
    lab: Lab<'a>,
    a: Side,
    b: Side,
    ms: u64,
}
impl Path<'_> {
    fn pump(&mut self) {
        for _ in 0..150 {
            self.ms += 1;
            self.a.tick(&mut self.lab.a, self.ms);
            self.b.tick(&mut self.lab.b, self.ms);
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    fn traffic(&mut self, retired: bool) {
        let mut to_a = vec![];
        let mut to_b = vec![];
        for slot in 0..2 {
            for v6 in [false, true] {
                let mut a = inside(v6, true);
                let mut b = inside(v6, false);
                a[if v6 { 29 } else { 17 }] += slot;
                b[13] += slot;
                self.a.device.send(&a).unwrap();
                self.b.device.send(&b).unwrap();
                if !retired || slot != 0 || v6 {
                    to_a.push(b);
                    to_b.push(a);
                }
                self.pump();
            }
        }
        to_a.sort();
        to_b.sort();
        assert_eq!(self.a.receive(), to_a);
        assert_eq!(self.b.receive(), to_b);
    }
    fn integrity(&mut self) {
        let (x, _) = self.lab.keys[0];
        let plain = inside(false, true);
        let esp = self
            .lab
            .a
            .entry(x)
            .unwrap()
            .host
            .plane
            .protect(&plain, self.ms / 1000)
            .unwrap();
        let mut bad = esp.clone();
        *bad.last_mut().unwrap() ^= 1;
        for (p, expected) in [(&bad, 0), (&esp, 1), (&esp, 0)] {
            assert!(
                self.a.links[0]
                    .as_mut()
                    .unwrap()
                    .send_esp(&mut self.lab.a, p)
                    .unwrap()
            );
            self.pump();
            assert_eq!(self.b.receive(), vec![plain.clone(); expected]);
        }
        let mut wrong = plain.clone();
        wrong[17] = 7;
        self.a.device.send(&wrong).unwrap();
        self.pump();
        assert!(self.b.receive().is_empty());
        assert!(
            !self
                .lab
                .b
                .devices
                .as_ref()
                .unwrap()
                .deliver(1, 0, &plain)
                .unwrap()
        );
        assert!(self.b.receive().is_empty());
    }

    fn rotate(&mut self) {
        let (x, _) = self.lab.keys[0];
        let (_, v) = self.lab.keys[1];
        let old = self.lab.b.entry(v).unwrap().peer.spis();
        let spi = self.spi(x);
        self.lab.a.command(x, Command::RekeySpi(spi)).unwrap();
        self.lab.b.command(v, Command::RekeyIke).unwrap();
        // Send the two requests and flush them, before either response.
        for _ in 0..2 {
            self.ms += 1;
            self.a.tick(&mut self.lab.a, self.ms);
            self.b.tick(&mut self.lab.b, self.ms);
        }
        assert!(!self.lab.a.entry(x).unwrap().peer.established());
        assert!(!self.lab.b.entry(v).unwrap().peer.established());
        let one = inside(true, true);
        let mut two = inside(true, false);
        two[13] = 2;
        self.a.device.send(&one).unwrap();
        self.b.device.send(&two).unwrap();
        self.a
            .pump
            .poll(&mut self.lab.a, &mut self.a.links)
            .unwrap();
        self.b
            .pump
            .poll(&mut self.lab.b, &mut self.b.links)
            .unwrap();
        self.pump();
        assert_eq!(self.a.receive(), vec![two]);
        assert_eq!(self.b.receive(), vec![one]);
        assert_ne!(self.spi(x), spi);
        assert_ne!(self.lab.b.entry(v).unwrap().peer.spis(), old);
    }
    fn spi(&self, key: Key) -> u32 {
        self.lab
            .a
            .routes
            .borrow()
            .iter()
            .find(|r| r.owner == key && r.tunnel == 0)
            .unwrap()
            .spi
    }
    fn retire(&mut self) {
        let x = self.lab.keys[0].0;
        let spi = self.spi(x);
        self.lab.a.command(x, Command::DeleteSpi(spi)).unwrap();
        self.pump();
        assert_eq!(self.lab.a.routes.borrow().len(), 3);
        assert_eq!(self.lab.b.routes.borrow().len(), 3);
        assert!(self.lab.a.command(x, Command::DeleteSpi(spi)).is_err());
        self.traffic(true);
        // Drive both SAD clocks beyond hard expiry before new traffic.
        self.ms += 3_601_000;
        self.a.device.send(&inside(true, true)).unwrap();
        self.b.device.send(&inside(true, false)).unwrap();
        self.pump();
        assert!(self.a.receive().is_empty() && self.b.receive().is_empty());
        assert!(self.lab.a.routes.borrow().is_empty() && self.lab.b.routes.borrow().is_empty());
        self.lab.a.drain();
        self.lab.a.step(self.ms).unwrap();
        assert!(self.lab.a.devices.is_none());
        self.lab.a.step(self.ms).unwrap();
        assert!(
            !self
                .lab
                .a
                .entry(self.lab.keys[1].0)
                .unwrap()
                .host
                .output
                .ends
                .is_empty()
        );
        assert!(!self.lab.a.entry(x).unwrap().host.output.ends.is_empty());
    }
}

#[test]
fn mixed_roles_live_rekey_and_retirement() {
    for mode in 0..3 {
        let (mut c, mut d) = (config(), mirror());
        c.peers[1].role = Role::Responder;
        d.peers[1].role = Role::Initiator;
        let (mut left, mut right) = (vec![], vec![]);
        for i in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let server = listener.accept().unwrap().0;
            let (a, b) = if i == 0 {
                (client, server)
            } else {
                (server, client)
            };
            c.peers[i].local = a.local_addr().unwrap();
            c.peers[i].remote = b.local_addr().unwrap();
            d.peers[i].local = c.peers[i].remote;
            d.peers[i].remote = c.peers[i].local;
            left.push(a);
            right.push(b);
            for cfg in [&mut c, &mut d] {
                cfg.peers[i].profile = if mode == 1 && i == 1 {
                    Profile::Hybrid
                } else if mode < 2 {
                    Profile::Pure
                } else {
                    Profile::Both
                };
            }
        }
        let mut lab = Lab::new(&c, &d);
        let a = Side::new(&mut lab.a, left, [lab.keys[0].0, lab.keys[1].0]);
        let b = Side::new(&mut lab.b, right, [lab.keys[0].1, lab.keys[1].1]);
        let mut path = Path { lab, a, b, ms: 0 };
        path.pump();
        for (i, &(x, y)) in path.lab.keys.iter().enumerate() {
            let expected = if mode == 1 && i == 1 {
                vec![Group::P384, Group::Kem1024]
            } else {
                vec![Group::Kem1024]
            };
            for (r, k) in [(&mut path.lab.a, x), (&mut path.lab.b, y)] {
                assert_eq!(
                    r.entry(k).unwrap().peer.negotiated_groups(),
                    Some(expected.as_slice())
                );
            }
        }
        path.traffic(false);
        path.integrity();
        path.rotate();
        path.traffic(false);
        path.retire();
    }
}

#[test]
fn interface_ports_and_mtu() {
    let mut c = config();
    let t = &mut c.peers[0].tunnels[0];
    t.local_port = Some(1);
    assert!(t.policy().is_err());
    t.protocol = 17;
    t.remote_port = Some(53);
    let (a, b) = t.selectors().unwrap();
    let rule = usg_ipe::esp_dataplane::PacketPolicy::new(&a, &b).unwrap();
    assert!(rule.permits(&ip(), true));
    let mut packet = ip();
    packet[23] = 54;
    assert!(!rule.permits(&packet, true));
    packet[23] = 53;
    packet[9] = 6;
    assert!(!rule.permits(&packet, true));
    let mut back = inside(false, false);
    back[21] = 53;
    back[23] = 1;
    assert!(rule.permits(&back, false));
    assert!(!rule.permits(&back, true));
    let (sock, other) = UnixDatagram::pair().unwrap();
    let devices =
        Devices::compile(&c, |_| Ok(OwnedFd::from(sock.try_clone().unwrap()).into())).unwrap();
    assert!(devices.deliver(0, 0, &back).unwrap());
    let mut buf = [0; 64];
    assert_eq!(other.recv(&mut buf).unwrap(), 28);
    back.resize(1401, 0);
    back[2..4].copy_from_slice(&1401u16.to_be_bytes());
    assert!(!devices.deliver(0, 0, &back).unwrap());
}
