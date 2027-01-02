use super::*;
use network::{Link, Sockets};
use std::{
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn inside(v6: bool, initiator: bool) -> Vec<u8> {
    if !v6 {
        let mut p = ip();
        if !initiator {
            p[13] = 1;
            p[17] = 0
        }
        return p.to_vec();
    }
    let mut p = vec![0; 48];
    p[0] = 0x60;
    p[5] = 8;
    p[6] = 17;
    p[7] = 64;
    for (n, subnet) in [(8, u8::from(!initiator)), (24, u8::from(initiator))] {
        p[n..n + 6].copy_from_slice(&[32, 1, 13, 184, 0, subnet]);
        p[n + 15] = 1;
    }
    p[40..].copy_from_slice(&[0, 1, 0, 53, 0, 8, 0, 0]);
    p
}

#[test]
fn combined_tcp_and_new_generation() {
    use std::io::Write;
    use usg_ipe::transport::{Frame, TCP_PREFIX};
    let (mut c, mut d) = (config(), mirror());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = listener.accept().unwrap().0;
    c.peers[0].local = client.local_addr().unwrap();
    c.peers[0].remote = client.peer_addr().unwrap();
    d.peers[0].local = c.peers[0].remote;
    d.peers[0].remote = c.peers[0].local;
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    let mut inject = client.try_clone().unwrap();
    let mut a = Link::attach(&mut l.a, x, Sockets::Tcp(client)).unwrap();
    let dup = server.try_clone().unwrap();
    let mut b = Link::attach(&mut l.b, y, Sockets::Tcp(server)).unwrap();
    assert!(Link::attach(&mut l.b, y, Sockets::Tcp(dup)).is_err());
    a.poll(&mut l.a).unwrap();
    std::io::Write::write_all(&mut inject, &[0, 3, 255]).unwrap();
    drop(inject);
    let mut sent = 0;
    let mut replay = Vec::new();
    for tick in 0..2000 {
        l.a.step(tick).unwrap();
        l.b.step(tick).unwrap();
        a.poll(&mut l.a).unwrap();
        b.poll(&mut l.b).unwrap();
        if sent < 2
            && l.a.entry(x).unwrap().host.owns(1)
            && l.a.entry(x).unwrap().peer.established()
        {
            let p =
                l.a.entry(x)
                    .unwrap()
                    .host
                    .plane
                    .protect(&inside(sent == 1, true), tick / 1000)
                    .unwrap();
            if a.send_esp(&mut l.a, &p).unwrap() {
                replay = p;
                sent += 1;
            }
        }
        if b.accepted_esp == 2 {
            break;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(b.accepted_esp, 2);
    assert!(l.b.entry(y).unwrap().host.owns(1));
    let spis = l.b.entry(y).unwrap().peer.spis();
    drop(a);
    for _ in 0..100 {
        b.poll(&mut l.b).unwrap();
        if !b.connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!b.connected());
    l.b.step(l.b.now_ms + 61_000).unwrap();
    b.poll(&mut l.b).unwrap();
    assert_eq!(l.b.entry(y).unwrap().peer.spis(), spis);
    assert!(l.b.entry(y).unwrap().host.owns(1));
    let mut replacement = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert_ne!(replacement.local_addr().unwrap(), d.peers[0].remote);
    b.offer_resume(&mut l.b, listener.accept().unwrap().0)
        .unwrap();
    replacement.write_all(TCP_PREFIX).unwrap();
    let mut record = [0; 256];
    let mut send = |p| {
        let n = Frame::Esp(p).write_into(true, &mut record).unwrap();
        replacement.write_all(&record[..n]).unwrap();
    };
    send(&replay);
    for _ in 0..5 {
        b.poll(&mut l.b).unwrap();
    }
    assert!(!b.connected());
    assert_eq!(b.accepted_esp, 2);
    let fresh =
        l.a.entry(x)
            .unwrap()
            .host
            .plane
            .protect(&inside(false, true), 1)
            .unwrap();
    send(&fresh);
    for _ in 0..100 {
        b.poll(&mut l.b).unwrap();
        if b.connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(b.connected());
    assert_eq!(b.accepted_esp, 3);
    assert_eq!(l.b.entry(y).unwrap().peer.spis(), spis);
    assert!(l.b.entry(y).unwrap().host.owns(1));
    drop(replacement);
    for _ in 0..100 {
        b.poll(&mut l.b).unwrap();
        if !b.connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!b.connected());
    let hard_expiry = u64::from(d.peers[0].tunnels[0].hard_secs) * 1000 + 2000;
    // The registry services one expiry notification per turn.
    for _ in 0..d.peers[0].tunnels.len() {
        l.b.step(hard_expiry).unwrap();
    }
    b.poll(&mut l.b).unwrap();
    assert!(!l.b.entry(y).unwrap().host.owns(0));
    assert!(!l.b.entry(y).unwrap().host.owns(1));
    assert_eq!(l.b.entry(y).unwrap().peer.spis(), spis);
    l.b.remove(y).unwrap();
    l.a.remove(x).unwrap();
    let (_, next) = add(&mut l.a, &mut l.b, 0);
    assert_ne!(y, next);
    assert!(b.poll(&mut l.b).is_err());
    assert_eq!(l.b.entry(next).unwrap().peer.spis(), (0, 0));
}

#[cfg(target_os = "linux")]
mod isolated {
    use super::*;
    use std::{fs, net::UdpSocket, os::fd::FromRawFd};
    fn datagram(local: SocketAddr, remote: SocketAddr, port: u16) -> UdpSocket {
        let s = UdpSocket::bind((local.ip(), port)).unwrap();
        s.connect((remote.ip(), port)).unwrap();
        s
    }

    #[allow(unsafe_code)]
    fn direct(local: SocketAddr, remote: SocketAddr) -> UdpSocket {
        // SAFETY: isolated lab only. Transfer a fresh Linux ESP descriptor exactly once.
        let s = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 50);
            assert!(fd >= 0);
            UdpSocket::from_raw_fd(fd)
        };
        s.connect((remote.ip(), 50)).unwrap();
        assert_eq!(s.local_addr().unwrap().ip(), local.ip());
        s
    }
    fn wait(path: &str) {
        for _ in 0..5000 {
            if std::path::Path::new(path).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1))
        }
        panic!("lab synchronization timed out")
    }
    fn setup(initiator: bool, nat: bool) -> Config {
        let mut c = if initiator { config() } else { mirror() };
        c.peers.truncate(1);
        let b = &mut c.peers[0];
        b.transport = Transport::Udp;
        b.udp_budget = 1920;
        b.local = if initiator {
            "192.0.2.1:500"
        } else {
            "192.0.2.2:500"
        }
        .parse()
        .unwrap();
        b.remote = if initiator {
            "192.0.2.2:500"
        } else if nat {
            "192.0.2.3:500"
        } else {
            "192.0.2.1:500"
        }
        .parse()
        .unwrap();
        b.validate(&c.limits).unwrap();
        c
    }

    #[test]
    #[ignore = "requires two private Linux network namespaces, see lab recipe"]
    fn namespace_outer() {
        let initiator = match std::env::var("IPE_SIDE").unwrap().as_str() {
            "left" => true,
            "right" => false,
            _ => panic!("lab only"),
        };
        let nat = std::env::var("IPE_PATH").unwrap() == "nat";
        let c = setup(initiator, nat);
        let b = &c.peers[0];
        let (local, remote) = (b.local, b.remote);
        let sockets = Sockets::Udp {
            ike: datagram(local, remote, 500),
            floated: datagram(local, remote, 4500),
            direct: (!nat).then(|| direct(local, remote)),
        };
        if let Sockets::Udp { ike, direct, .. } = &sockets {
            use crate::config::linux::direct as verify;
            assert!(verify(ike, local.ip(), remote.ip()).is_err());
            if let Some(raw) = direct {
                assert!(verify(raw, remote.ip(), local.ip()).is_err())
            }
        }
        let mut t = template(&c, 0);
        let public = RustCrypto
            .signing_key_into(t.scheme, &mut t.signing)
            .unwrap();
        let (own, other) = if initiator {
            ("left", "right")
        } else {
            ("right", "left")
        };
        fs::write(format!("{own}.tmp"), public).unwrap();
        fs::rename(format!("{own}.tmp"), own).unwrap();
        wait(other);
        t.peer_key = fs::read(other).unwrap();
        let mut r = Registry::new(&c).unwrap();
        let k = r.admit(0, t, EspIvPolicy::ExplicitOnly).unwrap();
        let mut link = Link::attach(&mut r, k, sockets).unwrap();
        if initiator {
            r.step(0).unwrap();
            assert!(r.send(k, |_| true).unwrap()); // deliberate lost initial flight
        }
        let mut sent = 0;
        for ms in 1..8000 {
            r.step(ms).unwrap();
            link.poll(&mut r).unwrap();
            let e = r.entry(k).unwrap();
            if sent < 2 && e.host.owns(1) && e.peer.established() {
                let inner = inside(sent == 1, initiator);
                let packet = e.host.plane.protect(&inner, ms / 1000).unwrap();
                sent += usize::from(link.send_esp(&mut r, &packet).unwrap())
            }
            if sent == 2 && link.accepted_esp == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1))
        }
        assert_eq!(link.accepted_esp, 2);
        let e = r.entry(k).unwrap();
        assert_eq!(e.host.floated, nat);
        assert!(e.host.owns(0) && e.host.owns(1));
        assert!(e.host.fragment.is_some());
        println!("PASS {own} float={nat} fragment retransmit both-tunnels ESP");
    }
}

#[test]
fn half_open_deadline_is_generation_local() {
    let (mut c, mut d) = (config(), mirror());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, remote) = listener.accept().unwrap();
    c.peers[0].local = remote;
    c.peers[0].remote = listener.local_addr().unwrap();
    d.peers[0].local = c.peers[0].remote;
    d.peers[0].remote = remote;
    let mut lab = Lab::new(&c, &d);
    let (_, k) = lab.keys[0];
    let mut link = Link::attach(&mut lab.b, k, Sockets::Tcp(server)).unwrap();
    lab.b.step(59999).unwrap();
    link.poll(&mut lab.b).unwrap();
    lab.b.step(60000).unwrap();
    assert_eq!(link.poll(&mut lab.b), Err("half-open timeout"));
    assert!(lab.b.entry(k).is_err());
    assert!(lab.b.entry(lab.keys[1].1).is_ok());
    drop(client);
}

#[test]
fn four_live_tunnels_and_admission_budget() {
    let (mut c, mut d) = (config(), mirror());
    let mut sockets = Vec::new();
    for i in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        c.peers[i].local = client.local_addr().unwrap();
        c.peers[i].remote = client.peer_addr().unwrap();
        d.peers[i].local = c.peers[i].remote;
        d.peers[i].remote = c.peers[i].local;
        sockets.push((client, server));
    }
    measure::TOTAL.set(Some(0));
    let mut l = Lab::new(&c, &d);
    let mut links = Vec::with_capacity(2);
    for ((client, server), &(x, y)) in sockets.into_iter().zip(&l.keys) {
        let a = Link::attach(&mut l.a, x, Sockets::Tcp(client)).unwrap();
        let b = Link::attach(&mut l.b, y, Sockets::Tcp(server)).unwrap();
        links.push((a, b, 0));
    }
    let allocated = measure::TOTAL.take().unwrap();
    println!("Two registries and four attached slots requested {allocated}");
    assert!(allocated as u64 <= 4 * c.limits.entry_budget());
    for tick in 0..2000 {
        l.a.step(tick).unwrap();
        l.b.step(tick).unwrap();
        for (i, (a, b, sent)) in links.iter_mut().enumerate() {
            a.poll(&mut l.a).unwrap();
            b.poll(&mut l.b).unwrap();
            let e = l.a.entry(l.keys[i].0).unwrap();
            if *sent < 2 && e.host.owns(1) && e.peer.established() {
                let mut inner = inside(*sent == 1, true);
                inner[if *sent == 1 { 29 } else { 17 }] = (i + 1) as u8;
                let p = e.host.plane.protect(&inner, tick / 1000).unwrap();
                *sent += usize::from(a.send_esp(&mut l.a, &p).unwrap());
            }
        }
        if links.iter().all(|(_, b, _)| b.accepted_esp == 2) {
            assert_eq!(l.a.routes.borrow().len(), 4);
            assert_eq!(l.b.routes.borrow().len(), 4);
            return;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!("four tunnels did not all receive ESP");
}

#[cfg(unix)]
#[path = "forward_tests.rs"]
mod forwarding;
