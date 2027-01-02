//! L5. Keep the external fixture queues outside the measured scheduler.
use super::*;
use crate::config::Profile;
use usg_ipe::{
    crypto::{Cipher, Secret},
    ike_fsm::{ChildInstall, EspIv},
};

fn spi(r: &Registry, owner: Key, tunnel: u8) -> u32 {
    let routes = r.routes.borrow();
    let mut found = routes
        .iter()
        .filter(|s| s.owner == owner && s.tunnel == tunnel);
    let id = found.next().unwrap().spi;
    assert!(found.next().is_none());
    id
}

fn traffic(l: &mut Lab, i: usize, t: u8) -> Vec<u8> {
    let (a, b) = l.keys[i];
    let mut packet = ip();
    packet[17] = i as u8 + 1;
    packet[18] = t;
    let now = l.a.now_ms / 1000;
    let inbound = spi(&l.b, b, t);
    let mut wire = [0; 128];
    let mut plain = [0; 128];
    let tx = &mut l.a.entry(a).unwrap().host.plane;
    measure::TOTAL.set(Some(0));
    let n = tx.protect_into(&packet, now, &mut wire).unwrap();
    assert_eq!(&wire[..4], &inbound.to_be_bytes());
    let wire = &wire[..n];
    let other = l.keys[1 - i].1;
    assert!(
        l.b.entry(other)
            .unwrap()
            .host
            .plane
            .unprotect_into(wire, now, &mut plain)
            .is_err()
    );
    let rx = &mut l.b.entry(b).unwrap().host.plane;
    let m = rx.unprotect_into(wire, now, &mut plain).unwrap();
    assert_eq!(&plain[..m], packet);
    assert!(rx.unprotect_into(wire, now, &mut plain).is_err());
    assert_eq!(measure::TOTAL.take(), Some(0));
    wire.to_vec()
}

fn turn(r: &mut Registry, ms: u64) -> Check<Option<Key>> {
    measure::TOTAL.set(Some(0));
    let result = r.step(ms);
    assert_eq!(measure::TOTAL.take(), Some(0));
    result
}

fn setup(l: &mut Lab) {
    let [x, u] = [l.keys[0].0, l.keys[1].0];
    for key in [x, u] {
        l.a.command(key, Command::Start).unwrap();
    }
    for key in [x, u] {
        assert_eq!(turn(&mut l.a, 0).unwrap(), Some(key));
    }
    let timer = |r: &mut Registry, k| r.entry(k).unwrap().host.exchange.unwrap();
    let (first, second) = (timer(&mut l.a, x), timer(&mut l.a, u));
    assert_eq!(first.token, second.token);
    let sent = [take(&mut l.a, x).unwrap(), take(&mut l.a, u).unwrap()];
    assert_ne!(sent[0], sent[1]);
    let ms = first.due.max(second.due);
    for (i, k) in [x, u].into_iter().enumerate() {
        assert_eq!(turn(&mut l.a, ms).unwrap(), Some(k));
        assert_eq!(take(&mut l.a, k).unwrap(), sent[i]);
        put(&mut l.b, l.keys[i].1, &sent[i]);
    }
    l.drive(0, ms, turn);
    for (a, b) in l.keys.iter().copied() {
        assert!(l.a.entry(a).unwrap().peer.authenticated());
        assert!(l.b.entry(b).unwrap().peer.authenticated());
        l.a.create(a, "net2").unwrap();
    }
    l.drive(0, ms, turn);
}

fn rotate(l: &mut Lab) {
    let [x, u] = [l.keys[0].0, l.keys[1].0];
    let ids = |l: &Lab| {
        [
            spi(&l.a, x, 0),
            spi(&l.a, x, 1),
            spi(&l.a, u, 0),
            spi(&l.a, u, 1),
        ]
    };
    let initial = ids(l);
    assert!(!stage(&mut l.a.entry(x).unwrap().host, 0, initial[3]));
    assert_eq!(ids(l), initial);
    let ms = l.a.now_ms;
    for i in 0..2 {
        for t in 0..2 {
            traffic(l, i, t);
        }
    }
    l.a.entry(x).unwrap().host.fail_activation = true;
    for (key, s) in [(x, initial[1]), (u, initial[2])] {
        l.a.command(key, Command::RekeySpi(s)).unwrap();
    }
    l.drive(0, ms, turn);
    l.a.entry(x).unwrap().host.fail_activation = false;
    let after = ids(l);
    assert_ne!(after[2], initial[2]);
    assert_eq!(
        [after[0], after[1], after[3]],
        [initial[0], initial[1], initial[3]]
    );
    assert!(l.a.command(x, Command::DeleteSpi(after[2])).is_err());
    for i in 0..2 {
        for t in 0..2 {
            traffic(l, i, t);
        }
    }
    for (key, s) in [(x, after[1]), (u, after[3])] {
        l.a.command(key, Command::RekeySpi(s)).unwrap();
    }
    l.drive(0, ms, turn);
    let final_ids = ids(l);
    for j in [1, 3] {
        assert_ne!(after[j], final_ids[j]);
    }
    for j in [0, 2] {
        assert_eq!(after[j], final_ids[j]);
    }
    l.a.command(x, Command::DeleteSpi(final_ids[1])).unwrap();
    l.drive(0, ms, turn);
    assert!(!l.a.entry(x).unwrap().host.owns(1));
    assert!(!l.b.entry(l.keys[0].1).unwrap().host.owns(1));
    traffic(l, 0, 0);
    traffic(l, 1, 0);
    traffic(l, 1, 1);
}

fn reuse(l: &mut Lab) {
    let (x, y) = l.keys[0];
    let (u, v) = l.keys[1];
    let prior = traffic(l, 0, 0);
    let sibling = traffic(l, 1, 1);
    let ms = l.a.now_ms;
    l.a.command(x, Command::Ping).unwrap();
    turn(&mut l.a, ms).unwrap();
    let old = take(&mut l.a, x).unwrap();
    let deadline = l.a.entry(x).unwrap().host.exchange.unwrap().due;
    put(&mut l.b, y, &old);
    l.a.command(x, Command::Delete).unwrap();
    l.a.remove(x).unwrap();
    l.b.remove(y).unwrap();
    let (a, b) = add(&mut l.a, &mut l.b, 0);
    l.keys[0] = (a, b);
    assert_ne!(x, a);
    assert_ne!(y, b);
    l.a.command(a, Command::Start).unwrap();
    l.drive(0, ms, turn);
    let p = &l.b.cfg.peers[0];
    assert_eq!(l.b.packet(y, p.local, p.remote, &old), Err(STALE));
    assert!(l.b.packet(b, p.local, p.remote, &old).is_err());
    assert_eq!(l.a.remove(x), Err(STALE));
    assert_eq!(l.a.command(x, Command::Delete), Err(STALE));
    assert_eq!(l.a.send(x, |_| panic!("stale callback")), Err(STALE));
    assert!(l.a.audit(x).is_err());
    assert!(
        l.b.entry(b)
            .unwrap()
            .host
            .plane
            .unprotect(&prior, ms / 1000)
            .is_err()
    );
    assert!(
        l.b.entry(v)
            .unwrap()
            .host
            .plane
            .unprotect(&sibling, ms / 1000)
            .is_err()
    );
    for _ in 0..16 {
        if turn(&mut l.a, deadline).unwrap().is_none() {
            break;
        }
    }
    for k in [a, u] {
        assert!(take(&mut l.a, k).is_none());
        assert!(l.a.entry(k).unwrap().peer.established());
    }
    traffic(l, 0, 0);
    traffic(l, 1, 0);
    traffic(l, 1, 1);
}

#[test]
fn interleaved_owner_lifecycle() {
    for mixed in [false, true] {
        let (mut c, mut d) = (config(), mirror());
        for i in 0..2 {
            let remote = format!("10.{}.1.0/24", i + 1);
            c.peers[i].tunnels[1].local = "10.0.0.0/24".into();
            c.peers[i].tunnels[1].remote = remote.clone();
            d.peers[i].tunnels[1].local = remote;
            d.peers[i].tunnels[1].remote = "10.0.0.0/24".into();
        }
        if mixed {
            c.peers[1].profile = Profile::Hybrid;
            d.peers[1].profile = Profile::Hybrid;
        }
        let mut l = Lab::new(&c, &d);
        setup(&mut l);
        rotate(&mut l);
        reuse(&mut l);
    }
}

fn topology(peers: u16, tunnels: u16, queue: u16) -> Config {
    use std::fmt::Write;
    let slots = peers * tunnels * 2;
    let bytes = u64::from(peers) * 2 * u64::from(queue + 6) * 65536;
    let mut text = format!(
        "version=1\n[limits]\npeers={peers}\ntunnels_per_peer={tunnels}\nchild_slots={slots}\nhalf_open={peers}\ntcp_connections={peers}\nqueue_per_peer={queue}\nbuffer_bytes={bytes}\n"
    );
    for i in 1..=peers {
        writeln!(
            text,
            r#"[[peers]]
id="p{i}"
role="initiator"
local="192.0.2.1:4500"
remote="198.51.100.{i}:4500"
transport="tcp"
local_id="hub"
peer_id="p{i}"
signing_ref="sign"
pin_ref="pin{i}""#
        )
        .unwrap();
        if i % 2 == 0 {
            text.push_str("profile='hybrid'\n");
        }
        for j in 0..tunnels {
            writeln!(
                text,
                r#"[[peers.tunnels]]
id="t{j}"
interface="tun0"
local="10.0.0.0/24"
remote="10.{i}.{j}.0/24"
mtu=1400
soft_secs=3000
hard_secs=3600
soft_bytes=100000000
hard_bytes=120000000"#
            )
            .unwrap();
        }
    }
    if (peers, tunnels) == (128, 32) {
        // Exercise the internal structural ceiling without changing the file limit.
        assert!(text.len() as u64 > crate::config::MAX_BYTES);
        assert!(validate(&text).is_err());
        toml::from_str(&text).unwrap()
    } else {
        validate(&text).unwrap().config
    }
}

fn stage(host: &mut Host, t: u8, id: u32) -> bool {
    let (tsi, tsr) = host.tunnels[usize::from(t)].selectors().unwrap();
    let mut material = [0; 72];
    material[..4].copy_from_slice(&id.to_be_bytes());
    material[36..40].copy_from_slice(&(!id).to_be_bytes());
    host.stage(
        ChildInstall {
            inbound: id,
            outbound: id + 10000,
            initiator: true,
            cipher: Cipher::Aes256Gcm,
            iv: EspIv::Explicit,
            keymat: &Secret::new(&material),
            tsi: &tsi,
            tsr: &tsr,
        },
        t,
        0,
    )
}

fn fill(r: &mut Registry) {
    for i in 0..r.cfg.peers.len() {
        let k = r
            .admit(i, template(r.cfg, i), EspIvPolicy::ExplicitOnly)
            .unwrap();
        let host = &mut r.entry(k).unwrap().host;
        if i > 0 {
            assert!(!stage(host, 0, 256));
        }
        for t in 0..host.tunnels.len() as u8 {
            let id = 256 + 64 * i as u32 + 2 * u32::from(t);
            assert!(stage(host, t, id));
            assert!(host.activate(id, 0));
            assert!(stage(host, t, id + 1));
            assert!(!stage(host, t, id + 20000));
        }
    }
    assert_eq!(
        r.routes.borrow().len(),
        usize::from(r.cfg.limits.child_slots)
    );
}

fn reservation(mut c: Config) {
    let n = c.peers.len();
    let allowance = c.limits.entry_budget() * n as u64;
    c.limits.child_slots -= 1;
    assert!(Registry::new(&c).is_err());
    c.limits.child_slots += 1;
    c.limits.buffer_bytes -= 1;
    assert!(Registry::new(&c).is_err());
    c.limits.buffer_bytes += 1;
    measure::LIVE.set(Some(measure::Usage::default()));
    measure::TOTAL.set(Some(0));
    let mut r = Registry::new(&c).unwrap();
    fill(&mut r);
    let usage = measure::LIVE.get().unwrap();
    let requested = measure::TOTAL.take().unwrap();
    drop(r);
    let end = measure::LIVE.take().unwrap();
    assert!(!end.invalid);
    assert_eq!(end.live, 0);
    assert_eq!(end.peak, usage.peak);
    let peak = end.peak + size_of::<Registry>();
    println!(
        "peers={n} tunnels={} queue={} slots={} requested={requested} retained={} peak={peak} allowance={allowance}",
        c.limits.tunnels_per_peer,
        c.limits.queue_per_peer,
        c.limits.child_slots,
        usage.live + size_of::<Registry>()
    );
    assert!(peak as u64 <= allowance);
}

#[test]
fn aggregate_reservation() {
    reservation(topology(2, 2, 8));
    let mut c = topology(2, 2, 8);
    c.limits.peers = 128;
    c.limits.half_open = 2; // isolate registry ceiling from packet budget
    c.limits.tunnels_per_peer = 32;
    c.limits.child_slots = 8192;
    c.limits.queue_per_peer = 56;
    c.limits.buffer_bytes = 1 << 30;
    assert_eq!(c.limits.entry_budget() * 128, 1 << 30);
    assert!(Registry::new(&c).is_ok());
    c.limits.queue_per_peer += 1;
    assert_eq!(
        Registry::new(&c).err(),
        Some("registry reservation exceeds 1 GiB")
    );
}

#[test]
#[ignore = "isolated full registry reservation up to 1 GiB"]
fn maximum_reservation() {
    for (p, t, q) in [(128, 8, 58), (31, 32, 256), (128, 32, 58)] {
        reservation(topology(p, t, q));
    }
}
