use usg_ipe::{crypto::*, ike_fsm::*, wire::*};
fn pair(groups: Vec<Group>, ppk: bool) -> (Peer, Peer) {
    configured(groups, ppk, |_, _| {})
}
fn configured(groups: Vec<Group>, ppk: bool, modify: impl Fn(bool, &mut Config)) -> (Peer, Peer) {
    let (a, pa) = RustCrypto.signing_key(Scheme::Ml87).unwrap();
    let (b, pb) = RustCrypto.signing_key(Scheme::Ml87).unwrap();
    let ts = |ip: u8| {
        encode_selectors(&[Selector {
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: &[10, 0, 0, ip],
            end: &[10, 0, 0, ip],
        }])
        .unwrap()
    };
    let peer = |i: bool, signing, peer_key| {
        let mut config = Config {
            provider: Box::new(RustCrypto),
            cipher: Cipher::Aes256Gcm,
            prf: Prf::Sha384,
            groups: groups.clone(),
            scheme: Scheme::Ml87,
            signing,
            peer_key,
            local_id: vec![i as u8],
            peer_id: vec![!i as u8],
            tsi: ts(1),
            tsr: ts(2),
            ppk: ppk.then(|| Ppk {
                id: b"test".to_vec(),
                key: Secret::new(&[11; 32]),
                mandatory: true,
            }),
            cookie_key: Secret::new(&[9; 32]),
            half_open_limit: 1,
        };
        modify(i, &mut config);
        Peer::new(config, i).unwrap()
    };
    (peer(true, a, pb), peer(false, b, pa))
}
fn packet(bytes: &[u8]) -> Event<'_> {
    Event::Packet {
        bytes,
        source: "127.0.0.1:500".parse().unwrap(),
        half_open: 1,
    }
}
fn run(a: &mut Peer, b: &mut Peer, cmd: Command) -> Vec<Child> {
    drive(a, b, Event::Control(cmd), &mut vec![])
}
fn drive(a: &mut Peer, b: &mut Peer, event: Event, trace: &mut Vec<(u8, u8)>) -> Vec<Child> {
    let mut children = vec![];
    dispatch(a, b, event, trace, |_, action| {
        if let Action::InstallChildSa(c) = action {
            children.push(c)
        }
        true
    });
    children
}
fn dispatch(
    a: &mut Peer,
    b: &mut Peer,
    event: Event,
    trace: &mut Vec<(u8, u8)>,
    mut host: impl FnMut(bool, Action) -> bool,
) {
    let mut events = a.handle(event).unwrap();
    for round in 0..32 {
        let i = round % 2 == 0;
        let (src, dst) = if i {
            (&mut *a, &mut *b)
        } else {
            (&mut *b, &mut *a)
        };
        let mut next = vec![];
        let mut queue = std::collections::VecDeque::from(events);
        while let Some(action) = queue.pop_front() {
            match action {
                Action::SendPackets(v) => {
                    for bytes in v.into_iter().rev() {
                        trace.push((bytes[18], bytes[16]));
                        if bytes[16] == 53 {
                            assert!(bytes.len() <= 1200);
                            let mut bad = bytes.clone();
                            *bad.last_mut().unwrap() ^= 1;
                            assert!(dst.handle(packet(&bad)).is_err());
                        }
                        next.extend(
                            dst.handle(packet(&bytes)).unwrap_or_else(|_| {
                                panic!("round {round}, exchange {}", bytes[18])
                            }),
                        )
                    }
                }
                Action::InstallChildSa(c) => {
                    let spi = c.inbound;
                    assert_eq!(i, c.initiator);
                    let success = host(i, Action::InstallChildSa(c));
                    queue.extend(src.handle(Event::Installed { spi, success }).unwrap());
                }
                Action::ActivateChildSa(spi) => {
                    let success = host(i, Action::ActivateChildSa(spi));
                    queue.extend(src.handle(Event::Activated { spi, success }).unwrap());
                }
                other => {
                    assert!(host(i, other))
                }
            }
        }
        if next.is_empty() {
            return;
        }
        events = next
    }
    panic!("exchange loop")
}
#[test]
fn hybrid() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], true);
    for cmd in [Command::Start, Command::CreateChild, Command::RekeyChild] {
        let c = run(&mut a, &mut b, cmd);
        assert_eq!(c.len(), 2);
        assert!(matches_tag(c[0].keymat.expose(), c[1].keymat.expose()));
        assert!(a.established() && b.established())
    }
    let old = a.spis();
    run(&mut a, &mut b, Command::RekeyIke);
    assert_ne!(a.spis(), old);
    assert_eq!(a.spis(), b.spis());
    run(&mut a, &mut b, Command::Ping);
    run(&mut a, &mut b, Command::Delete);
    assert!(!a.established() && !b.established())
}
#[test]
fn standalone_and_multiple() {
    for g in [
        vec![Group::Kem768],
        vec![Group::X25519, Group::Kem768, Group::Kem1024],
    ] {
        let (mut a, mut b) = pair(g, false);
        run(&mut a, &mut b, Command::Start);
        run(&mut a, &mut b, Command::RekeyIke);
        assert!(a.established() && b.established())
    }
}
#[test]
fn retries() {
    let (mut a, _) = pair(vec![Group::Kem768], false);
    let events = a.handle(Event::Control(Command::Start)).unwrap();
    let [Action::SendPackets(v), Action::SetTimer { token, .. }] = events.as_slice() else {
        panic!()
    };
    let retry = a.handle(Event::Timer(*token)).unwrap();
    assert!(matches!(&retry[0],Action::SendPackets(w) if w==v));
    assert!(matches!(retry[1], Action::SetTimer { ms: 1000, .. }));
    assert!(a.handle(Event::Timer(*token)).unwrap().is_empty())
}
#[test]
fn encapsulation() {
    use usg_ipe::transport::*;
    let ike = [1; 28];
    let esp = [2; 40];
    let data = [
        TCP_PREFIX.as_slice(),
        &[0, 2],
        &Frame::Ike(&ike).tcp().unwrap(),
        &Frame::Esp(&esp).tcp().unwrap(),
    ]
    .concat();
    for chunk in 1..=data.len() {
        let mut stream = Stream::new(false);
        let mut frames = vec![];
        for part in data.chunks(chunk) {
            stream.feed(part, |f| frames.push(f.udp())).unwrap()
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(udp4500(&frames[0]).unwrap(), Frame::Ike(&ike));
        assert_eq!(udp4500(&frames[1]).unwrap(), Frame::Esp(&esp))
    }
    assert!(Stream::new(true).feed(&[0, 1], |_| panic!()).is_err());
    assert_eq!(udp4500(&[255]).unwrap(), Frame::Keepalive)
}
#[test]
fn nat() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], false);
    let addr = |s: &str| s.parse().unwrap();
    a.endpoints(addr("10.0.0.1:500"), addr("10.0.0.2:500"));
    b.endpoints(addr("10.0.0.2:500"), addr("10.0.0.1:500"));
    let start = a.handle(Event::Control(Command::Start)).unwrap();
    let Action::SendPackets(v) = &start[0] else {
        panic!()
    };
    let out = b
        .handle(Event::Packet {
            bytes: &v[0],
            source: addr("192.0.2.1:4500"),
            half_open: 0,
        })
        .unwrap();
    assert!(out.iter().any(|x| matches!(x, Action::FloatTo4500)));
}
use usg_ipe::esp_dataplane::*;
const LIMITS: Limits = Limits {
    soft_bytes: 10000,
    hard_bytes: 20000,
    soft_secs: 60,
    hard_secs: 90,
};
fn ip(x: u8, y: u8) -> Vec<u8> {
    let mut v = vec![
        0x45, 0, 0, 31, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, x, 10, 0, 0, y, 4, 0, 0, 53, 0, 11, 0,
        0, 1, 2, 3,
    ];
    let sum: u32 = v[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p) as u32)
        .sum();
    v[10..12].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());
    v
}
fn traffic(src: &mut Plane, dst: &mut Plane, x: u8, y: u8, now: u64) {
    let ip = ip(x, y);
    let early = src.protect(&ip, now).unwrap();
    let late = src.protect(&ip, now).unwrap();
    let mut bad = late.clone();
    bad[12] ^= 1;
    assert!(dst.unprotect(&bad, now).is_err());
    assert_eq!(dst.unprotect(&late, now).unwrap(), ip);
    assert_eq!(dst.unprotect(&early, now).unwrap(), ip);
    assert!(dst.unprotect(&early, now).is_err())
}
struct Host {
    left: Plane,
    right: Plane,
    now: u64,
    expire: Option<bool>,
    fail: Option<bool>,
    trace: Vec<(u8, u8)>,
    actions: Vec<(bool, &'static str)>,
}
impl Host {
    fn new() -> Self {
        Self {
            left: Plane::new(RustCrypto),
            right: Plane::new(RustCrypto),
            now: 0,
            expire: None,
            fail: None,
            trace: vec![],
            actions: vec![],
        }
    }
    fn send(&mut self, a: &mut Peer, b: &mut Peer, event: Event) {
        let mut trace = vec![];
        self.actions.clear();
        dispatch(a, b, event, &mut trace, |i, action| {
            let kind = match action {
                Action::InstallChildSa(_) => "stage",
                Action::ActivateChildSa(_) => "activate",
                Action::DeleteChildSa(_) => "delete",
                Action::Audit(Audit::InstallFailed) => {
                    self.actions.push((i, "failed"));
                    return true;
                }
                _ => return true,
            };
            self.actions.push((i, kind));
            let plane = if i { &mut self.left } else { &mut self.right };
            if kind == "activate" && self.expire == Some(i) {
                self.expire = None;
                self.now += 1;
                assert!(plane.apply(action, self.now, LIMITS).is_err());
                return false;
            }
            if kind == "stage" && self.fail == Some(i) {
                self.fail = None;
                assert!(
                    plane
                        .apply(
                            action,
                            self.now,
                            Limits {
                                hard_secs: 0,
                                ..LIMITS
                            }
                        )
                        .is_err()
                );
                return false;
            }
            let limits = if kind == "stage" && self.expire == Some(i) {
                Limits {
                    soft_secs: 0,
                    hard_secs: 1,
                    ..LIMITS
                }
            } else {
                LIMITS
            };
            plane.apply(action, self.now, limits).unwrap();
            if self.now > 0 {
                self.check()
            }
            true
        });
        self.trace = trace
    }
    fn check(&mut self) {
        traffic(&mut self.left, &mut self.right, 1, 2, self.now);
        traffic(&mut self.right, &mut self.left, 2, 1, self.now)
    }
}
#[test]
fn fragmented_tunnel() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], true);
    let mut host = Host::new();
    host.send(&mut a, &mut b, Event::Control(Command::Start));
    assert!(host.trace.contains(&(43, 53)) && host.trace.contains(&(35, 53)));
    assert!(host.left.protect(&ip(1, 3), 1).is_err());
    host.now = 1;
    host.check();
    let stale = host.left.protect(&ip(1, 2), 2).unwrap();
    host.now = 60;
    let event = host.left.poll(60).pop().unwrap();
    assert!(matches!(event, Expiry::Soft(_)));
    host.send(&mut a, &mut b, Event::Lifetime(event));
    assert!(host.trace.contains(&(44, 53)));
    assert_eq!(
        host.actions,
        [
            (false, "stage"),
            (true, "stage"),
            (true, "activate"),
            (false, "activate"),
            (false, "delete"),
            (true, "delete")
        ]
    );
    assert!(host.right.unprotect(&stale, 61).is_err());
    host.now = 61;
    host.check();
    let old = a.spis();
    host.send(&mut a, &mut b, Event::Control(Command::RekeyIke));
    assert!(host.trace.contains(&(44, 53)));
    assert!(host.trace.ends_with(&[(37, 46), (37, 46)]));
    assert_ne!(old, a.spis());
    assert_eq!(a.spis(), b.spis());
    host.now = 62;
    host.check();
    assert!(matches!(host.left.poll(150).as_slice(), [Expiry::Hard(_)]));
    assert!(host.left.protect(&ip(1, 2), 151).is_err())
}
#[test]
fn install_failure_preserves_old_path() {
    for side in [false, true] {
        let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], true);
        let mut host = Host::new();
        host.send(&mut a, &mut b, Event::Control(Command::Start));
        let previous = host.left.protect(&ip(1, 2), 0).unwrap();
        host.now = 1;
        host.fail = Some(side);
        host.send(&mut a, &mut b, Event::Control(Command::RekeyChild));
        assert!(host.fail.is_none() && a.established() && b.established());
        assert!(host.actions.contains(&(side, "failed")));
        assert!(!host.actions.iter().any(|a| a.1 == "activate"));
        assert_eq!(host.right.unprotect(&previous, 2).unwrap(), ip(1, 2));
        host.now = 2;
        host.check();
        host.send(&mut a, &mut b, Event::Control(Command::RekeyChild));
        host.check();
        assert!(host.actions.contains(&(true, "activate")));
    }
}
#[test]
fn optional_ppk_fallback_chacha() {
    let (mut a, mut b) = configured(vec![Group::X25519, Group::Kem768], true, |i, c| {
        c.cipher = Cipher::ChaCha20Poly1305;
        c.prf = Prf::Sha512;
        let p = c.ppk.as_mut().unwrap();
        p.mandatory = false;
        p.id.push(i as u8);
    });
    let mut left = Plane::new(RustCrypto);
    let mut right = Plane::new(RustCrypto);
    for c in run(&mut a, &mut b, Command::Start) {
        let dst = if c.initiator { &mut left } else { &mut right };
        dst.install(c, 0, LIMITS).unwrap()
    }
    traffic(&mut left, &mut right, 1, 2, 1);
    traffic(&mut right, &mut left, 2, 1, 1);
}
#[test]
fn wrong_auth_key_and_mandatory_ppk() {
    for wrong_key in [true, false] {
        let (mut a, mut b) = configured(vec![Group::P384, Group::Kem1024], true, |i, c| {
            if !i {
                if wrong_key {
                    c.peer_key[0] ^= 1
                } else {
                    c.ppk.as_mut().unwrap().id.push(1)
                }
            }
        });
        assert!(run(&mut a, &mut b, Command::Start).is_empty());
        assert!(!a.established() && !b.established())
    }
}
#[test]
fn init_error_and_cookie_gate() {
    let (mut a, mut b) = configured(vec![Group::P384, Group::Kem1024], false, |i, c| {
        if !i {
            c.prf = Prf::Sha512
        }
    });
    let start = a.handle(Event::Control(Command::Start)).unwrap();
    let Action::SendPackets(v) = &start[0] else {
        panic!()
    };
    for (half_open, code) in [(2, 16390), (0, 14)] {
        let out = b
            .handle(Event::Packet {
                bytes: &v[0],
                source: "192.0.2.42:500".parse().unwrap(),
                half_open,
            })
            .unwrap();
        let Action::SendPackets(p) = &out[0] else {
            panic!()
        };
        let m = Message::parse(&p[0]).unwrap();
        assert_eq!(notification(m.payloads[0].body).unwrap().code, code);
        assert_eq!(b.spis(), (0, 0))
    }
}
#[test]
fn policy_specificity_and_bytes() {
    let mut plane = Plane::new(RustCrypto);
    let limits = Limits {
        soft_bytes: 31,
        hard_bytes: 62,
        ..LIMITS
    };
    for (spi, exact) in [(500, true), (600, false)] {
        let rule = |ip| {
            encode_selectors(&[Selector {
                protocol: if exact { 17 } else { 0 },
                start_port: 0,
                end_port: 65535,
                start: &[10, 0, 0, if exact { ip } else { 0 }],
                end: &[10, 0, 0, if exact { ip } else { 255 }],
            }])
            .unwrap()
        };
        plane
            .install(
                Child {
                    inbound: spi,
                    outbound: spi + 1,
                    initiator: true,
                    cipher: Cipher::Aes256Gcm,
                    keymat: Secret::random(72).unwrap(),
                    tsi: rule(1),
                    tsr: rule(2),
                },
                0,
                limits,
            )
            .unwrap();
    }
    assert_eq!(
        &plane.protect(&ip(1, 2), 1).unwrap()[..4],
        &501u32.to_be_bytes()
    );
    assert_eq!(plane.poll(1), [Expiry::Soft(500)]);
    assert!(plane.poll(1).is_empty());
    plane.protect(&ip(1, 2), 2).unwrap();
    assert!(plane.protect(&ip(1, 2), 2).is_err());
    assert_eq!(plane.poll(2), [Expiry::Hard(500)]);
}
fn sent(v: &[Action]) -> &[Vec<u8>] {
    v.iter()
        .find_map(|x| {
            if let Action::SendPackets(b) = x {
                Some(b.as_slice())
            } else {
                None
            }
        })
        .unwrap()
}
fn deliver(dst: &mut Peer, actions: &[Action]) -> Vec<Action> {
    sent(actions)
        .iter()
        .flat_map(|b| dst.handle(packet(b)).unwrap())
        .collect()
}
#[test]
fn followup_timeout() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], false);
    run(&mut a, &mut b, Command::Start);
    let original = a.spis();
    let cancelled = expire_followup(&mut a, &mut b);
    assert!(matches!(
        cancelled.as_slice(),
        [Action::Audit(Audit::StateNotFound)]
    ));
    assert_eq!(a.spis(), original);
    assert_eq!(b.spis(), original);
    assert_eq!(run(&mut a, &mut b, Command::RekeyChild).len(), 2);
}
#[test]
fn busy_expiry_coalesces_and_hard_cancels() {
    for hard in [false, true] {
        let (mut a, mut b) = pair(vec![Group::Kem768], false);
        let children = run(&mut a, &mut b, Command::Start);
        let spi = children.iter().find(|c| c.initiator).unwrap().inbound;
        let ping = a.handle(Event::Control(Command::Ping)).unwrap();
        let soft = || Event::Lifetime(Expiry::Soft(spi));
        assert!(matches!(
            a.handle(soft()).unwrap().as_slice(),
            [Action::Audit(Audit::SoftQueued)]
        ));
        assert!(a.handle(soft()).unwrap().is_empty());
        if hard {
            assert!(
                matches!(a.handle(Event::Lifetime(Expiry::Hard(spi))).unwrap().as_slice(),[Action::DeleteChildSa(x)] if *x==spi)
            )
        }
        let reply = deliver(&mut b, &ping);
        let result = deliver(&mut a, &reply);
        if hard {
            assert!(result.is_empty());
            assert!(a.established())
        } else {
            assert_eq!(sent(&result)[0][18], 36);
            assert_eq!(
                result
                    .iter()
                    .filter(|v| matches!(v, Action::SendPackets(_)))
                    .count(),
                1
            )
        }
    }
}
#[test]
fn old_ike_delete_retransmit() {
    let (mut a, mut b) = pair(vec![Group::Kem768], false);
    run(&mut a, &mut b, Command::Start);
    let old = a.spis();
    let req = a.handle(Event::Control(Command::RekeyIke)).unwrap();
    let reply = deliver(&mut b, &req);
    let delete = deliver(&mut a, &reply);
    assert_eq!(a.spis(), old);
    assert_eq!(b.spis(), old);
    let h = Message::parse(&sent(&delete)[0]).unwrap().header;
    assert_eq!((h.initiator, h.responder, h.exchange), (old.0, old.1, 37));
    let ack = deliver(&mut b, &delete);
    assert_ne!(old, b.spis());
    assert_eq!(old, a.spis());
    let replay = deliver(&mut b, &delete);
    assert_eq!(sent(&ack), sent(&replay));
    deliver(&mut a, &replay);
    assert_eq!(a.spis(), b.spis());
    run(&mut a, &mut b, Command::Ping);
}
#[test]
fn wrong_kem_direction_terminates_init() {
    let (mut a, mut b) = pair(vec![Group::Kem768], false);
    let start = a.handle(Event::Control(Command::Start)).unwrap();
    let challenge = deliver(&mut b, &start);
    let retry = deliver(&mut a, &challenge);
    let reply = deliver(&mut b, &retry);
    let mut m = Message::parse(&sent(&reply)[0]).unwrap();
    let request = Message::parse(&sent(&retry)[0]).unwrap();
    m.payloads.iter_mut().find(|v| v.kind == 34).unwrap().body =
        request.payloads.iter().find(|v| v.kind == 34).unwrap().body;
    let failed = a.handle(packet(&m.encode().unwrap())).unwrap();
    assert!(matches!(
        failed.as_slice(),
        [Action::Audit(Audit::InvalidKem), Action::Closed]
    ));
    assert_eq!(a.spis(), (0, 0));
}
#[test]
fn incomplete_fragment_timer_and_duplicates() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], false);
    let req = a.handle(Event::Control(Command::Start)).unwrap();
    let challenge = deliver(&mut b, &req);
    let init = deliver(&mut a, &challenge);
    let reply = deliver(&mut b, &init);
    let flight = deliver(&mut a, &reply);
    let pieces = sent(&flight);
    assert!(pieces.len() > 1);
    let first = b.handle(packet(&pieces[0])).unwrap();
    let [Action::SetFragmentTimer { token, .. }] = first.as_slice() else {
        panic!()
    };
    assert!(b.handle(packet(&pieces[0])).unwrap().is_empty());
    assert!(matches!(
        b.handle(Event::FragmentTimeout(*token)).unwrap().as_slice(),
        [Action::Audit(Audit::FragmentExpired)]
    ));
    let tail = b.handle(packet(&pieces[1])).unwrap();
    assert!(matches!(tail.as_slice(), [Action::SetFragmentTimer { .. }]));
    assert!(b.handle(Event::FragmentTimeout(*token)).unwrap().is_empty());
    let done = b.handle(packet(&pieces[0])).unwrap();
    assert_eq!(sent(&done)[0][18], 43);
    let replay = b.handle(packet(&pieces[0])).unwrap();
    assert_eq!(sent(&done), sent(&replay));
}

fn expire_followup(a: &mut Peer, b: &mut Peer) -> Vec<Action> {
    let req = a.handle(Event::Control(Command::RekeyChild)).unwrap();
    let response = deliver(b, &req);
    let timer = response
        .iter()
        .find_map(|v| {
            if let Action::SetTimer { token, .. } = v {
                Some(*token)
            } else {
                None
            }
        })
        .unwrap();
    let follow = deliver(a, &response);
    assert_eq!(sent(&follow)[0][18], 44);
    b.handle(Event::Timer(timer)).unwrap();
    let missing = deliver(b, &follow);
    assert!(
        missing
            .iter()
            .any(|a| matches!(a, Action::Audit(Audit::StateNotFound)))
    );
    deliver(a, &missing)
}
#[test]
fn consecutive_missing_budget_resets_after_success() {
    let (mut a, mut b) = pair(vec![Group::X25519, Group::Kem768], false);
    run(&mut a, &mut b, Command::Start);
    for _ in 0..2 {
        for _ in 0..2 {
            assert!(matches!(
                expire_followup(&mut a, &mut b).as_slice(),
                [Action::Audit(Audit::StateNotFound)]
            ));
        }
        assert!(a.established() && b.established());
        assert_eq!(run(&mut a, &mut b, Command::RekeyChild).len(), 2);
    }
    for _ in 0..2 {
        expire_followup(&mut a, &mut b);
    }
    let delete = expire_followup(&mut a, &mut b);
    assert_eq!(sent(&delete)[0][18], 37);
    let ack = deliver(&mut b, &delete);
    deliver(&mut a, &ack);
    assert_eq!(a.spis(), (0, 0));
    assert_eq!(b.spis(), (0, 0))
}
#[test]
fn failed_activation_rolls_back() {
    for side in [false, true] {
        let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], true);
        let mut host = Host::new();
        host.send(&mut a, &mut b, Event::Control(Command::Start));
        let previous = host.left.protect(&ip(1, 2), 0).unwrap();
        host.now = 1;
        host.expire = Some(side);
        host.send(&mut a, &mut b, Event::Control(Command::RekeyChild));
        assert!(host.expire.is_none() && a.established() && b.established());
        assert!(host.actions.contains(&(side, "failed")));
        assert_eq!(host.right.unprotect(&previous, 2).unwrap(), ip(1, 2));
        host.now = 2;
        host.check();
        host.send(&mut a, &mut b, Event::Control(Command::RekeyChild));
        host.check()
    }
}
