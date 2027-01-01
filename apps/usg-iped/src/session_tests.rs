use super::super::{credentials, validate};
use super::*;
use usg_ipe::crypto::Provider;

fn config() -> Config {
    let mut c = validate(include_str!("../config/example.toml"))
        .unwrap()
        .config;
    c.peers[1].role = Role::Initiator;
    c
}

fn mirror() -> Config {
    let mut c = config();
    for p in &mut c.peers {
        p.role = Role::Responder;
        std::mem::swap(&mut p.remote, &mut p.local);
        std::mem::swap(&mut p.local_id, &mut p.peer_id);
        for t in &mut p.tunnels {
            std::mem::swap(&mut t.local, &mut t.remote)
        }
    }
    c
}

fn template(c: &Config, index: usize) -> Box<Template> {
    let mut t = credentials::template(&c.peers[index]).unwrap();
    t.signing.inline_output(32).unwrap().fill(3);
    t.cookie_key.inline_output(32).unwrap().fill(7);
    t
}

struct Lab<'a> {
    a: Registry<'a>,
    b: Registry<'a>,
    keys: Vec<(Key, Key)>,
}

fn add(a: &mut Registry, b: &mut Registry, i: usize) -> (Key, Key) {
    let mut x = template(a.cfg, i);
    let mut y = template(b.cfg, i);
    x.peer_key = RustCrypto
        .signing_key_into(y.scheme, &mut y.signing)
        .unwrap();
    y.peer_key = RustCrypto
        .signing_key_into(x.scheme, &mut x.signing)
        .unwrap();
    let policy = EspIvPolicy::ExplicitOnly;
    (
        a.admit(i, x, policy).unwrap(),
        b.admit(i, y, policy).unwrap(),
    )
}

fn take(r: &mut Registry, key: Key) -> Option<Vec<u8>> {
    let mut p = None;
    r.send(key, |bytes| {
        p = Some(bytes.to_vec());
        true
    })
    .unwrap();
    if let Some(wire) = &p
        && r.cfg.peers[key.slot].transport == Transport::Udp
        && wire[18] != 34
    {
        let mut framed = [0; 65536];
        let n = usg_ipe::transport::Frame::Ike(wire)
            .write_into(false, &mut framed)
            .unwrap();
        assert!(n <= usize::from(r.cfg.peers[key.slot].udp_budget));
    }
    p
}

fn put(r: &mut Registry, key: Key, p: &[u8]) {
    let b = &r.cfg.peers[key.slot];
    r.packet(key, b.local, b.remote, p).unwrap();
}

impl<'a> Lab<'a> {
    fn new(c: &'a Config, d: &'a Config) -> Self {
        let mut a = Registry::new(c).unwrap();
        let mut b = Registry::new(d).unwrap();
        let keys = (0..2).map(|i| add(&mut a, &mut b, i)).collect();
        Self { a, b, keys }
    }
    fn pump(&mut self, first: usize, ms: u64) {
        self.drive(first, ms, Registry::step);
    }
    fn drive(
        &mut self,
        first: usize,
        ms: u64,
        turn: impl Fn(&mut Registry<'a>, u64) -> Check<Option<Key>>,
    ) {
        for _ in 0..256 {
            let mut progress = turn(&mut self.a, ms).unwrap().is_some();
            progress |= turn(&mut self.b, ms).unwrap().is_some();
            for &(x, y) in &self.keys[first..] {
                if let Some(p) = take(&mut self.a, x) {
                    put(&mut self.b, y, &p);
                    progress = true
                }
                if let Some(p) = take(&mut self.b, y) {
                    put(&mut self.a, x, &p);
                    progress = true
                }
            }
            if !progress {
                return;
            }
        }
        panic!("scheduler did not quiesce")
    }
    fn run(&mut self, cmd: Command) {
        self.a.command(self.keys[0].0, cmd).unwrap();
        self.pump(0, 0);
    }
    fn esp(&mut self) -> Vec<u8> {
        let (x, y) = self.keys[0];
        let tx = self.a.now_ms / 1000;
        let rx = self.b.now_ms / 1000;
        let p = self
            .a
            .entry(x)
            .unwrap()
            .host
            .plane
            .protect(&ip(), tx)
            .unwrap();
        assert_eq!(
            self.b
                .entry(y)
                .unwrap()
                .host
                .plane
                .unprotect(&p, rx)
                .unwrap(),
            ip()
        );
        p
    }
}

fn ip() -> [u8; 28] {
    [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 1, 0, 1, 0, 1, 0, 53, 0, 8, 0, 0,
    ]
}

#[test]
fn fair_blocked_output_stale_work_and_isolation() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    assert!(l.a.command(x, Command::Ping).is_err());
    let (u, v) = l.keys[1];
    for k in [x, u] {
        l.a.command(k, Command::Start).unwrap()
    }
    assert_eq!(l.a.step(0), Ok(Some(x)));
    assert_eq!(l.a.step(0), Ok(Some(u)));
    let mut saved = vec![];
    assert!(
        !l.a.send(x, |p| {
            saved = p.to_vec();
            false
        })
        .unwrap()
    );
    l.pump(1, 0);
    assert!(l.b.entry(v).unwrap().peer.established());
    assert!(!l.a.entry(x).unwrap().peer.established());
    assert_eq!(take(&mut l.a, x).unwrap(), saved);
    assert!(
        l.b.packet(y, c.peers[1].remote, c.peers[1].local, &saved)
            .is_err()
    );
    put(&mut l.b, y, &saved);
    l.pump(0, 0);
    assert!(l.a.command(x, Command::Start).is_err());
    let p = l.esp();
    assert!(l.b.entry(v).unwrap().host.plane.unprotect(&p, 0).is_err());
    assert!(l.a.entry(u).unwrap().host.plane.protect(&ip(), 0).is_err());
    let mut other = ip();
    other[17] = 2;
    let seal = l.a.entry(u).unwrap().host.plane.protect(&other, 0).unwrap();
    assert_eq!(
        l.b.entry(v)
            .unwrap()
            .host
            .plane
            .unprotect(&seal, 0)
            .unwrap(),
        other
    );
    // Old exchange timer must not emit another INIT or disturb the SAD.
    assert!(l.a.entry(x).unwrap().host.exchange.is_some());
    for _ in 0..2 {
        assert!(l.a.step(5000).unwrap().is_some());
    }
    assert!(take(&mut l.a, x).is_none());
    l.esp();
    l.a.remove(x).unwrap();
    l.b.remove(y).unwrap();
    let (new, _) = add(&mut l.a, &mut l.b, 0);
    assert_ne!(x, new);
    assert!(l.a.command(x, Command::Delete).is_err());
    assert!(l.a.send(x, |_| true).is_err());
    assert!(l.a.step(4000).is_err());
    assert!(l.a.entry(u).unwrap().peer.established());
}

#[test]
fn both_rekeys_and_duplicate_old_delete() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    l.run(Command::Start);
    assert_eq!(
        l.a.entry(x).unwrap().host.trace,
        ["stage", "installed", "activate", "activated"]
    );
    let first = l.esp();
    l.run(Command::RekeyChild);
    let second = l.esp();
    assert_ne!(first[..4], second[..4]);
    assert_eq!(
        &l.a.entry(x).unwrap().host.trace[4..],
        ["stage", "installed", "activate", "activated", "delete"]
    );
    let old = l.a.entry(x).unwrap().peer.spis();
    l.a.command(x, Command::RekeyIke).unwrap();
    let mut delete = None;
    for _ in 0..32 {
        l.a.step(0).unwrap();
        l.b.step(0).unwrap();
        if let Some(p) = take(&mut l.a, x) {
            if p[18] == 37 {
                delete = Some(p.clone())
            }
            put(&mut l.b, y, &p);
        }
        if let Some(p) = take(&mut l.b, y) {
            if let Some(request) = &delete {
                put(&mut l.b, y, request);
                l.b.step(0).unwrap();
                assert_eq!(take(&mut l.b, y).unwrap(), p);
                put(&mut l.a, x, &p);
                break;
            }
            put(&mut l.a, x, &p);
        }
    }
    assert!(delete.is_some());
    l.pump(0, 0);
    let new = l.a.entry(x).unwrap().peer.spis();
    assert_ne!(new, old);
    assert_eq!(new, l.b.entry(y).unwrap().peer.spis());
    l.esp();
}

#[test]
fn stage_capacity_and_activation_rollback() {
    for full in [true, false] {
        let (c, d) = (config(), mirror());
        let mut l = Lab::new(&c, &d);
        let (x, _) = l.keys[0];
        if full {
            l.a.entry(x).unwrap().host.plane = Plane::with_capacity(RustCrypto, 1).unwrap()
        }
        l.run(Command::Start);
        let old = l.esp();
        l.a.entry(x).unwrap().host.fail_activation = !full;
        l.run(Command::RekeyChild);
        let h = &l.a.entry(x).unwrap().host;
        if full {
            assert_eq!(&h.trace[4..], ["stage", "rejected"])
        } else {
            assert_eq!(
                &h.trace[4..],
                ["stage", "installed", "activate", "rollback", "delete"]
            )
        }
        assert_eq!(old[..4], l.esp()[..4]);
    }
}

#[test]
#[cfg(panic = "unwind")]
fn interrupted_delete_is_retried_before_io() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    l.run(Command::Start);
    l.b.entry(y).unwrap().host.interrupt_delete = true;
    l.a.command(x, Command::Delete).unwrap();
    l.a.step(0).unwrap();
    put(&mut l.b, y, &take(&mut l.a, x).unwrap());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l.b.step(0)));
    assert!(result.is_err());
    assert!(l.b.send(y, |_| true).is_err());
    assert_eq!(l.b.step(0), Ok(Some(y)));
    let h = &mut l.b.entry(y).unwrap().host;
    assert!(h.closed);
    assert_eq!(&h.trace[4..], ["delete", "delete"]);
    let mut reverse = ip();
    reverse[13] = 1;
    reverse[17] = 0;
    assert!(h.plane.protect(&reverse, 0).is_err());
    l.pump(0, 0);
    assert!(l.a.entry(x).unwrap().host.closed);
}

#[test]
fn admission_queue_and_timer_bounds() {
    let mut c = config();
    c.limits.buffer_bytes = 1;
    assert!(Registry::new(&c).is_err());
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    l.a.command(x, Command::Start).unwrap();
    l.a.step(0).unwrap();
    let init = take(&mut l.a, x).unwrap();
    for _ in 0..d.limits.queue_per_peer {
        put(&mut l.b, y, &init)
    }
    assert!(
        l.b.packet(y, d.peers[0].local, d.peers[0].remote, &init)
            .is_err()
    );
    let mut wrong = init.clone();
    wrong[0] ^= 1;
    l.b.step(0).unwrap();
    assert!(
        l.b.packet(y, d.peers[0].local, d.peers[0].remote, &wrong)
            .is_err()
    );
    l.a.command(x, Command::RekeyChild).unwrap();
    assert!(l.a.command(x, Command::RekeyIke).is_err());
    l.a.command(x, Command::Delete).unwrap();
    assert!(l.a.command(x, Command::Delete).is_err());
    let t = l.a.entry(x).unwrap().host.exchange.unwrap();
    l.a.entry(x).unwrap().host.fragment = Some(Timer {
        due: 1,
        token: t.token,
    });
    assert_eq!(l.a.step(1), Ok(Some(x)));
    assert!(l.a.entry(x).unwrap().host.exchange.is_some());
}

#[test]
fn expiry_reenters_control_plane() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, _) = l.keys[0];
    l.run(Command::Start);
    let old = l.esp();
    l.pump(0, 3_000_000);
    assert_ne!(old[..4], l.esp()[..4]);
    assert!(l.a.step(7_000_000).unwrap().is_some());
    assert!(
        l.a.entry(x)
            .unwrap()
            .host
            .plane
            .protect(&ip(), 7000)
            .is_err()
    );
    assert_eq!(l.a.entry(x).unwrap().host.trace.last(), Some(&"delete"));
}

// Count cumulative requested bytes, including temporary allocations.
// No pointer or credential data is collected.
#[allow(unsafe_code)]
mod measure {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };
    thread_local! { pub(super) static TOTAL:Cell<Option<usize>>=const{Cell::new(None)}; }
    // Only enabled for a closed allocation interval from Registry::new through drop.
    #[derive(Default, Clone, Copy)]
    pub(super) struct Usage {
        pub live: usize,
        pub peak: usize,
        pub invalid: bool,
    }
    impl Usage {
        fn account(mut self, next: Option<usize>) -> Self {
            if let Some(n) = next {
                self.live = n;
                self.peak = self.peak.max(n);
            } else {
                self.invalid = true;
            }
            self
        }
    }
    thread_local! { pub(super) static LIVE: Cell<Option<Usage>> = const { Cell::new(None) }; }

    #[test]
    fn accounting_error_is_sticky() {
        let prior = std::hint::black_box(Box::new(9u64));
        LIVE.set(Some(Usage::default()));
        drop(prior);
        let other = Box::new(1u64);
        std::hint::black_box(&other);
        drop(other);
        let result = LIVE.take().unwrap();
        assert!(result.invalid);
        assert_eq!(result.live, 0);
        assert!(
            Usage::default()
                .account(Some(usize::MAX))
                .account(None)
                .invalid
        );
    }

    struct Counter;
    // SAFETY: forward the original layout and pointer unchanged. The
    // thread-local counter has a constant initializer and cannot allocate.
    unsafe impl GlobalAlloc for Counter {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = TOTAL.try_with(|c| c.set(c.get().map(|n| n.saturating_add(layout.size()))));
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                let _ = LIVE.try_with(|c| {
                    c.set(
                        c.get()
                            .map(|u| u.account(u.live.checked_add(layout.size()))),
                    )
                });
            }
            ptr
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            let _ = LIVE.try_with(|c| {
                c.set(
                    c.get()
                        .map(|u| u.account(u.live.checked_sub(layout.size()))),
                )
            });
            unsafe { System.dealloc(p, layout) }
        }
    }
    #[global_allocator]
    static COUNTER: Counter = Counter;
}

#[test]
fn admission_memory() {
    for (queue, tunnels) in [(8, 2), (256, 32)] {
        let mut c = config();
        c.limits.queue_per_peer = queue;
        c.limits.tunnels_per_peer = tunnels;
        c.limits.child_slots = 4 * tunnels;
        c.limits.buffer_bytes = 1 << 30;
        let mut policies = Vec::new();
        for (idx, peer) in c.peers.iter_mut().enumerate() {
            while peer.tunnels.len() < usize::from(tunnels) {
                let mut extra = config().peers.remove(0).tunnels.remove(0);
                extra.remote = format!("10.{}.0.0/24", idx * 32 + peer.tunnels.len() + 2);
                extra.id = format!("extra{}", peer.tunnels.len());
                peer.tunnels.push(extra);
            }
            peer.validate(&c.limits).unwrap();
            peer.add_policies(&mut policies).unwrap();
        }
        for i in 0..2 {
            c.peers[i].role = if i == 0 {
                Role::Initiator
            } else {
                Role::Responder
            };
            let mut registry = Registry::new(&c).unwrap();
            measure::TOTAL.set(Some(0));
            let t = template(&c, i);
            let key = registry.admit(i, t, EspIvPolicy::ExplicitOnly).unwrap();
            let bytes = measure::TOTAL.take().unwrap() + size_of::<Slot>();
            assert!(registry.entry(key).is_ok());
            println!(
                "slot {i} queue {queue} tunnels {tunnels} requested {bytes} allowance {}",
                c.limits.entry_budget()
            );
            assert!(bytes as u64 <= c.limits.entry_budget());
        }
    }
}

#[test]
fn bounded_stall_and_live_sibling() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, _) = l.keys[0];
    let (u, v) = l.keys[1];
    for key in [x, u] {
        l.a.command(key, Command::Start).unwrap()
    }
    l.pump(1, 0);
    assert!(!l.a.send(x, |_| false).unwrap());
    assert!(l.a.entry(u).unwrap().peer.established());
    assert_eq!(l.a.audit(u).unwrap(), (Some(Audit::ChildKeymatErased), 0));
    assert_eq!(l.a.audit(u).unwrap(), (Some(Audit::ChildActivated), 0));
    l.pump(1, MAX_BLOCKED_MS - 1);
    assert_eq!(l.a.step(MAX_BLOCKED_MS), Err("blocked output expired"));
    assert!(l.a.entry(x).is_err());
    l.a.command(u, Command::Ping).unwrap();
    l.pump(1, MAX_BLOCKED_MS);
    assert!(l.a.entry(u).unwrap().peer.established());
    assert!(l.b.entry(v).unwrap().peer.established());
}

#[test]
fn fragmented_hybrid_and_real_fragment_deadline() {
    let (mut c, mut d) = (config(), mirror());
    for cfg in [&mut c, &mut d] {
        cfg.peers[0].transport = Transport::Udp;
        cfg.peers[0].local.set_port(500);
        cfg.peers[0].remote.set_port(500);
        cfg.peers[0].profile = super::super::Profile::Hybrid;
    }
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    l.run(Command::Start);
    l.esp();
    let timer = l.b.entry(y).unwrap().host.fragment.unwrap();
    assert_eq!(timer.due, 10_000);
    l.pump(0, timer.due);
    assert!(l.b.entry(y).unwrap().host.fragment.is_none());
    assert_eq!(l.b.audit(y).unwrap(), (Some(Audit::ChildKeymatErased), 0));
    assert_eq!(l.b.audit(y).unwrap(), (Some(Audit::ChildActivated), 0));
    assert_eq!(l.b.audit(y).unwrap(), (None, 0));
    l.esp();
    l.a.command(x, Command::RekeyIke).unwrap();
    l.pump(0, timer.due);
    assert!(l.a.entry(x).unwrap().peer.established());
    l.esp();
}

#[test]
fn incomplete_flight_expires_without_activating() {
    let (mut c, mut d) = (config(), mirror());
    for cfg in [&mut c, &mut d] {
        cfg.peers[0].transport = Transport::Udp;
        cfg.peers[0].local.set_port(500);
        cfg.peers[0].remote.set_port(500);
    }
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    l.a.command(x, Command::Start).unwrap();
    l.a.step(0).unwrap();
    put(&mut l.b, y, &take(&mut l.a, x).unwrap());
    l.b.step(0).unwrap();
    put(&mut l.a, x, &take(&mut l.b, y).unwrap());
    l.a.step(0).unwrap();
    let first = take(&mut l.a, x).unwrap();
    assert_eq!(first[16], 53);
    put(&mut l.b, y, &first);
    l.b.step(0).unwrap();
    let deadline = l.b.entry(y).unwrap().host.fragment.unwrap().due;
    l.b.step(deadline).unwrap();
    assert_eq!(l.b.audit(y).unwrap(), (Some(Audit::FragmentExpired), 0));
    assert!(l.b.entry(y).unwrap().host.trace.is_empty());
    assert!(!l.b.entry(y).unwrap().peer.established());
}

#[test]
#[cfg(panic = "unwind")]
fn missing_install_ack_purges_only_its_slot() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    let (u, v) = l.keys[1];
    l.a.command(u, Command::Start).unwrap();
    l.pump(1, 0);
    l.b.entry(y).unwrap().host.interrupt_install = true;
    l.a.command(x, Command::Start).unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l.pump(0, 0)));
    assert!(panic.is_err());
    assert!(l.b.entry(y).unwrap().host.interrupted);
    assert_eq!(l.b.step(0), Err(FAILED));
    assert!(l.b.entry(y).is_err());
    assert!(l.b.entry(v).unwrap().peer.established());
}

#[test]
fn audit_overflow_and_generation_reset() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    let host = &mut l.a.entry(x).unwrap().host;
    for n in 0..35 {
        host.deliver(
            Delivery::Control(Action::Audit(Audit::ChildRejected(n))),
            None,
            0,
            &mut None,
        )
        .unwrap();
    }
    for n in 3..35 {
        assert_eq!(l.a.audit(x).unwrap(), (Some(Audit::ChildRejected(n)), 3));
    }
    assert_eq!(l.a.audit(x).unwrap(), (None, 3));
    l.a.remove(x).unwrap();
    l.b.remove(y).unwrap();
    let (next, _) = add(&mut l.a, &mut l.b, 0);
    assert_eq!(l.a.audit(x), Err(STALE));
    assert_eq!(l.a.audit(next).unwrap(), (None, 0));
}

#[test]
fn named_tunnel_lifecycle_and_collision() {
    let (mut c, mut d) = (config(), mirror());
    c.peers[0].profile = super::super::Profile::Both;
    d.peers[0].profile = super::super::Profile::Both;
    let mut l = Lab::new(&c, &d);
    let (x, y) = l.keys[0];
    let (u, _) = l.keys[1];
    l.run(Command::Start);
    let initial = l.esp();
    for (a, _) in &l.keys {
        if *a == u {
            l.a.command(u, Command::Start).unwrap()
        }
    }
    l.pump(0, 0);
    for key in [x, u] {
        l.a.create(key, "net2").unwrap()
    }
    l.pump(0, 0);
    let dest = c.peers[0].local.ip();
    let find = |r: &Registry, k: Key| {
        r.routes
            .borrow()
            .iter()
            .find(|r| r.owner == k && r.tunnel == 1)
            .unwrap()
            .spi
    };
    let old = find(&l.a, x);
    let sibling = find(&l.a, u);
    assert_eq!(l.a.inbound(dest, old), Some((x, 1)));
    assert!(l.a.create(x, "net2").is_err());
    assert!(l.a.create(x, "unknown").is_err());
    l.a.entry(x).unwrap().host.fail_activation = true;
    l.run(Command::RekeySpi(old));
    assert_eq!(find(&l.a, x), old);
    assert_eq!(initial[..4], l.esp()[..4]);
    l.a.entry(x).unwrap().host.fail_activation = false;
    l.a.command(x, Command::RekeySpi(old)).unwrap();
    l.a.command(u, Command::RekeyIke).unwrap();
    l.pump(0, 0);
    assert!(l.a.inbound(dest, old).is_none());
    assert!(l.a.command(x, Command::RekeySpi(old)).is_err());
    assert_eq!(find(&l.a, u), sibling);
    assert_eq!(initial[..4], l.esp()[..4]);
    assert!(l.b.entry(y).unwrap().host.owns(1));
    let child = usg_ipe::ike_fsm::ChildInstall {
        inbound: sibling,
        outbound: sibling,
        initiator: true,
        cipher: usg_ipe::crypto::Cipher::Aes256Gcm,
        iv: usg_ipe::ike_fsm::EspIv::Explicit,
        keymat: &usg_ipe::crypto::Secret::new(&[1; 72]),
        tsi: &template(&c, 0).tsi,
        tsr: &template(&c, 0).tsr,
    };
    assert!(!l.a.entry(x).unwrap().host.stage(child, 0, 0));
    l.a.remove(x).unwrap();
    assert_eq!(l.a.inbound(dest, sibling), Some((u, 1)));
    assert_eq!(l.a.routes.borrow().len(), 2);
}

#[path = "outer_tests.rs"]
mod outer_tests;

#[test]
fn busy_drain_finishes_exchange_before_delete() {
    let (c, d) = (config(), mirror());
    let mut l = Lab::new(&c, &d);
    l.keys.truncate(1);
    l.run(Command::Start);
    let (x, y) = l.keys[0];
    l.a.command(x, Command::RekeyChild).unwrap();
    l.a.step(1).unwrap();
    assert!(!l.a.entry(x).unwrap().peer.established());
    l.a.drain();
    assert!(l.a.entry(x).unwrap().input.delete.is_some());
    l.pump(0, 2);
    assert!(l.a.entry(x).unwrap().host.closed && l.b.entry(y).unwrap().host.closed);
    assert!(l.a.routes.borrow().is_empty() && l.b.routes.borrow().is_empty());
}

#[test]
fn constrained_path_restarts_without_changing_suite() {
    let sample = include_str!("../config/example.toml")
        .replace(":4500", ":500")
        .replace(
            "transport = \"tcp\"",
            "profile = \"both\"\ntransport = \"udp\"",
        );
    let mut high = validate(&sample).unwrap().config;
    let mut low = validate(&sample.replace("\"udp\"", "\"udp\"\nudp_budget = 1200"))
        .unwrap()
        .config;
    assert!(high.peers[0].transport == Transport::Udp && low.peers[0].transport == Transport::Tcp);
    for p in [&mut high, &mut low] {
        p.peers[1].role = Role::Initiator;
    }
    let mut remote = mirror();
    remote.peers[0].profile = super::super::Profile::Both;
    let mut previous = Lab::new(&high, &remote);
    let old = previous.keys[0].0;
    previous.a.command(old, Command::Start).unwrap();
    previous.a.step(0).unwrap();
    let first = take(&mut previous.a, old).unwrap();
    assert!(first.len() <= 2048);
    for delay in [500, 1500, 3500, 7500, 15500] {
        previous.a.step(delay).unwrap();
        assert_eq!(take(&mut previous.a, old).unwrap(), first);
    }
    previous.a.step(31500).unwrap();
    assert!(previous.a.entry(old).unwrap().host.closed);
    drop(previous);
    let mut fresh = Lab::new(&low, &remote);
    fresh.run(Command::Start);
    let p = &fresh.a.entry(fresh.keys[0].0).unwrap().peer;
    assert_ne!(p.spis().0.to_be_bytes(), first[..8]);
    assert_eq!(
        p.negotiated_groups(),
        Some(&[usg_ipe::crypto::Group::Kem1024][..])
    );
    fresh.esp();
}

#[path = "acceptance.rs"]
mod acceptance;
