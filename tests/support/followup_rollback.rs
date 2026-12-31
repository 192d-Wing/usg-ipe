//! Inject seal failures after real hybrid rekey key generation.
use super::{
    FixedEndpoint, FixedFlight, configured, fixed_esp, fixed_exchange, packet, without_allocations,
};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use usg_ipe::crypto::{Cipher, Error, Group, Prf, Provider, Result, RustCrypto, Scheme, Secret};
use usg_ipe::ike_fsm::{Action, Audit, Command, Delivery, Event, Peer};
use usg_ipe::schedule::{KexInputs, Schedule};
use usg_ipe::wire::{Payload, Payloads, encode_chain_into, notification};

#[derive(Clone, Copy)]
enum Fault {
    Error,
    Unwind,
}
#[derive(Clone, Copy)]
enum LinkFault {
    Missing,
    Duplicate,
}
#[derive(Debug)]
struct Interrupted;

// Debugger rendezvous in the reference host. The arguments are a phase and a synthetic buffer address.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn rekey_erasure_marker(phase: u32, address: usize) {
    std::hint::black_box((phase, address));
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn rekey_unwind_owner(a: usize, alen: usize, b: usize, blen: usize) {
    std::hint::black_box((a, alen, b, blen));
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn rekey_prf_input_marker(stage: usize, address: usize, length: usize) {
    std::hint::black_box((stage, address, length));
}

fn unwind_inside_owner(a: usize, alen: usize, b: usize, blen: usize) {
    rekey_unwind_owner(a, alen, b, blen);
    resume_unwind(Box::new(Interrupted));
}

type SecretSlot = (usize, usize);

#[derive(Default)]
struct Probe {
    exchange: u8,
    trace_erasure: bool,
    transitive: bool,
    inbound_open: Cell<Option<(u32, bool)>>,
    arm: Cell<Option<Fault>>,
    secret: Cell<Option<SecretSlot>>,
    finished: Cell<Option<[Option<SecretSlot>; 3]>>,
    failed_nonce: Cell<Option<u64>>,
    retry_nonce: Cell<Option<u64>>,
    link_fault: Cell<Option<LinkFault>>,
    rejected_plaintext: Cell<Option<SecretSlot>>,
    finishes: Cell<usize>,
    responses: Cell<usize>,
    identity_fault: Cell<Option<(bool, usize)>>,
    signs: Cell<usize>,
    verifies: Cell<usize>,
    finish_fault: Cell<Option<Fault>>,
    failed_output: Cell<Option<SecretSlot>>,
    responder_slots: Cell<Option<[Option<SecretSlot>; 3]>>,
    prf_fault: Cell<Option<(usize, Fault, bool)>>,
    final_reply_sealed: Cell<bool>,
    seed_width: Cell<Option<usize>>,
    prf_calls: Cell<usize>,
    sad_keys: Cell<Option<[Option<SecretSlot>; 4]>>,
    transcript_slots: Cell<Option<[Option<SecretSlot>; 4]>>,
    local_intermediate: Cell<Option<u8>>,
    local_plaintext: Cell<Option<SecretSlot>>,
}

struct FaultingProvider(Rc<Probe>);

impl FaultingProvider {
    fn witness(output: &Secret) -> SecretSlot {
        let secret = output.expose();
        assert!(!secret.is_empty() && secret.iter().any(|&byte| byte != 0));
        (secret.as_ptr().addr(), secret.len())
    }

    fn observe_secret(&self, output: &Secret) {
        if self.0.arm.get().is_some() {
            self.0.secret.set(Some(Self::witness(output)));
        }
    }
}

impl Provider for FaultingProvider {
    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        enc: bool,
        k: &[u8],
        n: &[u8; 12],
        a: &[u8],
        b: &mut [u8],
    ) -> Result<()> {
        if !enc
            && matches!(a[18], 36 | 44)
            && let Some((phase, unwind)) = self.0.inbound_open.take()
        {
            let result = RustCrypto.open_with_checkpoint(
                c,
                k,
                n,
                a,
                b,
                Some(&mut |a, alen, b, blen| {
                    if unwind {
                        unwind_inside_owner(a, alen, b, blen);
                    } else {
                        rekey_unwind_owner(a, alen, b, blen);
                    }
                }),
            );
            rekey_erasure_marker(phase + 100, 0);
            return result;
        }
        if enc && a[18] == self.0.exchange {
            let nonce = u64::from_be_bytes(n[4..].try_into().unwrap());
            if let Some(fault) = self.0.arm.take() {
                assert!(self.0.secret.get().is_some());
                self.0.failed_nonce.set(Some(nonce));
                if self.0.transitive {
                    assert!(matches!(fault, Fault::Unwind));
                    return RustCrypto.seal_with_checkpoint(
                        c,
                        k,
                        n,
                        a,
                        b,
                        Some(&mut unwind_inside_owner),
                    );
                }
                if self.0.trace_erasure {
                    rekey_erasure_marker(100, n.as_ptr().addr());
                }
                return match fault {
                    Fault::Error => Err(Error),
                    Fault::Unwind => resume_unwind(Box::new(Interrupted)),
                };
            }
        }
        if enc && self.0.failed_nonce.get().is_some() && self.0.retry_nonce.get().is_none() {
            self.0
                .retry_nonce
                .set(Some(u64::from_be_bytes(n[4..].try_into().unwrap())));
        }
        RustCrypto.aead_with_key_bytes(c, enc, k, n, a, b)?;
        if enc
            && matches!(a[18], 36 | 44)
            && (self.0.prf_fault.get().is_some() || self.0.seed_width.get().is_some())
        {
            self.0.final_reply_sealed.set(true);
        }
        if !enc && let Some(fault) = self.0.link_fault.take() {
            assert!(matches!(a[18], 36 | 44) && a[16] == 46);
            self.0
                .rejected_plaintext
                .set(Some((b.as_ptr().addr(), b.len() - 16)));
            inject_link_fault(a[28], b, fault);
        }
        Ok(())
    }

    fn respond_into(
        &self,
        g: Group,
        peer: &[u8],
        output: &mut [u8],
        shared: &mut Secret,
    ) -> Result<usize> {
        self.0.responses.set(self.0.responses.get() + 1);
        let n = RustCrypto.respond_into(g, peer, output, shared)?;
        self.observe_secret(shared);
        if let Some(mut slots) = self.0.responder_slots.get() {
            *slots.iter_mut().find(|slot| slot.is_none()).unwrap() = Some(Self::witness(shared));
            self.0.responder_slots.set(Some(slots));
        }
        Ok(n)
    }

    fn prf_into(&self, p: Prf, k: &[u8], parts: &[&[u8]], out: &mut Secret) {
        if self.0.transitive
            && let Some((0, Fault::Unwind, requires_reply)) = self.0.prf_fault.get()
        {
            assert!(!requires_reply || self.0.final_reply_sealed.get());
            self.0.prf_fault.set(None);
            RustCrypto.prf_with_checkpoint(
                p,
                k,
                &mut parts.iter().copied(),
                out,
                Some(&mut |a, len| unwind_inside_owner(a, len, 0, 0)),
            );
            unreachable!("initialized HMAC checkpoint must unwind");
        }
        let diagnostic_input = if self.0.transitive
            && self
                .0
                .prf_fault
                .get()
                .is_some_and(|(remaining, _, _)| remaining == 1)
            && parts.len() == 12
            && parts[5].len() == 32
        {
            let slice = parts[5];
            rekey_prf_input_marker(0, slice.as_ptr().addr(), slice.len());
            Some(slice)
        } else {
            None
        };
        RustCrypto.prf_into(p, k, parts, out);
        if let Some(slice) = diagnostic_input {
            rekey_prf_input_marker(1, slice.as_ptr().addr(), slice.len());
        }
        self.0.prf_calls.set(self.0.prf_calls.get() + 1);
        if parts.len() == 6
            && parts[1].len() == 24
            && let Some(mut slots) = self.0.transcript_slots.get()
        {
            let slot = Self::witness(out);
            if !slots.contains(&Some(slot)) {
                *slots.iter_mut().find(|entry| entry.is_none()).unwrap() = Some(slot);
                self.0.transcript_slots.set(Some(slots));
            }
            if Some(parts[1][19] & 0x28) == self.0.local_intermediate.get() {
                let plain = parts[5];
                assert!(plain.iter().any(|&byte| byte != 0));
                self.0
                    .local_plaintext
                    .set(Some((plain.as_ptr().addr(), plain.len())));
            }
        }

        if let Some((id, len)) = self.0.identity_fault.get()
            && parts == [&[11, 0, 0, 0, u8::from(id)][..]]
        {
            self.0.identity_fault.set(None);
            out.inline_output(len).unwrap().fill(0xa5);
        }
        if let Some(len) = self.0.seed_width.take() {
            out.inline_output(len).unwrap().fill(0xa5);
        }
        if let Some((remaining, fault, requires_reply)) = self.0.prf_fault.get() {
            if requires_reply {
                assert!(self.0.final_reply_sealed.get());
            }
            if let Some(remaining) = remaining.checked_sub(1) {
                self.0
                    .prf_fault
                    .set(Some((remaining, fault, requires_reply)));
            } else {
                self.0.prf_fault.set(None);
                if self.0.trace_erasure {
                    rekey_erasure_marker(100, out.expose().as_ptr().addr());
                }
                match fault {
                    Fault::Error => out.inline_output(1).unwrap().fill(0xa5),
                    Fault::Unwind => resume_unwind(Box::new(Interrupted)),
                }
            }
        }
    }
    fn aead(
        &self,
        c: Cipher,
        enc: bool,
        k: &Secret,
        n: &[u8; 12],
        a: &[u8],
        b: &[u8],
    ) -> Result<Vec<u8>> {
        RustCrypto.aead(c, enc, k, n, a, b)
    }
    fn aead_in_place(
        &self,
        c: Cipher,
        enc: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<()> {
        if let Some(mut keys) = self.0.sad_keys.get() {
            let slot = Self::witness(key);
            if !keys.contains(&Some(slot)) {
                *keys.iter_mut().find(|entry| entry.is_none()).unwrap() = Some(slot);
                self.0.sad_keys.set(Some(keys));
            }
        }
        RustCrypto.aead_in_place(c, enc, key, nonce, aad, body)
    }

    fn initiate_into(&self, g: Group, output: &mut [u8], private: &mut Secret) -> Result<usize> {
        let n = RustCrypto.initiate_into(g, output, private)?;
        self.observe_secret(private);
        Ok(n)
    }
    fn finish_into(
        &self,
        g: Group,
        private: &Secret,
        peer: &[u8],
        shared: &mut Secret,
    ) -> Result<()> {
        self.0.finishes.set(self.0.finishes.get() + 1);
        RustCrypto.finish_into(g, private, peer, shared)?;
        if self.0.prf_fault.get().is_some()
            || self.0.arm.get().is_some()
            || self.0.seed_width.get().is_some()
        {
            self.0.secret.set(Some(Self::witness(private)));
        }
        if let Some(fault) = self.0.finish_fault.take() {
            self.0.secret.set(Some(Self::witness(private)));
            self.0.failed_output.set(Some(Self::witness(shared)));
            return match fault {
                Fault::Error => Err(Error),
                Fault::Unwind => resume_unwind(Box::new(Interrupted)),
            };
        }
        if let Some(mut finished) = self.0.finished.get() {
            let slot = finished.iter_mut().find(|slot| slot.is_none()).unwrap();
            *slot = Some(Self::witness(shared));
            self.0.finished.set(Some(finished));
        }
        Ok(())
    }
    fn signing_key_into(&self, s: Scheme, sk: &mut Secret) -> Result<Vec<u8>> {
        RustCrypto.signing_key_into(s, sk)
    }
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> Result<Vec<u8>> {
        RustCrypto.sign(s, sk, msg)
    }
    fn sign_into(&self, s: Scheme, sk: &Secret, msg: &[u8], out: &mut [u8]) -> Result<usize> {
        self.0.signs.set(self.0.signs.get() + 1);
        RustCrypto.sign_into(s, sk, msg, out)
    }
    fn verify(&self, s: Scheme, k: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        self.0.verifies.set(self.0.verifies.get() + 1);
        RustCrypto.verify(s, k, msg, sig)
    }
}

fn case(ike: bool, target: usize, fault: Fault, witness: &mut impl FnMut(usize, usize)) {
    let probe = Rc::new(Probe {
        exchange: if target == 0 { 36 } else { 44 },
        ..Probe::default()
    });
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |i, cfg| {
            if !i {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut input, mut output) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut input,
            &mut output,
        )
    });
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let old_ike = right.peer.spis();
    input.clear();
    let command = if ike {
        Command::RekeyIke
    } else {
        Command::RekeyChild
    };
    without_allocations(|| left.handle(Event::Control(command), 2, &mut input));

    let mut round = if target == 0 { 0 } else { 1 };
    for step in 0..32 {
        output.clear();
        for bytes in input.iter().rev() {
            if step % 2 == 0 {
                if bytes[18] == probe.exchange {
                    if round == target {
                        assert_eq!(bytes[16], 46);
                        probe.arm.set(Some(fault));
                        let mut attempt = || {
                            right.peer.handle_with(packet(bytes), |_| {
                                panic!("a failed reply must not publish actions");
                            })
                        };
                        match fault {
                            Fault::Error => without_allocations(|| assert!(attempt().is_err())),
                            Fault::Unwind => {
                                assert!(matches!(catch_unwind(AssertUnwindSafe(attempt)),
                                Err(e) if e.is::<Interrupted>()))
                            }
                        }
                        let (address, length) = probe.secret.get().expect("real shared output");
                        witness(address, length);
                        assert!(probe.failed_nonce.get().is_some());
                        assert_eq!(right.peer.spis(), old_ike);
                        assert_eq!(
                            without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
                            old_child
                        );
                        if matches!(fault, Fault::Unwind) {
                            // The host abandons the interrupted peer after observing cleanup.
                            return;
                        }
                    }
                    round += 1;
                }
                without_allocations(|| right.handle(packet(bytes), 2, &mut output));
            } else {
                without_allocations(|| left.handle(packet(bytes), 2, &mut output));
            }
        }
        if output.ends.is_empty() {
            let failed = probe.failed_nonce.get().expect("failed seal");
            assert_eq!(probe.retry_nonce.get(), Some(failed + 1));
            assert!(left.peer.established() && right.peer.established());
            assert_eq!(left.peer.spis(), right.peer.spis());
            assert_eq!(right.peer.spis() != old_ike, ike);
            let child = without_allocations(|| fixed_esp(&mut left, &mut right, 3));
            assert_eq!(child == old_child, ike);
            return;
        }
        std::mem::swap(&mut input, &mut output);
    }
    panic!("rekey exchange did not finish");
}

pub(super) fn run(targets: &[usize], mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for &target in targets {
            for fault in [Fault::Error, Fault::Unwind] {
                case(ike, target, fault, &mut witness);
            }
        }
    }
}

fn initial_request(ike: bool, fault: Fault, witness: &mut impl FnMut(usize, usize)) {
    let probe = Rc::new(Probe {
        exchange: 36,
        ..Probe::default()
    });
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut input, mut output) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut input,
            &mut output,
        )
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = || {
        if ike {
            Command::RekeyIke
        } else {
            Command::RekeyChild
        }
    };

    probe.arm.set(Some(fault));
    let mut attempt = || {
        left.peer.handle_with(Event::Control(command()), |_| {
            panic!("a failed request must not publish actions");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    let (address, length) = probe.secret.get().expect("real private KEX key");
    witness(address, length);
    let failed_nonce = probe.failed_nonce.get().expect("failed request nonce");
    assert!(left.peer.established());
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(right.peer.spis(), old_ike);
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );
    if matches!(fault, Fault::Unwind) {
        // The host abandons the interrupted peer after observing cleanup.
        return;
    }

    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(command()),
            3,
            &mut input,
            &mut output,
        )
    });
    assert_eq!(probe.retry_nonce.get(), Some(failed_nonce + 1));
    assert!(left.peer.established() && right.peer.established());
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_eq!(left.peer.spis() != old_ike, ike);
    let child = without_allocations(|| fixed_esp(&mut left, &mut right, 4));
    assert_eq!(child == old_child, ike);
}

pub(super) fn run_initial_requests(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for fault in [Fault::Error, Fault::Unwind] {
            initial_request(ike, fault, &mut witness);
        }
    }
}

fn request_flight(peer: &mut Peer, event: Event<'_>, output: &mut FixedFlight) -> u64 {
    output.clear();
    let mut timer = None;
    without_allocations(|| {
        peer.handle_with(event, |action| match action {
            Delivery::Send(batch) => output.copy_batch(batch),
            Delivery::Control(Action::SetTimer { token, .. }) => {
                assert!(timer.replace(token).is_none());
            }
            _ => panic!("unexpected action before rekey completion"),
        })
        .unwrap();
    });
    assert_eq!(output.ends.len(), 1);
    timer.expect("exchange timer")
}

fn followup_request(
    ike: bool,
    target: usize,
    fault: Fault,
    witness: &mut impl FnMut(usize, usize),
) {
    let probe = Rc::new(Probe {
        exchange: 44,
        ..Probe::default()
    });
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        )
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = || {
        if ike {
            Command::RekeyIke
        } else {
            Command::RekeyChild
        }
    };

    probe.finished.set(Some([None; 3]));
    let mut previous_timer =
        request_flight(&mut left.peer, Event::Control(command()), &mut request);
    for _ in 1..target {
        request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
        previous_timer = request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    }
    let responder_timer = request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
    assert_eq!(reply.bytes[16], 46);
    probe.arm.set(Some(fault));
    let mut attempt = || {
        left.peer.handle_with(packet(&reply.bytes), |_| {
            panic!("a failed follow-up request must not publish actions");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    let failed_nonce = probe.failed_nonce.get().expect("failed follow-up nonce");
    let (address, length) = probe.secret.get().expect("next round private key");
    witness(address, length);
    let finished = probe.finished.take().unwrap();
    assert_eq!(finished.iter().flatten().count(), target);
    for (address, length) in finished.into_iter().flatten() {
        witness(address, length);
    }

    assert!(left.peer.established());
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(right.peer.spis(), old_ike);
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );
    without_allocations(|| {
        for _ in 0..6 {
            left.peer
                .handle_with(Event::Timer(previous_timer), |_| {
                    panic!("an abandoned timer must not retransmit or close the old SA");
                })
                .unwrap();
        }
    });
    assert_eq!(left.peer.spis(), old_ike);
    if matches!(fault, Fault::Unwind) {
        // The timer check is inert. The host then discards the interrupted peer.
        return;
    }

    // The responder expires its abandoned exchange before the initiator starts a new one.
    without_allocations(|| {
        right
            .peer
            .handle_with(Event::Timer(responder_timer), |_| {
                panic!("responder timeout must only expire its pending exchange");
            })
            .unwrap();
        assert!(right.peer.established());
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(command()),
            3,
            &mut request,
            &mut reply,
        );
    });
    assert_eq!(probe.retry_nonce.get(), Some(failed_nonce + 1));
    assert!(left.peer.established() && right.peer.established());
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_eq!(left.peer.spis() != old_ike, ike);
    let child = without_allocations(|| fixed_esp(&mut left, &mut right, 4));
    assert_eq!(child == old_child, ike);
}

pub(super) fn run_followup_requests(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for target in [1, 2] {
            for fault in [Fault::Error, Fault::Unwind] {
                followup_request(ike, target, fault, &mut witness);
            }
        }
    }
}

// Vary only the parser input after the fixture authenticates the real reply.
fn inject_link_fault(first: u8, body_and_tag: &mut [u8], fault: LinkFault) {
    let plain = body_and_tag.len() - 17;
    let len = plain - usize::from(body_and_tag[plain]);
    let payloads = Payloads::parse(first, &body_and_tag[..len], true).unwrap();
    let mut changed = [0; 2048];
    let split_link = [
        Payload::new(41, &[0, 0, 0x40, 0x39, 1, 2, 3, 4]),
        Payload::new(41, &[0, 0, 0x40, 0x39, 5, 6, 7, 8]),
    ];
    let encoded = match fault {
        LinkFault::Missing | LinkFault::Duplicate => encode_chain_into(
            payloads.iter().flat_map(|payload| {
                let is_link =
                    payload.kind == 41 && notification(payload.body).unwrap().code == 16441;
                match (is_link, fault) {
                    (true, LinkFault::Missing) => [None, None],
                    (true, LinkFault::Duplicate) => split_link.map(Some),
                    _ => [Some(payload), None],
                }
                .into_iter()
                .flatten()
            }),
            &mut changed,
        ),
    }
    .unwrap();
    let checked = Payloads::parse(first, &changed[..encoded], true).unwrap();
    let count = checked
        .iter()
        .filter(|p| p.kind == 41 && notification(p.body).unwrap().code == 16441)
        .count();
    assert_eq!(
        count,
        match fault {
            LinkFault::Missing => 0,
            LinkFault::Duplicate => 2,
        }
    );
    body_and_tag[..encoded].copy_from_slice(&changed[..encoded]);
    body_and_tag[encoded..plain].fill(0);
    body_and_tag[plain] = (plain - encoded).try_into().unwrap();
}

fn reject_link(ike: bool, target: usize, fault: LinkFault, witness: &mut impl FnMut(usize, usize)) {
    let probe = Rc::new(Probe::default());
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::Kem768, Group::X25519],
        false,
        |initiator, cfg| {
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply, mut retransmit) =
        (FixedFlight::new(), FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = if ike {
        Command::RekeyIke
    } else {
        Command::RekeyChild
    };
    let mut timer = request_flight(&mut left.peer, Event::Control(command), &mut request);
    for _ in 0..target {
        request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
        timer = request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    }
    reply.clear();
    without_allocations(|| right.handle(packet(&request.bytes), 2, &mut reply));
    assert_eq!(reply.ends.len(), 1);

    let finishes = probe.finishes.get();
    probe.link_fault.set(Some(fault));
    without_allocations(|| {
        assert!(
            left.peer
                .handle_with(packet(&reply.bytes), |_| {
                    panic!("rejecting a link must not publish actions");
                })
                .is_err()
        );
    });
    assert_eq!(probe.finishes.get(), finishes);
    let (address, length) = probe
        .rejected_plaintext
        .get()
        .expect("authenticated fixture input");
    witness(address, length);
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(right.peer.spis(), old_ike);
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );

    request_flight(&mut left.peer, Event::Timer(timer), &mut retransmit);
    assert_eq!(retransmit.bytes, request.bytes);
    request.clear();
    without_allocations(|| {
        left.handle(packet(&reply.bytes), 3, &mut request);
        for _ in 0..16 {
            if request.ends.is_empty() {
                return;
            }
            reply.clear();
            for bytes in request.iter() {
                right.handle(packet(bytes), 3, &mut reply);
            }
            request.clear();
            for bytes in reply.iter() {
                left.handle(packet(bytes), 3, &mut request);
            }
        }
        panic!("corrected rekey did not finish");
    });
    assert_eq!(probe.finishes.get(), finishes + 3 - target);
    assert!(left.peer.established() && right.peer.established());
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_eq!(left.peer.spis() != old_ike, ike);
    let child = without_allocations(|| fixed_esp(&mut left, &mut right, 4));
    assert_eq!(child == old_child, ike);
}

pub(super) fn run_link_rejections(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for target in [0, 1] {
            for fault in [LinkFault::Missing, LinkFault::Duplicate] {
                reject_link(ike, target, fault, &mut witness);
            }
        }
    }
}

fn inbound_finish(ike: bool, round: usize, fault: Fault, witness: &mut impl FnMut(usize, usize)) {
    let probe = Rc::new(Probe::default());
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = || {
        if ike {
            Command::RekeyIke
        } else {
            Command::RekeyChild
        }
    };

    probe.finished.set(Some([None; 3]));
    let mut timer = request_flight(&mut left.peer, Event::Control(command()), &mut request);
    for _ in 0..round {
        request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
        timer = request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    }
    let final_round = round == 2;
    let responder_timer = if final_round {
        reply.clear();
        without_allocations(|| right.handle(packet(&request.bytes), 2, &mut reply));
        None
    } else {
        Some(request_flight(
            &mut right.peer,
            packet(&request.bytes),
            &mut reply,
        ))
    };
    assert_eq!(reply.ends.len(), 1);
    let response_id = u32::from_be_bytes(reply.bytes[20..24].try_into().unwrap());
    probe.finish_fault.set(Some(fault));
    let mut attempt = || {
        left.peer.handle_with(packet(&reply.bytes), |_| {
            panic!("a failed KEX completion must not publish actions");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    let finished = probe.finished.take().unwrap();
    assert_eq!(finished.iter().flatten().count(), round);
    for (address, length) in finished.into_iter().flatten().chain([
        probe.secret.get().expect("current private key"),
        probe
            .failed_output
            .get()
            .expect("provider output before failure"),
    ]) {
        witness(address, length);
    }
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(right.peer.spis(), old_ike);
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );
    without_allocations(|| {
        left.peer
            .handle_with(Event::Timer(timer), |_| panic!("stale request timer"))
            .unwrap();
    });
    assert_eq!(left.peer.established(), !final_round);
    if matches!(fault, Fault::Unwind) {
        return;
    }
    if let Some(responder_timer) = responder_timer {
        without_allocations(|| {
            right
                .peer
                .handle_with(Event::Timer(responder_timer), |_| {
                    panic!("responder timeout must only expire the pending exchange");
                })
                .unwrap();
        });
        request_flight(&mut left.peer, Event::Control(command()), &mut request);
        assert_eq!(
            u32::from_be_bytes(request.bytes[20..24].try_into().unwrap()),
            response_id + 1
        );
    } else {
        without_allocations(|| {
            assert!(
                left.peer
                    .handle_with(Event::Control(command()), |_| {
                        panic!("final round failure must leave IKE paused");
                    })
                    .is_err()
            );
            let mut closed = false;
            left.peer
                .handle_with(Event::Control(Command::Delete), |action| match action {
                    Delivery::Control(Action::DeleteChildSa(_)) => (),
                    Delivery::Control(Action::Closed) => closed = true,
                    _ => panic!("local teardown must not send a retirement packet"),
                })
                .unwrap();
            assert!(closed);
        });
    }
}

pub(super) fn run_inbound_finish(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for round in 0..3 {
            for fault in [Fault::Error, Fault::Unwind] {
                inbound_finish(ike, round, fault, &mut witness);
            }
        }
    }
}

fn final_rekey_derivation(
    ike: bool,
    fault: Fault,
    invalid_seed: Option<(Prf, usize)>,
    phase: u32,
    witness: &mut impl FnMut(usize, usize),
) {
    let probe = Rc::new(Probe {
        trace_erasure: (1..=16).contains(&phase),
        transitive: phase >= 21,
        ..Probe::default()
    });
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            if let Some((prf, _)) = invalid_seed {
                cfg.prf = prf;
            } else if (9..=16).contains(&phase) || phase >= 27 {
                cfg.prf = Prf::Sha512;
            }
            if !initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    let old_ike = right.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = || {
        if ike {
            Command::RekeyIke
        } else {
            Command::RekeyChild
        }
    };

    probe.responder_slots.set(Some([None; 3]));
    request_flight(&mut left.peer, Event::Control(command()), &mut request);
    request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
    request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    let previous_request = request.bytes.clone();
    let timer = request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
    let previous_reply = reply.bytes.clone();
    request_flight(&mut left.peer, packet(&reply.bytes), &mut request);

    let calls = probe.prf_calls.get();
    if let Some((_, len)) = invalid_seed {
        probe.seed_width.set(Some(len));
    } else {
        // Fail after one successful expansion block, plus SKEYSEED for IKE rekey.
        probe
            .prf_fault
            .set(Some((1 + usize::from(ike), fault, true)));
    }
    if phase != 0 {
        rekey_erasure_marker(phase, 0);
    }
    let mut attempt = || {
        right.peer.handle_with(packet(&request.bytes), |_| {
            panic!("failed derivation must not publish a reply, timer, or install");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    if phase != 0 {
        rekey_erasure_marker(if phase >= 21 { phase + 100 } else { 101 }, 0);
    }
    assert!(probe.final_reply_sealed.get());
    assert_seed_rejected(&probe, calls, invalid_seed);
    assert!(probe.prf_fault.get().is_none());
    for slot in probe.responder_slots.take().unwrap() {
        let (address, length) = slot.expect("real shared output for each round");
        witness(address, length);
    }
    assert!(right.peer.established());
    assert_eq!(right.peer.spis(), old_ike);
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );
    without_allocations(|| {
        right
            .peer
            .handle_with(Event::Timer(timer), |_| panic!("stale follow-up timer"))
            .unwrap();
    });

    let mut check_cached = || {
        let mut count = 0;
        right
            .peer
            .handle_with(packet(&previous_request), |action| {
                let Delivery::Send(batch) = action else {
                    panic!("expected cached reply");
                };
                count += 1;
                assert_eq!(batch.iter().len(), 1);
                assert_eq!(batch.get(0).unwrap(), previous_reply);
            })
            .unwrap();
        assert_eq!(count, 1);
    };
    if matches!(fault, Fault::Unwind) {
        check_cached();
        return;
    }
    without_allocations(check_cached);

    // A repeated final request gets STATE_NOT_FOUND, then a new rekey can proceed.
    reply.clear();
    without_allocations(|| {
        let mut missing = false;
        right
            .peer
            .handle_with(packet(&request.bytes), |action| match action {
                Delivery::Send(batch) => reply.copy_batch(batch),
                Delivery::Control(Action::Audit(Audit::StateNotFound)) => missing = true,
                _ => panic!("unexpected action for an abandoned rekey request"),
            })
            .unwrap();
        assert_eq!(reply.ends.len(), 1);
        assert!(missing);
        missing = false;
        left.peer
            .handle_with(packet(&reply.bytes), |action| match action {
                Delivery::Control(Action::Audit(Audit::StateNotFound)) => missing = true,
                _ => panic!("unexpected recovery action for the initiator"),
            })
            .unwrap();
        assert!(missing);
        assert!(left.peer.established() && right.peer.established());
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(command()),
            4,
            &mut request,
            &mut reply,
        );
    });
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_eq!(left.peer.spis() != old_ike, ike);
    let child = without_allocations(|| fixed_esp(&mut left, &mut right, 5));
    assert_eq!(child == old_child, ike);
}

pub(super) fn run_final_rekey_derivation(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for fault in [Fault::Error, Fault::Unwind] {
            final_rekey_derivation(ike, fault, None, 0, &mut witness);
        }
    }
}

fn initiator_final_rekey(
    ike: bool,
    seal_fault: bool,
    fault: Fault,
    invalid_seed: Option<(Prf, usize)>,
    phase: u32,
    witness: &mut impl FnMut(usize, usize),
) {
    let probe = Rc::new(Probe {
        exchange: 37,
        trace_erasure: (1..=16).contains(&phase),
        transitive: phase >= 21,
        ..Probe::default()
    });
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            if let Some((prf, _)) = invalid_seed {
                cfg.prf = prf;
            } else if (9..=16).contains(&phase) || phase >= 27 {
                cfg.prf = Prf::Sha512;
            }
            if matches!(phase, 26 | 32) {
                cfg.cipher = Cipher::ChaCha20Poly1305;
            }
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = || {
        if ike {
            Command::RekeyIke
        } else {
            Command::RekeyChild
        }
    };

    probe.finished.set(Some([None; 3]));
    let mut timer = request_flight(&mut left.peer, Event::Control(command()), &mut request);
    for _ in 0..2 {
        request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
        timer = request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    }
    reply.clear();
    without_allocations(|| right.handle(packet(&request.bytes), 2, &mut reply));
    assert_eq!(reply.ends.len(), 1);
    let calls = probe.prf_calls.get();
    if let Some((_, len)) = invalid_seed {
        probe.seed_width.set(Some(len));
    } else if seal_fault {
        assert!(ike, "only IKE rekey seals a DELETE");
        probe.arm.set(Some(fault));
    } else {
        probe
            .prf_fault
            .set(Some((1 + usize::from(ike), fault, false)));
    }
    if phase != 0 {
        rekey_erasure_marker(phase, 0);
    }
    let mut attempt = || {
        left.peer.handle_with(packet(&reply.bytes), |_| {
            panic!("a failed final response must not publish actions");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    if phase != 0 {
        rekey_erasure_marker(if phase >= 21 { phase + 100 } else { 101 }, 0);
    }
    assert!(probe.prf_fault.get().is_none());
    assert!(probe.arm.get().is_none());
    assert_seed_rejected(&probe, calls, invalid_seed);
    let finished = probe.finished.take().unwrap();
    assert_eq!(finished.iter().flatten().count(), 3);
    for (address, length) in finished.into_iter().flatten() {
        witness(address, length);
    }
    let (address, length) = probe.secret.get().expect("final private KEX key");
    witness(address, length);
    if seal_fault {
        assert!(probe.failed_nonce.get().is_some());
    }
    assert_eq!(left.peer.spis(), old_ike);
    assert_eq!(right.peer.spis(), old_ike);
    assert!(!left.peer.established());
    assert_eq!(
        without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
        old_child
    );
    let mut teardown = || {
        for _ in 0..6 {
            left.peer
                .handle_with(Event::Timer(timer), |_| panic!("stale final request timer"))
                .unwrap();
        }
        left.peer
            .handle_with(packet(&reply.bytes), |_| panic!("stale final reply"))
            .unwrap();
        assert!(
            left.peer
                .handle_with(Event::Control(command()), |_| {
                    panic!("rekey must remain paused after final response failure")
                })
                .is_err()
        );
        let mut closed = false;
        left.peer
            .handle_with(Event::Control(Command::Delete), |action| match action {
                Delivery::Control(Action::DeleteChildSa(_)) => (),
                Delivery::Control(Action::Closed) => closed = true,
                _ => panic!("local teardown must not send a retirement packet"),
            })
            .unwrap();
        assert!(closed);
    };
    match fault {
        Fault::Error => without_allocations(teardown),
        Fault::Unwind => teardown(),
    }
}

pub(super) fn run_initiator_final_rekey(mut witness: impl FnMut(usize, usize)) {
    for ike in [false, true] {
        for fault in [Fault::Error, Fault::Unwind] {
            initiator_final_rekey(ike, false, fault, None, 0, &mut witness);
        }
    }
    for fault in [Fault::Error, Fault::Unwind] {
        initiator_final_rekey(true, true, fault, None, 0, &mut witness);
    }
}

pub(super) fn run_rekey_erasure_witness(mut witness: impl FnMut(usize, usize)) {
    let mut phase = 0;
    for _ in [Prf::Sha384, Prf::Sha512] {
        for kind in 0..4 {
            for fault in [Fault::Error, Fault::Unwind] {
                phase += 1;
                match kind {
                    0 => initiator_final_rekey(false, false, fault, None, phase, &mut witness),
                    1 => initiator_final_rekey(true, true, fault, None, phase, &mut witness),
                    2 => final_rekey_derivation(false, fault, None, phase, &mut witness),
                    3 => final_rekey_derivation(true, fault, None, phase, &mut witness),
                    _ => unreachable!(),
                }
            }
        }
    }
}

fn inbound_rekey_open(cipher: Cipher, ike: bool, phase: u32, outcome: usize) {
    let probe = Rc::new(Probe::default());
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |initiator, cfg| {
            cfg.cipher = cipher;
            if initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = if ike {
        Command::RekeyIke
    } else {
        Command::RekeyChild
    };
    request_flight(&mut left.peer, Event::Control(command), &mut request);
    request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
    let established = left.peer.established();
    if outcome == 1 {
        *reply.bytes.last_mut().unwrap() ^= 1;
    }
    probe.inbound_open.set(Some((phase, outcome == 2)));
    rekey_erasure_marker(phase, 0);
    if outcome == 0 {
        request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
    } else {
        let mut attempt = || {
            left.peer.handle_with(packet(&reply.bytes), |_| {
                panic!("unauthenticated rekey published an action");
            })
        };
        if outcome == 1 {
            without_allocations(|| assert!(attempt().is_err()));
            *reply.bytes.last_mut().unwrap() ^= 1;
        } else {
            assert!(
                matches!(catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>())
            );
            rekey_erasure_marker(phase + 100, 0);
        }
        assert_eq!(left.peer.spis(), old_ike);
        assert_eq!(left.peer.established(), established);
        assert_eq!(
            without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
            old_child
        );
        if outcome == 2 {
            // Calibrate the native debugger against an allocation in the linked library.
            rekey_erasure_marker(200, phase as usize);
            drop(std::hint::black_box(Secret::new(&[0x35; 192])));
            rekey_erasure_marker(201, phase as usize);
            rekey_erasure_marker(202, phase as usize);
        }
        request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
        if outcome == 2 {
            rekey_erasure_marker(203, phase as usize);
        }
    }
    assert!(probe.inbound_open.get().is_none());
}

fn responder_rekey_open(
    cipher: Cipher,
    ike: bool,
    fragmented: bool,
    last: bool,
    phase: u32,
    outcome: usize,
) {
    let probe = Rc::new(Probe::default());
    let groups = if fragmented {
        vec![Group::Kem1024, Group::P384]
    } else {
        vec![Group::P384, Group::Kem768]
    };
    let (mut initiator, mut responder) = configured(groups, false, |is_initiator, cfg| {
        cfg.cipher = cipher;
        if !is_initiator {
            cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
        }
    });
    for peer in [&mut initiator, &mut responder] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(initiator), FixedEndpoint::new(responder));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        )
    });
    let old_ike = right.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    if fragmented {
        left.peer.datagram_limit(576).unwrap();
    }
    let command = if ike {
        Command::RekeyIke
    } else {
        Command::RekeyChild
    };
    request.clear();
    without_allocations(|| {
        left.peer
            .handle_with(Event::Control(command), |action| {
                if let Delivery::Send(batch) = action {
                    request.copy_batch(batch);
                }
            })
            .unwrap()
    });
    assert_eq!(request.ends.len() > 1, fragmented);
    let target = if last { request.ends.len() - 1 } else { 0 };
    let mut sent = 0;
    for part in request.iter().take(target) {
        right
            .peer
            .handle_with(packet(part), |action| {
                if matches!(action, Delivery::Send(_)) {
                    sent += 1;
                }
            })
            .unwrap();
    }
    assert_eq!(sent, 0);
    let mut first = request.iter().nth(target).unwrap().to_vec();
    if outcome == 1 {
        *first.last_mut().unwrap() ^= 1;
    }
    probe.inbound_open.set(Some((phase, outcome == 2)));
    rekey_erasure_marker(phase, 0);
    if outcome == 0 {
        right
            .peer
            .handle_with(packet(&first), |action| {
                if matches!(action, Delivery::Send(_)) {
                    sent += 1;
                }
            })
            .unwrap();
    } else {
        let mut attempt = || {
            right.peer.handle_with(packet(&first), |_| {
                panic!("unauthenticated request published an action");
            })
        };
        if outcome == 1 {
            assert!(attempt().is_err());
            *first.last_mut().unwrap() ^= 1;
        } else {
            assert!(matches!(
                catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
            ));
            rekey_erasure_marker(phase + 100, 0);
        }
        assert_eq!(right.peer.spis(), old_ike);
        assert_eq!(
            without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
            old_child
        );
        right
            .peer
            .handle_with(packet(&first), |action| {
                if matches!(action, Delivery::Send(_)) {
                    sent += 1;
                }
            })
            .unwrap();
    }
    assert!(probe.inbound_open.get().is_none());
    if fragmented {
        for part in request.iter().skip(target + 1) {
            right
                .peer
                .handle_with(packet(part), |action| {
                    if matches!(action, Delivery::Send(_)) {
                        sent += 1;
                    }
                })
                .unwrap();
        }
    }
    assert_eq!(sent, 1);
}

#[derive(Clone, Copy)]
enum RekeyInbound {
    FirstResponseFragment,
    FinalResponseFragment,
    FollowupRequest,
    FollowupResponse,
    FinalFollowupRequest,
    FinalFollowupResponse,
    FirstFollowupRequestFragment,
    LastFollowupRequestFragment,
    FirstFollowupResponseFragment,
    LastFollowupResponseFragment,
    FirstFinalFollowupRequestFragment,
    LastFinalFollowupRequestFragment,
    FirstFinalFollowupResponseFragment,
    LastFinalFollowupResponseFragment,
}

fn additional_rekey_open(
    cipher: Cipher,
    ike: bool,
    path: RekeyInbound,
    phase: u32,
    outcome: usize,
) {
    let final_followup = matches!(
        path,
        RekeyInbound::FinalFollowupRequest
            | RekeyInbound::FinalFollowupResponse
            | RekeyInbound::FirstFinalFollowupRequestFragment
            | RekeyInbound::LastFinalFollowupRequestFragment
            | RekeyInbound::FirstFinalFollowupResponseFragment
            | RekeyInbound::LastFinalFollowupResponseFragment
    );
    let fragmented_followup = matches!(
        path,
        RekeyInbound::FirstFollowupRequestFragment
            | RekeyInbound::LastFollowupRequestFragment
            | RekeyInbound::FirstFollowupResponseFragment
            | RekeyInbound::LastFollowupResponseFragment
            | RekeyInbound::FirstFinalFollowupRequestFragment
            | RekeyInbound::LastFinalFollowupRequestFragment
            | RekeyInbound::FirstFinalFollowupResponseFragment
            | RekeyInbound::LastFinalFollowupResponseFragment
    );
    let followup = final_followup
        || fragmented_followup
        || matches!(
            path,
            RekeyInbound::FollowupRequest | RekeyInbound::FollowupResponse
        );
    let to_initiator = !matches!(
        path,
        RekeyInbound::FollowupRequest
            | RekeyInbound::FinalFollowupRequest
            | RekeyInbound::FirstFollowupRequestFragment
            | RekeyInbound::LastFollowupRequestFragment
            | RekeyInbound::FirstFinalFollowupRequestFragment
            | RekeyInbound::LastFinalFollowupRequestFragment
    );
    let groups = if fragmented_followup && !final_followup {
        vec![Group::P384, Group::Kem1024, Group::Kem768]
    } else if followup {
        vec![Group::P384, Group::X25519, Group::Kem768]
    } else {
        vec![Group::Kem1024, Group::P384]
    };
    let probe = Rc::new(Probe::default());
    let (mut a, mut b) = configured(groups, false, |initiator, cfg| {
        cfg.cipher = cipher;
        if initiator == to_initiator {
            cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
        }
    });
    for peer in [&mut a, &mut b] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut left, mut right) = (FixedEndpoint::new(a), FixedEndpoint::new(b));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        )
    });
    let old_ike = left.peer.spis();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let command = if ike {
        Command::RekeyIke
    } else {
        Command::RekeyChild
    };
    request_flight(&mut left.peer, Event::Control(command), &mut request);
    if followup {
        request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
        if fragmented_followup && !final_followup && !to_initiator {
            left.peer.datagram_limit(576).unwrap();
        }
        if fragmented_followup && !final_followup {
            request.clear();
            left.handle(packet(&reply.bytes), 1, &mut request);
        } else {
            request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
        }
        if final_followup {
            request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
            if fragmented_followup && !to_initiator {
                left.peer.datagram_limit(576).unwrap();
                request.clear();
                left.handle(packet(&reply.bytes), 1, &mut request);
            } else {
                request_flight(&mut left.peer, packet(&reply.bytes), &mut request);
            }
        }
        if to_initiator {
            if fragmented_followup || final_followup {
                if fragmented_followup {
                    right.peer.datagram_limit(576).unwrap();
                }
                reply.clear();
                for part in request.iter() {
                    right.handle(packet(part), 1, &mut reply);
                }
            } else {
                request_flight(&mut right.peer, packet(&request.bytes), &mut reply);
            }
        }
    } else {
        right.peer.datagram_limit(576).unwrap();
        reply.clear();
        right.handle(packet(&request.bytes), 1, &mut reply);
    }

    let input = if to_initiator { &reply } else { &request };
    let target = if matches!(
        path,
        RekeyInbound::FinalResponseFragment
            | RekeyInbound::LastFollowupRequestFragment
            | RekeyInbound::LastFollowupResponseFragment
            | RekeyInbound::LastFinalFollowupRequestFragment
            | RekeyInbound::LastFinalFollowupResponseFragment
    ) {
        input.ends.len() - 1
    } else {
        0
    };
    let fragmented = !followup || fragmented_followup;
    assert_eq!(input.ends.len() > 1, fragmented);
    assert!(
        input.iter().all(|p| p[18] == if followup { 44 } else { 36 }
            && p[16] == if fragmented { 53 } else { 46 })
    );
    fn peer<'a>(
        to_initiator: bool,
        left: &'a mut FixedEndpoint,
        right: &'a mut FixedEndpoint,
    ) -> &'a mut Peer {
        if to_initiator {
            &mut left.peer
        } else {
            &mut right.peer
        }
    }
    let mut sends = 0;
    let mut installs = 0;
    for part in input.iter().take(target) {
        peer(to_initiator, &mut left, &mut right)
            .handle_with(packet(part), |action| {
                assert!(!matches!(action, Delivery::Send(_)));
            })
            .unwrap();
    }
    let mut datagram = input.iter().nth(target).unwrap().to_vec();
    if outcome == 1 {
        *datagram.last_mut().unwrap() ^= 1;
    }
    probe.inbound_open.set(Some((phase, outcome == 2)));
    rekey_erasure_marker(phase, 0);
    if outcome != 0 {
        let attempt = || {
            peer(to_initiator, &mut left, &mut right).handle_with(packet(&datagram), |_| {
                panic!("failed inbound authentication published an action");
            })
        };
        if outcome == 1 {
            assert!(without_allocations(attempt).is_err());
            *datagram.last_mut().unwrap() ^= 1;
        } else {
            assert!(
                matches!(catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>())
            );
            rekey_erasure_marker(phase + 100, 0);
        }
        assert_eq!(left.peer.spis(), old_ike);
        assert_eq!(right.peer.spis(), old_ike);
        assert_eq!(
            without_allocations(|| fixed_esp(&mut left, &mut right, 2)),
            old_child
        );
    }
    for (index, part) in std::iter::once(datagram.as_slice())
        .chain(input.iter().skip(target + 1))
        .enumerate()
    {
        let complete = target + index + 1 == input.ends.len();
        without_allocations(|| {
            peer(to_initiator, &mut left, &mut right)
                .handle_with(packet(part), |action| match action {
                    Delivery::Send(batch) => {
                        assert!(complete);
                        let exchange = if final_followup && to_initiator {
                            37
                        } else {
                            44
                        };
                        assert!(batch.iter().all(|p| p[18] == exchange));
                        sends += 1;
                    }
                    Delivery::Install(_) => {
                        assert!(complete);
                        installs += 1;
                    }
                    _ => (),
                })
                .unwrap()
        });
    }
    assert!(probe.inbound_open.get().is_none());
    assert_eq!(installs, usize::from(final_followup && !ike));
    assert_eq!(sends, usize::from(!final_followup || ike));
}

pub(super) fn run_transitive_unwind(mut witness: impl FnMut(usize, usize)) {
    for base in [21, 27] {
        for case in 0..6 {
            let phase = base + case;
            match case {
                0 | 1 => initiator_final_rekey(
                    case == 1,
                    false,
                    Fault::Unwind,
                    None,
                    phase,
                    &mut witness,
                ),
                2 | 3 => {
                    final_rekey_derivation(case == 3, Fault::Unwind, None, phase, &mut witness)
                }
                4 | 5 => {
                    initiator_final_rekey(true, true, Fault::Unwind, None, phase, &mut witness)
                }
                _ => unreachable!(),
            }
        }
    }
    let mut phase = 33;
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for outcome in 0..3 {
                inbound_rekey_open(cipher, ike, phase, outcome);
                phase += 1;
            }
        }
    }
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for fragmented in [false, true] {
                for outcome in 0..3 {
                    responder_rekey_open(cipher, ike, fragmented, false, phase, outcome);
                    phase += 1;
                }
            }
        }
    }
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for outcome in 0..3 {
                responder_rekey_open(cipher, ike, true, true, phase, outcome);
                phase += 1;
            }
        }
    }
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for path in [
                RekeyInbound::FirstResponseFragment,
                RekeyInbound::FinalResponseFragment,
                RekeyInbound::FollowupRequest,
                RekeyInbound::FollowupResponse,
            ] {
                for outcome in 0..3 {
                    additional_rekey_open(cipher, ike, path, phase, outcome);
                    phase += 1;
                }
            }
        }
    }
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for path in [
                RekeyInbound::FinalFollowupRequest,
                RekeyInbound::FinalFollowupResponse,
            ] {
                for outcome in 0..3 {
                    additional_rekey_open(cipher, ike, path, phase, outcome);
                    phase += 1;
                }
            }
        }
    }
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for ike in [false, true] {
            for path in [
                RekeyInbound::FirstFollowupRequestFragment,
                RekeyInbound::LastFollowupRequestFragment,
                RekeyInbound::FirstFollowupResponseFragment,
                RekeyInbound::LastFollowupResponseFragment,
                RekeyInbound::FirstFinalFollowupRequestFragment,
                RekeyInbound::LastFinalFollowupRequestFragment,
                RekeyInbound::FirstFinalFollowupResponseFragment,
                RekeyInbound::LastFinalFollowupResponseFragment,
            ] {
                for outcome in 0..3 {
                    additional_rekey_open(cipher, ike, path, phase, outcome);
                    phase += 1;
                }
            }
        }
    }
}

#[cfg(panic = "unwind")]
pub(super) fn run_child_delete_unwind(mut witness: impl FnMut(usize, usize)) {
    for interruption in [None, Some(false), Some(true)] {
        child_delete_case(interruption, &mut witness);
    }
}

#[cfg(panic = "unwind")]
fn child_delete_case(interruption: Option<bool>, witness: &mut impl FnMut(usize, usize)) {
    use super::{LIMITS, ip};
    let probe = Rc::new(Probe::default());
    probe.sad_keys.set(Some([None; 4]));
    let (left, right) = configured(vec![Group::P384, Group::Kem768], false, |_, _| {});
    let mut left = FixedEndpoint::with_provider(left, FaultingProvider(Rc::new(Probe::default())));
    let mut right = FixedEndpoint::with_provider(right, FaultingProvider(Rc::clone(&probe)));
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    let mut old_packets = [([0; 128], 0); 2];
    let mut spis = [0; 2];
    for (index, command) in [Command::Start, Command::CreateChild]
        .into_iter()
        .enumerate()
    {
        without_allocations(|| {
            fixed_exchange(
                &mut left,
                &mut right,
                Event::Control(command),
                1,
                &mut request,
                &mut reply,
            )
        });
        let mut esp = [0; 128];
        let mut plain = [0; 128];
        let len = right.plane.protect_into(&ip(2, 1), 2, &mut esp).unwrap();
        left.plane
            .unprotect_into(&esp[..len], 2, &mut plain)
            .unwrap();
        let len = left.plane.protect_into(&ip(1, 2), 2, &mut esp).unwrap();
        right
            .plane
            .unprotect_into(&esp[..len], 2, &mut plain)
            .unwrap();
        let (esp, len) = &mut old_packets[index];
        *len = left.plane.protect_into(&ip(1, 2), 2, esp).unwrap();
        spis[index] = u32::from_be_bytes(esp[..4].try_into().unwrap());
    }
    assert_ne!(spis[0], spis[1]);
    let keys = probe.sad_keys.take().unwrap().map(Option::unwrap);
    request_flight(
        &mut left.peer,
        Event::Control(Command::Delete),
        &mut request,
    );

    let mut interrupted = None;
    let mut deleted = [None; 2];
    let mut closed = false;
    let mut deliver = |event, fault| {
        right.peer.handle_with(event, |action| match action {
            Delivery::Send(_) => assert!(interrupted.is_none()),
            Delivery::Control(Action::DeleteChildSa(spi)) => {
                if let Some(after) = fault {
                    interrupted = Some(spi);
                    if after {
                        right
                            .plane
                            .apply(Action::DeleteChildSa(spi), 3, LIMITS)
                            .unwrap();
                    }
                    resume_unwind(Box::new(Interrupted));
                }
                if deleted == [None; 2]
                    && let Some(previous) = interrupted
                {
                    assert_eq!(spi, previous);
                }
                let index = spis.iter().position(|&expected| expected == spi).unwrap();
                assert!(deleted[index].replace(spi).is_none());
                right
                    .plane
                    .apply(Action::DeleteChildSa(spi), 3, LIMITS)
                    .unwrap();
            }
            Delivery::Control(Action::Closed) => {
                assert_eq!(deleted, spis.map(Some));
                closed = true;
            }
            _ => panic!("unexpected teardown action"),
        })
    };
    if interruption.is_some() {
        let failed = catch_unwind(AssertUnwindSafe(|| {
            deliver(packet(&request.bytes), interruption)
        }));
        assert!(matches!(failed, Err(e) if e.is::<Interrupted>()));
        // A repeated idempotent delete also covers unwind after Plane::apply.
        deliver(Event::Control(Command::Delete), None).unwrap();
        assert!(spis.contains(&interrupted.unwrap()));
    } else {
        without_allocations(|| deliver(packet(&request.bytes), None).unwrap());
    }
    assert!(closed);
    assert!(!right.peer.established());
    assert!(
        right
            .peer
            .handle_with(Event::Control(Command::Delete), |_| {
                panic!("a completed teardown must not publish again");
            })
            .is_err()
    );
    for (address, len) in keys {
        witness(address, len);
    }
    let mut scratch = [0; 128];
    assert!(
        right
            .plane
            .protect_into(&ip(2, 1), 4, &mut scratch)
            .is_err()
    );
    for (esp, len) in old_packets {
        assert!(
            right
                .plane
                .unprotect_into(&esp[..len], 4, &mut scratch)
                .is_err()
        );
    }
}

fn assert_seed_rejected(probe: &Probe, calls: usize, invalid_seed: Option<(Prf, usize)>) {
    if invalid_seed.is_some() {
        assert_eq!(probe.seed_width.get(), None);
        assert_eq!(
            probe.prf_calls.get(),
            calls + 1,
            "expansion ran after an invalid seed"
        );
    }
}

fn invalid_widths(width: usize) -> [usize; 3] {
    [0, width - 1, width + 1]
}

fn test_initial_and_stir(schedule: &Schedule<'_>, probe: &Probe, width: usize) {
    let shared = Secret::new(&[0x55; 48]);
    let old = schedule.initial(&shared).unwrap();
    assert_eq!(old.d.expose().len(), width);
    assert_eq!(
        schedule.stir(&old, &shared).unwrap().d.expose().len(),
        width
    );
    for len in invalid_widths(width) {
        let calls = probe.prf_calls.get();
        probe.seed_width.set(Some(len));
        assert!(schedule.initial(&shared).is_err());
        assert_seed_rejected(probe, calls, Some((schedule.prf, len)));
        let calls = probe.prf_calls.get();
        probe.seed_width.set(Some(len));
        assert!(schedule.stir(&old, &shared).is_err());
        assert_seed_rejected(probe, calls, Some((schedule.prf, len)));
    }
}

fn test_mixed_rekey(schedule: &Schedule<'_>, probe: &Probe, new_width: usize) {
    let shared = [0x77; 48];
    let inputs = || {
        let mut input = KexInputs::new(1).unwrap();
        input
            .slot(0)
            .unwrap()
            .inline_output(shared.len())
            .unwrap()
            .copy_from_slice(&shared);
        input
    };
    for (old_prf, old_width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
        let old_d = Secret::new(&[0x66; 64][..old_width]);
        let keys = schedule.rekey(old_prf, &old_d, inputs()).unwrap();
        let mut seed = Secret::empty();
        RustCrypto.prf_into(
            old_prf,
            old_d.expose(),
            &[&shared, schedule.ni, schedule.nr],
            &mut seed,
        );
        let mut expected_d = Secret::empty();
        RustCrypto.prf_into(
            schedule.prf,
            seed.expose(),
            &[
                schedule.ni,
                schedule.nr,
                &schedule.spi_i.to_be_bytes(),
                &schedule.spi_r.to_be_bytes(),
                &[1],
            ],
            &mut expected_d,
        );
        assert!(usg_ipe::crypto::matches_tag(
            keys.d.expose(),
            expected_d.expose()
        ));
        assert_eq!(keys.d.expose().len(), new_width);
        for len in invalid_widths(old_width)
            .into_iter()
            .chain((old_width != new_width).then_some(new_width))
        {
            let calls = probe.prf_calls.get();
            probe.seed_width.set(Some(len));
            assert!(schedule.rekey(old_prf, &old_d, inputs()).is_err());
            assert_seed_rejected(probe, calls, Some((old_prf, len)));
        }
    }
}

pub(super) fn run_skeyseed_width(mut witness: impl FnMut(usize, usize)) {
    for (prf, width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
        let probe = Rc::new(Probe::default());
        let provider = FaultingProvider(Rc::clone(&probe));
        let schedule = Schedule {
            provider: &provider,
            prf,
            ni: &[0x11; 32],
            nr: &[0x22; 32],
            spi_i: 3,
            spi_r: 4,
        };
        test_initial_and_stir(&schedule, &probe, width);
        test_mixed_rekey(&schedule, &probe, width);
        for len in invalid_widths(width) {
            let invalid_seed = Some((prf, len));
            final_rekey_derivation(true, Fault::Error, invalid_seed, 0, &mut witness);
            initiator_final_rekey(true, false, Fault::Error, invalid_seed, 0, &mut witness);
        }
    }
}

fn intermediate_failure(
    initiator: bool,
    round: usize,
    step: usize,
    fault: Fault,
    prf: Prf,
    witness: &mut impl FnMut(usize, usize),
) {
    let probe = Rc::new(Probe::default());
    let (mut left, mut right) = configured(
        vec![Group::P384, Group::X25519, Group::Kem768],
        false,
        |is_initiator, cfg| {
            cfg.prf = prf;
            cfg.half_open_limit = 2;
            if is_initiator == initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        },
    );
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut request, mut reply, mut replay) =
        (FixedFlight::new(), FixedFlight::new(), FixedFlight::new());
    request_flight(&mut left, Event::Control(Command::Start), &mut request);
    let mut responder_timer = request_flight(&mut right, packet(&request.bytes), &mut reply);
    probe.transcript_slots.set(Some([None; 4]));
    probe
        .local_intermediate
        .set(Some(if initiator { 8 } else { 32 }));
    for _ in 0..round {
        request_flight(&mut left, packet(&reply.bytes), &mut request);
        responder_timer = request_flight(&mut right, packet(&request.bytes), &mut reply);
    }

    // Prove the prior duplicate matches the last committed reply before failure.
    let previous_request = request.bytes.clone();
    let previous_reply = reply.bytes.clone();
    without_allocations(|| {
        right
            .handle_with(packet(&previous_request), |action| {
                let Delivery::Send(batch) = action else {
                    panic!("expected a cached reply");
                };
                replay.copy_batch(batch);
            })
            .unwrap();
    });
    assert_eq!(replay.bytes, previous_reply);

    let initiator_timer = request_flight(&mut left, packet(&reply.bytes), &mut request);
    let (peer, failed_packet, previous_packet, stale_timer) = if initiator {
        request_flight(&mut right, packet(&request.bytes), &mut reply);
        (&mut left, &reply.bytes, &previous_reply, initiator_timer)
    } else {
        (
            &mut right,
            &request.bytes,
            &previous_request,
            responder_timer,
        )
    };
    assert_eq!(failed_packet[18], 43);
    let calls = probe.prf_calls.get();
    // The first two calls are directional IntAuth outputs. The third is SKEYSEED.
    probe.prf_fault.set(Some((step, fault, false)));
    let mut attempt = || {
        peer.handle_with(packet(failed_packet), |_| {
            panic!("failed intermediate round published an action");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    assert!(probe.prf_fault.get().is_none());
    assert_eq!(probe.prf_calls.get(), calls + step + 1);
    let slots = probe.transcript_slots.take().unwrap();
    assert_eq!(
        slots.iter().flatten().count(),
        round * 2 + (step + 1).min(2),
        "expected a witness for each committed and attempted transcript output"
    );
    for (address, len) in slots.into_iter().flatten() {
        witness(address, len);
    }
    if let Some((address, len)) = probe.local_plaintext.take() {
        witness(address, len);
    }
    if initiator {
        let (address, len) = probe.secret.take().expect("consumed private key");
        witness(address, len);
    }
    assert_eq!(peer.spis(), (0, 0));
    assert!(!peer.established());
    without_allocations(|| {
        for event in [
            Event::Timer(stale_timer),
            packet(previous_packet),
            packet(failed_packet),
        ] {
            peer.handle_with(event, |_| {
                panic!("aborted handshake published a stale action")
            })
            .unwrap();
        }
    });
}

pub(super) fn run_intermediate_rollback(mut witness: impl FnMut(usize, usize)) {
    for prf in [Prf::Sha384, Prf::Sha512] {
        for initiator in [false, true] {
            for round in 0..2 {
                for step in 0..3 {
                    for fault in [Fault::Error, Fault::Unwind] {
                        intermediate_failure(initiator, round, step, fault, prf, &mut witness);
                    }
                }
            }
        }
    }
}

fn init_prf_failure(
    initiator: bool,
    step: usize,
    fault: Fault,
    prf: Prf,
    witness: &mut impl FnMut(usize, usize),
) {
    let probe = Rc::new(Probe::default());
    let peers = || {
        configured(vec![Group::P384, Group::Kem768], false, |role, cfg| {
            cfg.prf = prf;
            cfg.half_open_limit = 2;
            if role == initiator {
                cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
            }
        })
    };
    let (mut left, mut right) = peers();
    let (mut request, mut reply) = (FixedFlight::new(), FixedFlight::new());
    let timer = request_flight(&mut left, Event::Control(Command::Start), &mut request);
    let (peer, incoming) = if initiator {
        request_flight(&mut right, packet(&request.bytes), &mut reply);
        (&mut left, &reply.bytes)
    } else {
        (&mut right, &request.bytes)
    };
    assert_eq!(incoming[18], 34);
    let calls = probe.prf_calls.get();
    probe.prf_fault.set(Some((step, fault, false)));
    let mut attempt = || {
        peer.handle_with(packet(incoming), |_| {
            panic!("failed IKE_SA_INIT emitted an action");
        })
    };
    match fault {
        Fault::Error => without_allocations(|| assert!(attempt().is_err())),
        Fault::Unwind => assert!(matches!(
            catch_unwind(AssertUnwindSafe(attempt)), Err(e) if e.is::<Interrupted>()
        )),
    }
    assert!(probe.prf_fault.get().is_none());
    assert_eq!(probe.prf_calls.get(), calls + step + 1);
    if initiator {
        let (address, len) = probe.secret.take().expect("consumed private key");
        witness(address, len);
    }
    assert_eq!(peer.spis(), (0, 0));
    assert!(!peer.established());
    without_allocations(|| {
        for event in [Event::Timer(timer), packet(incoming)] {
            peer.handle_with(event, |_| panic!("aborted init emitted a stale action"))
                .unwrap();
        }
    });

    // The host creates a fresh pair after a terminal negotiation failure.
    let (left, right) = peers();
    let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
    without_allocations(|| {
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut request,
            &mut reply,
        );
    });
    assert!(left.peer.established() && right.peer.established());
    assert_eq!((left.installs, right.installs), (1, 1));
}

pub(super) fn run_init_prf_rollback(mut witness: impl FnMut(usize, usize)) {
    for prf in [Prf::Sha384, Prf::Sha512] {
        for initiator in [false, true] {
            // SKEYSEED or the second PRF+ block, after partial expansion.
            for step in [0, 2] {
                for fault in [Fault::Error, Fault::Unwind] {
                    init_prf_failure(initiator, step, fault, prf, &mut witness);
                }
            }
        }
    }
}

pub(super) fn run_cookie_prf_width() {
    use usg_ipe::wire::MessageView;

    for (prf, width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
        let probe = Rc::new(Probe::default());
        let (mut left, mut right) =
            configured(vec![Group::P384, Group::Kem768], false, |i, cfg| {
                cfg.prf = prf;
                if !i {
                    cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
                }
            });
        let (mut request, mut challenge) = (FixedFlight::new(), FixedFlight::new());
        request_flight(&mut left, Event::Control(Command::Start), &mut request);

        let check_bad_output = |peer: &mut Peer, bytes: &[u8]| {
            for len in [0, width - 1, width + 1] {
                let calls = probe.prf_calls.get();
                probe.seed_width.set(Some(len));
                without_allocations(|| {
                    assert!(
                        peer.handle_with(packet(bytes), |_| panic!(
                            "invalid COOKIE emitted an action"
                        ))
                        .is_err()
                    );
                });
                assert!(probe.seed_width.get().is_none());
                assert_eq!(probe.prf_calls.get(), calls + 1);
                assert_eq!(probe.responses.get(), 0);
                assert_eq!(peer.spis(), (0, 0));
            }
        };
        check_bad_output(&mut right, &request.bytes);
        without_allocations(|| {
            right
                .handle_with(packet(&request.bytes), |action| {
                    let Delivery::Send(batch) = action else {
                        panic!("expected stateless COOKIE challenge");
                    };
                    challenge.copy_batch(batch);
                })
                .unwrap();
        });
        let m = MessageView::parse(&challenge.bytes).unwrap();
        assert_eq!(m.payloads.len(), 1);
        let cookie = notification(m.payloads.first().unwrap().body).unwrap();
        assert_eq!(cookie.code, 16390);
        assert_eq!(cookie.data.len(), width);
        assert_eq!(probe.responses.get(), 0);

        request_flight(&mut left, packet(&challenge.bytes), &mut request);
        let m = MessageView::parse(&request.bytes).unwrap();
        let echoed = notification(m.payloads.first().unwrap().body).unwrap();
        assert_eq!(echoed.code, 16390);
        assert_eq!(echoed.data, cookie.data);
        check_bad_output(&mut right, &request.bytes);

        let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
        let mut output = FixedFlight::new();
        without_allocations(|| {
            fixed_exchange(
                &mut right,
                &mut left,
                packet(&request.bytes),
                0,
                &mut challenge,
                &mut output,
            );
        });
        assert!(left.peer.established() && right.peer.established());
        assert_eq!((left.installs, right.installs), (1, 1));
        assert_eq!(probe.responses.get(), 2);
    }
}

fn identity_mac_failure(prf: Prf, initiator: bool, sign: bool, len: usize) {
    let probe = Rc::new(Probe::default());
    let (mut left, mut right) = configured(vec![Group::P384, Group::Kem768], false, |i, cfg| {
        cfg.prf = prf;
        cfg.half_open_limit = 2;
        if i == initiator {
            cfg.provider = Box::new(FaultingProvider(Rc::clone(&probe)));
        }
    });
    for peer in [&mut left, &mut right] {
        peer.datagram_limit(16000).unwrap();
    }
    let (mut a, mut b) = (FixedFlight::new(), FixedFlight::new());
    let (faulty, other) = if initiator {
        (&mut left, right)
    } else {
        (&mut right, left)
    };
    let mut other = FixedEndpoint::new(other);
    probe.identity_fault.set(Some((initiator == sign, len)));

    if initiator {
        request_flight(faulty, Event::Control(Command::Start), &mut a);
    } else {
        without_allocations(|| other.handle(Event::Control(Command::Start), 0, &mut a));
    }
    without_allocations(|| {
        for dest_initiator in [false, true].into_iter().cycle().take(12) {
            b.clear();
            assert_eq!(a.ends.len(), 1);
            if dest_initiator == initiator {
                let mut rejected = false;
                let result = faulty.handle_with(packet(&a.bytes), |action| match action {
                    Delivery::Send(batch) => b.copy_batch(batch),
                    Delivery::Control(Action::SetTimer { .. } | Action::Closed) => (),
                    Delivery::Control(Action::Audit(Audit::AuthenticationFailed)) => {
                        rejected = true
                    }
                    _ => panic!("unexpected action on faulty peer"),
                });
                if probe.identity_fault.get().is_none() {
                    if initiator && sign {
                        assert!(result.is_err() && b.ends.is_empty());
                    } else {
                        assert!(result.is_ok() && rejected);
                        assert_eq!(b.ends.len(), usize::from(!initiator));
                    }
                    assert!(!faulty.established());
                    assert_eq!(probe.signs.get(), usize::from(initiator && !sign));
                    assert_eq!(probe.verifies.get(), usize::from(!initiator && sign));
                    return;
                }
                result.unwrap();
            } else {
                other.handle(packet(&a.bytes), 0, &mut b);
            }
            std::mem::swap(&mut a, &mut b);
        }
        panic!("identity PRF fault was not reached");
    });
}

pub(super) fn run_identity_mac_width() {
    for (prf, width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
        for initiator in [true, false] {
            for sign in [true, false] {
                for len in [0, width - 1, width + 1] {
                    identity_mac_failure(prf, initiator, sign, len);
                }
            }
        }

        let (left, right) = configured(vec![Group::P384, Group::Kem768], false, |_, cfg| {
            cfg.prf = prf;
            cfg.half_open_limit = 2;
        });
        let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
        let (mut a, mut b) = (FixedFlight::new(), FixedFlight::new());
        without_allocations(|| {
            fixed_exchange(
                &mut left,
                &mut right,
                Event::Control(Command::Start),
                0,
                &mut a,
                &mut b,
            );
        });
        assert!(left.peer.established() && right.peer.established());
        assert_eq!((left.installs, right.installs), (1, 1));
    }
}
