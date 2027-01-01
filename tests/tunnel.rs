pub(crate) fn reference_transitive_unwind(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_transitive_unwind(witness);
}

#[test]
fn transitive_unwind_fixture() {
    reference_transitive_unwind(|_, _| {});
}

pub(crate) fn reference_rekey_erasure_witness(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_rekey_erasure_witness(witness);
}

#[test]
fn rekey_erasure_fixture() {
    reference_rekey_erasure_witness(|_, _| {});
}

#[test]
fn auth_identity_mac_width() {
    reference_auth_identity_mac_width();
}

pub(crate) fn reference_auth_identity_mac_width() {
    followup_rollback::run_identity_mac_width();
}

#[test]
pub(crate) fn cookie_prf_width_and_retry() {
    reference_cookie_prf_width();
}

pub(crate) fn reference_cookie_prf_width() {
    followup_rollback::run_cookie_prf_width();
}

pub(crate) fn reference_init_prf_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_init_prf_rollback(witness);
}

#[test]
fn init_prf_rollback_and_fresh_negotiation() {
    reference_init_prf_rollback(|_, _| {});
}

pub(crate) fn reference_intermediate_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_intermediate_rollback(witness);
}

#[test]
fn intermediate_prf_failure_aborts_without_stale_flights() {
    reference_intermediate_rollback(|_, _| {});
}

pub(crate) fn reference_skeyseed_width(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_skeyseed_width(witness);
}

#[test]
fn rejects_invalid_skeyseed_before_prf_plus() {
    reference_skeyseed_width(|_, _| {});
}

#[cfg(panic = "unwind")]
pub(crate) fn reference_child_delete_unwind(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_child_delete_unwind(witness);
}

#[cfg(panic = "unwind")]
#[test]
fn child_delete_resumes_after_callback_unwind() {
    reference_child_delete_unwind(|_, _| {});
}

use usg_ipe::{crypto::*, ike_fsm::*, wire::*};

#[path = "support/followup_rollback.rs"]
mod followup_rollback;

pub(crate) fn reference_followup_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run(&[1, 2], witness);
}

pub(crate) fn reference_create_reply_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run(&[0], witness);
}

pub(crate) fn reference_create_request_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_initial_requests(witness);
}

pub(crate) fn reference_followup_request_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_followup_requests(witness);
}

pub(crate) fn reference_rekey_link_rejection(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_link_rejections(witness);
}

pub(crate) fn reference_inbound_kex_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_inbound_finish(witness);
}

pub(crate) fn reference_final_rekey_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_final_rekey_derivation(witness);
}

pub(crate) fn reference_initiator_final_rekey_rollback(witness: impl FnMut(usize, usize)) {
    followup_rollback::run_initiator_final_rekey(witness);
}

#[test]
fn initiator_final_rekey_rollback() {
    reference_initiator_final_rekey_rollback(|_, _| {});
}

#[test]
fn final_rekey_derivation_failure_preserves_previous_reply() {
    reference_final_rekey_rollback(|_, _| {});
}

#[test]
fn inbound_kex_failure_abandons_its_rekey() {
    reference_inbound_kex_rollback(|_, _| {});
}

#[test]
fn failed_followup_reply_rolls_back_for_retry_or_host_abort() {
    reference_followup_rollback(|_, _| {});
}

#[test]
fn failed_initial_rekey_reply_rolls_back_for_retry_or_host_abort() {
    reference_create_reply_rollback(|_, _| {});
}

#[test]
fn failed_initial_rekey_request_rolls_back_for_retry_or_host_abort() {
    reference_create_request_rollback(|_, _| {});
}

#[test]
fn failed_followup_request_abandons_the_rekey_and_disarms_the_timer() {
    reference_followup_request_rollback(|_, _| {});
}

#[test]
fn rekey_link_rejection_preserves_the_outstanding_request() {
    reference_rekey_link_rejection(|_, _| {});
}

fn pair(groups: Vec<Group>, ppk: bool) -> (Peer, Peer) {
    configured(groups, ppk, |_, _| {})
}
fn configured(
    groups: Vec<Group>,
    ppk: bool,
    modify: impl FnMut(bool, &mut Config),
) -> (Peer, Peer) {
    configured_for_scheme(groups, ppk, Scheme::Ml87, modify)
}

fn configured_for_scheme(
    groups: Vec<Group>,
    ppk: bool,
    scheme: Scheme,
    mut modify: impl FnMut(bool, &mut Config),
) -> (Peer, Peer) {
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
    let config = |i: bool| {
        let mut config = Box::new(Config {
            provider: Box::new(RustCrypto),
            cipher: Cipher::Aes256Gcm,
            prf: Prf::Sha384,
            groups: groups.clone(),
            scheme,
            signing: Secret::empty(),
            peer_key: Vec::new(),
            local_id: vec![i as u8],
            peer_id: vec![!i as u8],
            tsi: ts(1),
            tsr: ts(2),
            ppk: ppk.then(|| Ppk {
                id: b"test".to_vec(),
                key: Secret::empty(),
                mandatory: true,
            }),
            cookie_key: Secret::empty(),
            half_open_limit: 1,
        });
        config.cookie_key.inline_output(32).unwrap().fill(9);
        if let Some(ppk) = &mut config.ppk {
            ppk.key.inline_output(32).unwrap().fill(11);
        }
        config
    };
    let mut a = config(true);
    let mut b = config(false);
    b.peer_key = RustCrypto.signing_key_into(scheme, &mut a.signing).unwrap();
    a.peer_key = RustCrypto.signing_key_into(scheme, &mut b.signing).unwrap();
    modify(true, &mut a);
    modify(false, &mut b);
    (Peer::new(a, true).unwrap(), Peer::new(b, false).unwrap())
}

pub fn reference_auth_peers(prf: Prf, cipher: Cipher, provider: Box<dyn Provider>) -> (Peer, Peer) {
    let mut provider = Some(provider);
    configured_for_scheme(
        vec![Group::P384, Group::Kem1024],
        true,
        Scheme::Ml87,
        |initiator, config| {
            config.prf = prf;
            config.cipher = cipher;
            if initiator {
                config.provider = provider.take().unwrap();
            }
        },
    )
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

fn private_transport_exchange(
    start: SeparateStart,
    responder_enabled: bool,
    nat: bool,
) -> (Peer, Peer) {
    private_transport_exchange_with(start, responder_enabled, nat, |_, _| {})
}

fn private_transport_exchange_with(
    start: SeparateStart,
    responder_enabled: bool,
    nat: bool,
    modify: impl FnMut(bool, &mut Config),
) -> (Peer, Peer) {
    use std::collections::VecDeque;
    let (mut initiator, mut responder) = configured(vec![Group::Kem768], false, modify);
    let endpoint = "127.0.0.1:4500".parse().unwrap();
    let advertised = if nat {
        "127.0.0.1:4501".parse().unwrap()
    } else {
        endpoint
    };
    initiator.endpoints(advertised, endpoint);
    responder.endpoints(endpoint, endpoint);
    initiator.separate_transports(start).unwrap();
    if responder_enabled {
        responder
            .separate_transports(SeparateStart::UdpDiscovery)
            .unwrap();
    }
    let mut a_tcp = start == SeparateStart::TcpFirst;
    let mut b_tcp = false;
    let mut queue: VecDeque<_> = initiator
        .handle(Event::Control(Command::Start))
        .unwrap()
        .into_iter()
        .map(|action| (true, action))
        .collect();
    let mut child_count = 0;
    let mut init_count = 0;
    for _ in 0..100 {
        let Some((from_a, action)) = queue.pop_front() else {
            break;
        };
        match action {
            Action::ConnectTcp => {
                assert!(from_a);
                a_tcp = true;
            }
            Action::AwaitTcp => {
                assert!(!from_a);
                b_tcp = true;
            }
            Action::SendPackets(packets) => {
                for bytes in packets {
                    let tcp = if from_a { a_tcp } else { b_tcp };
                    if bytes[18] == 34 {
                        init_count += 1;
                        let message = MessageView::parse(&bytes).unwrap();
                        let notified = message.payloads.iter().any(|payload| {
                            payload.kind == 41
                                && notification(payload.body).unwrap().code
                                    == PRIVATE_SEPARATE_TRANSPORTS
                        });
                        assert_eq!(notified, from_a || responder_enabled);
                    }
                    if from_a && tcp && !b_tcp {
                        b_tcp = true;
                        if !responder_enabled {
                            responder.use_tcp();
                        }
                    }
                    let destination = if from_a {
                        &mut responder
                    } else {
                        &mut initiator
                    };
                    let next = destination
                        .handle(Event::PacketOn {
                            bytes: &bytes,
                            source: endpoint,
                            half_open: 0,
                            transport: if tcp {
                                IkeTransport::Tcp
                            } else {
                                IkeTransport::Udp
                            },
                        })
                        .unwrap();
                    queue.extend(next.into_iter().map(|action| (!from_a, action)));
                }
            }
            Action::InstallChildSa(child) => {
                child_count += 1;
                let spi = child.inbound;
                let peer = if from_a {
                    &mut initiator
                } else {
                    &mut responder
                };
                let next = peer
                    .handle(Event::Installed { spi, success: true })
                    .unwrap();
                queue.extend(next.into_iter().map(|action| (from_a, action)));
            }
            Action::ActivateChildSa(spi) => {
                let peer = if from_a {
                    &mut initiator
                } else {
                    &mut responder
                };
                let next = peer
                    .handle(Event::Activated { spi, success: true })
                    .unwrap();
                queue.extend(next.into_iter().map(|action| (from_a, action)));
            }
            Action::SetTimer { .. }
            | Action::SetFragmentTimer { .. }
            | Action::FloatTo4500
            | Action::Audit(_) => (),
            Action::DeleteChildSa(_)
            | Action::Closed
            | Action::ProbeEspUdp
            | Action::RestartCombinedTcp => panic!("unexpected teardown"),
        }
    }
    assert_eq!(init_count, 2);
    assert_eq!(child_count, 2);
    assert!(initiator.established() && responder.established());
    if responder_enabled {
        assert!(a_tcp && b_tcp);
        let expected = if nat {
            EspTransport::Udp4500
        } else {
            EspTransport::DirectIp
        };
        assert_eq!(initiator.preferred_esp_transport(), expected);
        assert_eq!(responder.preferred_esp_transport(), expected);
        assert!(
            initiator
                .handle(Event::PacketOn {
                    bytes: &[0; 28],
                    source: endpoint,
                    half_open: 0,
                    transport: IkeTransport::Udp,
                })
                .is_err()
        );
    } else {
        assert_eq!(initiator.preferred_esp_transport(), EspTransport::Tcp);
        assert!(
            responder
                .handle(Event::PacketOn {
                    bytes: &[0; 28],
                    source: endpoint,
                    half_open: 0,
                    transport: IkeTransport::Udp,
                })
                .is_err()
        );
    }
    (initiator, responder)
}

#[test]
fn private_separate_transport_udp_discovery() {
    let _ = private_transport_exchange(SeparateStart::UdpDiscovery, true, false);
}

#[test]
fn private_separate_transport_tcp_first() {
    let (mut initiator, _) = private_transport_exchange(SeparateStart::TcpFirst, true, false);
    let actions = initiator
        .handle(Event::EspReachability {
            transport: EspTransport::DirectIp,
            reachable: false,
        })
        .unwrap();
    assert!(matches!(actions.as_slice(), [Action::ProbeEspUdp]));
    assert!(
        initiator
            .handle(Event::EspReachability {
                transport: EspTransport::Udp4500,
                reachable: true,
            })
            .unwrap()
            .is_empty()
    );
    assert_eq!(initiator.preferred_esp_transport(), EspTransport::Udp4500);
}

#[test]
fn private_separate_transport_without_echo_keeps_combined_tcp() {
    let _ = private_transport_exchange(SeparateStart::TcpFirst, false, false);
}

#[test]
fn private_transport_nat_prefers_udp_esp() {
    let (initiator, responder) = private_transport_exchange(SeparateStart::TcpFirst, true, true);
    assert!(initiator.local_nat_detected());
    assert!(!responder.local_nat_detected());
}

#[test]
fn private_direct_esp_probe_success_selects_direct_ip() {
    let (mut initiator, _) = private_transport_exchange(SeparateStart::TcpFirst, true, false);
    assert!(
        initiator
            .handle(Event::EspReachability {
                transport: EspTransport::DirectIp,
                reachable: true,
            })
            .unwrap()
            .is_empty()
    );
    assert_eq!(initiator.preferred_esp_transport(), EspTransport::DirectIp);
}

#[test]
fn private_udp_failure_cannot_skip_direct_probe() {
    let (mut initiator, mut responder) =
        private_transport_exchange(SeparateStart::TcpFirst, true, false);
    assert!(
        initiator
            .handle(Event::EspReachability {
                transport: EspTransport::Udp4500,
                reachable: false,
            })
            .is_err()
    );
    assert!(initiator.established());
    assert!(
        responder
            .handle(Event::EspReachability {
                transport: EspTransport::Udp4500,
                reachable: true,
            })
            .unwrap()
            .is_empty()
    );
    assert_eq!(responder.preferred_esp_transport(), EspTransport::Udp4500);
}

#[test]
fn private_transport_fsm_start_and_probe_do_not_allocate() {
    let endpoint = "127.0.0.1:4500".parse().unwrap();
    let (mut fresh, _) = pair(vec![Group::Kem1024], false);
    fresh.endpoints(endpoint, endpoint);
    fresh.separate_transports(SeparateStart::TcpFirst).unwrap();
    without_allocations(|| {
        fresh
            .handle_with(Event::Control(Command::Start), |_| {})
            .unwrap();
    });

    let (mut established, _) = private_transport_exchange(SeparateStart::TcpFirst, true, false);
    without_allocations(|| {
        established
            .handle_with(
                Event::EspReachability {
                    transport: EspTransport::DirectIp,
                    reachable: false,
                },
                |_| {},
            )
            .unwrap();
    });
    without_allocations(|| {
        established
            .handle_with(
                Event::EspReachability {
                    transport: EspTransport::Udp4500,
                    reachable: true,
                },
                |_| {},
            )
            .unwrap();
    });
}

#[test]
fn private_esp_probe_failure_deletes_before_combined_tcp_restart() {
    let (mut initiator, mut responder) =
        private_transport_exchange(SeparateStart::TcpFirst, true, false);
    let endpoint = "127.0.0.1:4500".parse().unwrap();
    assert!(matches!(
        initiator
            .handle(Event::EspReachability {
                transport: EspTransport::DirectIp,
                reachable: false,
            })
            .unwrap()
            .as_slice(),
        [Action::ProbeEspUdp]
    ));
    let actions = initiator
        .handle(Event::EspReachability {
            transport: EspTransport::Udp4500,
            reachable: false,
        })
        .unwrap();
    let request = actions
        .iter()
        .find_map(|action| match action {
            Action::SendPackets(packets) => Some(&packets[0]),
            _ => None,
        })
        .unwrap();
    assert_eq!(request[18], 37);
    let reply = responder
        .handle(Event::PacketOn {
            bytes: request,
            source: endpoint,
            half_open: 0,
            transport: IkeTransport::Tcp,
        })
        .unwrap();
    let response = reply
        .iter()
        .find_map(|action| match action {
            Action::SendPackets(packets) => Some(&packets[0]),
            _ => None,
        })
        .unwrap();
    let closed = initiator
        .handle(Event::PacketOn {
            bytes: response,
            source: endpoint,
            half_open: 0,
            transport: IkeTransport::Tcp,
        })
        .unwrap();
    assert!(closed.iter().any(|action| matches!(action, Action::Closed)));
    assert!(
        closed
            .iter()
            .any(|action| matches!(action, Action::RestartCombinedTcp))
    );
}

struct FallbackFaultProvider(std::rc::Rc<std::cell::Cell<Option<bool>>>);

impl Provider for FallbackFaultProvider {
    fn prf_into(&self, p: Prf, key: &[u8], parts: &[&[u8]], output: &mut Secret) {
        RustCrypto.prf_into(p, key, parts, output);
    }
    fn aead(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &Secret,
        nonce: &[u8; 12],
        aad: &[u8],
        input: &[u8],
    ) -> usg_ipe::crypto::Result<Vec<u8>> {
        if encrypt && aad.len() == 12 {
            match self.0.take() {
                Some(true) => panic!("synthetic ESP seal unwind"),
                Some(false) => return Err(Error),
                None => (),
            }
        }
        RustCrypto.aead(c, encrypt, key, nonce, aad, input)
    }
    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body_and_tag: &mut [u8],
    ) -> usg_ipe::crypto::Result<()> {
        if encrypt && aad[18] == 37 {
            match self.0.take() {
                Some(true) => panic!("synthetic DELETE seal unwind"),
                Some(false) => return Err(Error),
                None => (),
            }
        }
        RustCrypto.aead_with_key_bytes(c, encrypt, key, nonce, aad, body_and_tag)
    }
    fn initiate_into(
        &self,
        g: Group,
        output: &mut [u8],
        private: &mut Secret,
    ) -> usg_ipe::crypto::Result<usize> {
        RustCrypto.initiate_into(g, output, private)
    }
    fn respond_into(
        &self,
        g: Group,
        peer: &[u8],
        output: &mut [u8],
        shared: &mut Secret,
    ) -> usg_ipe::crypto::Result<usize> {
        RustCrypto.respond_into(g, peer, output, shared)
    }
    fn finish_into(
        &self,
        g: Group,
        private: &Secret,
        peer: &[u8],
        shared: &mut Secret,
    ) -> usg_ipe::crypto::Result<()> {
        RustCrypto.finish_into(g, private, peer, shared)
    }
    fn signing_key_into(
        &self,
        s: Scheme,
        private: &mut Secret,
    ) -> usg_ipe::crypto::Result<Vec<u8>> {
        RustCrypto.signing_key_into(s, private)
    }
    fn sign(&self, s: Scheme, sk: &Secret, msg: &[u8]) -> usg_ipe::crypto::Result<Vec<u8>> {
        RustCrypto.sign(s, sk, msg)
    }
    fn sign_into(
        &self,
        s: Scheme,
        sk: &Secret,
        msg: &[u8],
        output: &mut [u8],
    ) -> usg_ipe::crypto::Result<usize> {
        RustCrypto.sign_into(s, sk, msg, output)
    }
    fn verify(&self, s: Scheme, pk: &[u8], msg: &[u8], sig: &[u8]) -> usg_ipe::crypto::Result<()> {
        RustCrypto.verify(s, pk, msg, sig)
    }
}

#[test]
fn private_fallback_delete_seal_faults_close_and_clear_actions() {
    for unwind in [false, true] {
        let fault = std::rc::Rc::new(std::cell::Cell::new(None));
        let (mut initiator, _) =
            private_transport_exchange_with(SeparateStart::TcpFirst, true, false, |is_i, c| {
                if is_i {
                    c.provider = Box::new(FallbackFaultProvider(fault.clone()));
                }
            });
        initiator
            .handle(Event::EspReachability {
                transport: EspTransport::DirectIp,
                reachable: false,
            })
            .unwrap();
        fault.set(Some(unwind));
        let event = Event::EspReachability {
            transport: EspTransport::Udp4500,
            reachable: false,
        };
        let actions = if unwind {
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    initiator.handle(event)
                }))
                .is_err()
            );
            initiator.handle(Event::Control(Command::Delete)).unwrap()
        } else {
            initiator.handle(event).unwrap()
        };
        assert!(!initiator.established());
        assert_eq!(initiator.spis(), (0, 0));
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::Closed))
        );
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::RestartCombinedTcp))
        );
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::DeleteChildSa(_)))
        );
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, Action::SendPackets(_)))
        );
    }
}

#[test]
fn private_transport_rejects_wrong_notify_protocol_and_recovers() {
    let (mut initiator, mut responder) = pair(vec![Group::Kem768], false);
    let endpoint = "127.0.0.1:4500".parse().unwrap();
    initiator.endpoints(endpoint, endpoint);
    responder.endpoints(endpoint, endpoint);
    initiator
        .separate_transports(SeparateStart::TcpFirst)
        .unwrap();
    responder
        .separate_transports(SeparateStart::UdpDiscovery)
        .unwrap();
    let actions = initiator.handle(Event::Control(Command::Start)).unwrap();
    let Action::SendPackets(packets) = &actions[0] else {
        panic!("missing INIT");
    };
    let original = &packets[0];
    let mut malformed = original.clone();
    let offset = malformed
        .windows(4)
        .position(|part| part == [0, 0, 0xa0, 0])
        .unwrap();
    malformed[offset] = 3;
    assert!(
        responder
            .handle(Event::PacketOn {
                bytes: &malformed,
                source: endpoint,
                half_open: 0,
                transport: IkeTransport::Tcp,
            })
            .is_err()
    );
    assert!(!responder.established());
    assert!(
        responder
            .handle(Event::PacketOn {
                bytes: original,
                source: endpoint,
                half_open: 0,
                transport: IkeTransport::Tcp,
            })
            .is_ok()
    );
}

#[test]
fn private_udp_discovery_retransmits_init_before_tcp() {
    let (mut initiator, mut responder) = pair(vec![Group::Kem768], false);
    let endpoint = "127.0.0.1:4500".parse().unwrap();
    initiator.endpoints(endpoint, endpoint);
    responder.endpoints(endpoint, endpoint);
    initiator
        .separate_transports(SeparateStart::UdpDiscovery)
        .unwrap();
    responder
        .separate_transports(SeparateStart::UdpDiscovery)
        .unwrap();
    let initial = initiator.handle(Event::Control(Command::Start)).unwrap();
    let Action::SendPackets(packets) = &initial[0] else {
        panic!("missing INIT");
    };
    let request = &packets[0];
    let event = || Event::PacketOn {
        bytes: request,
        source: endpoint,
        half_open: 0,
        transport: IkeTransport::Udp,
    };
    let response = responder.handle(event()).unwrap();
    assert!(
        response
            .iter()
            .any(|action| matches!(action, Action::AwaitTcp))
    );
    let retransmit = responder.handle(event()).unwrap();
    assert!(matches!(&retransmit[0], Action::SendPackets(_)));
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
fn ip(x: u8, y: u8) -> [u8; 31] {
    let mut v = [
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
        self.send_watching(a, b, event, &mut |_| {});
    }

    fn send_watching(
        &mut self,
        a: &mut Peer,
        b: &mut Peer,
        event: Event,
        watch: &mut impl FnMut(Option<&ChildKeymat>),
    ) {
        let mut trace = vec![];
        let check_during_delivery = !matches!(event, Event::Control(Command::Delete));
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
            let install = if let Action::InstallChildSa(child) = &action {
                watch(Some(&child.keymat));
                true
            } else {
                false
            };
            let reject = install && self.fail == Some(i);
            let limits = if reject {
                self.fail = None;
                Limits {
                    hard_secs: 0,
                    ..LIMITS
                }
            } else if install && self.expire == Some(i) {
                Limits {
                    soft_secs: 0,
                    hard_secs: 1,
                    ..LIMITS
                }
            } else {
                LIMITS
            };
            let result = plane.apply(action, self.now, limits);
            if install {
                watch(None);
            }
            if reject {
                assert!(result.is_err());
                return false;
            }
            result.unwrap();
            if self.now > 0 && check_during_delivery {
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

pub(crate) fn reference_owned_keymat(mut watch: impl FnMut(Option<&ChildKeymat>)) {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], true);
    let mut host = Host::new();
    host.send_watching(&mut a, &mut b, Event::Control(Command::Start), &mut watch);
    let old = host.left.protect(&ip(1, 2), 0).unwrap();
    for (fail, expire) in [(Some(true), None), (None, Some(true))] {
        host.now += 1;
        host.fail = fail;
        host.expire = expire;
        host.send_watching(
            &mut a,
            &mut b,
            Event::Control(Command::RekeyChild),
            &mut watch,
        );
        assert!(host.fail.is_none() && host.expire.is_none());
        assert!(a.established() && b.established());
        let packet = host.left.protect(&ip(1, 2), host.now).unwrap();
        assert_eq!(packet[..4], old[..4]);
        host.check();
    }
    host.now += 1;
    host.send_watching(
        &mut a,
        &mut b,
        Event::Control(Command::RekeyChild),
        &mut watch,
    );
    let packet = host.left.protect(&ip(1, 2), host.now).unwrap();
    assert_ne!(packet[..4], old[..4]);
    let ike = a.spis();
    host.now += 1;
    host.send_watching(
        &mut a,
        &mut b,
        Event::Control(Command::RekeyIke),
        &mut watch,
    );
    assert_ne!(a.spis(), ike);
    assert_eq!(a.spis(), b.spis());
    host.check();
    host.now += 1;
    host.send_watching(&mut a, &mut b, Event::Control(Command::Delete), &mut watch);
    assert!(!a.established() && !b.established());
    assert!(host.left.protect(&ip(1, 2), host.now).is_err());
    assert!(host.right.protect(&ip(2, 1), host.now).is_err());
}

#[test]
fn owned_keymat_lifecycle() {
    reference_owned_keymat(|_| {});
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
                    iv: usg_ipe::ike_fsm::EspIv::Implicit,
                    keymat: ChildKeymat::new(Secret::random(72).unwrap().expose()).unwrap(),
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

#[path = "support/allocations.rs"]
mod allocations;

pub(crate) fn without_allocations<T>(work: impl FnOnce() -> T) -> T {
    use allocations::ALLOCATIONS;
    assert_eq!(ALLOCATIONS.replace(Some(0)), None);
    let result = work();
    assert_eq!(ALLOCATIONS.replace(None), Some(0));
    result
}

struct InfoActions {
    packet: [u8; 128],
    len: usize,
    timer: Option<u64>,
    deleted: Option<u32>,
    closed: bool,
}

impl InfoActions {
    fn emit(&mut self, action: Delivery<'_>) {
        match action {
            Delivery::Send(packets) => {
                assert_eq!(packets.iter().len(), 1);
                let packet = packets.get(0).unwrap();
                self.len = packet.len();
                self.packet[..self.len].copy_from_slice(packet);
            }
            Delivery::Control(Action::SetTimer { token, .. }) => self.timer = Some(token),
            Delivery::Control(Action::DeleteChildSa(spi)) => self.deleted = Some(spi),
            Delivery::Control(Action::Closed) => self.closed = true,
            _ => panic!("unexpected IKE action"),
        }
    }
    fn event(&self) -> Event<'_> {
        packet(&self.packet[..self.len])
    }
}
fn fixed_info(peer: &mut Peer, event: Event<'_>) -> InfoActions {
    let mut result = InfoActions {
        packet: [0; 128],
        len: 0,
        timer: None,
        deleted: None,
        closed: false,
    };
    without_allocations(|| {
        peer.handle_with(event, |action| result.emit(action))
            .unwrap()
    });
    result
}
#[test]
fn informational_delivery_and_retransmit_do_not_allocate() {
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        let (mut a, mut b) = configured(vec![Group::Kem768], false, |_, c| c.cipher = cipher);
        assert_eq!(run(&mut a, &mut b, Command::Start).len(), 2);
        let request = fixed_info(&mut a, Event::Control(Command::Ping));
        let retry = fixed_info(&mut a, Event::Timer(request.timer.unwrap()));
        assert_eq!(request.packet, retry.packet);
        let reply = fixed_info(&mut b, request.event());
        let duplicate = fixed_info(&mut b, retry.event());
        assert_eq!(reply.packet, duplicate.packet);
        fixed_info(&mut a, reply.event());
        assert!(a.established() && b.established());

        let delete = fixed_info(&mut a, Event::Control(Command::Delete));
        let reply = fixed_info(&mut b, delete.event());
        assert!(reply.closed && reply.deleted.is_some());
        let done = fixed_info(&mut a, reply.event());
        assert!(done.closed && done.deleted.is_some());
    }
}

#[test]
fn fragmented_auth_parse_and_policy_rejection_do_not_allocate() {
    let (mut a, mut b) = configured(vec![Group::P384, Group::Kem1024], false, |i, c| {
        if !i {
            c.peer_id = vec![42];
        }
    });
    let start = a.handle(Event::Control(Command::Start)).unwrap();
    let cookie = deliver(&mut b, &start);
    let init = deliver(&mut a, &cookie);
    let reply = deliver(&mut b, &init);
    let first_ke = deliver(&mut a, &reply);
    let second_ke = deliver(&mut b, &first_ke);
    let auth = deliver(&mut a, &second_ke);
    let packets = sent(&auth);
    assert!(packets.len() > 2 && packets.iter().all(|p| p[16] == 53 && p[18] == 35));
    let mut expired = false;
    let mut token = None;
    let first = |action: Delivery<'_>| match action {
        Delivery::Control(Action::SetFragmentTimer { token: value, .. }) => token = Some(value),
        _ => panic!("unexpected initial fragment action"),
    };
    without_allocations(|| b.handle_with(packet(&packets[0]), first).unwrap());
    without_allocations(|| {
        b.handle_with(packet(&packets[0]), |_| {
            panic!("duplicate fragment should not produce an action")
        })
        .unwrap()
    });
    let token = token.unwrap();
    without_allocations(|| {
        b.handle_with(Event::FragmentTimeout(token), |action| {
            expired = matches!(
                action,
                Delivery::Control(Action::Audit(Audit::FragmentExpired))
            );
        })
        .unwrap()
    });
    assert!(expired);
    let mut failed = false;
    let mut closed = false;
    let mut sent = false;
    for p in packets.iter().rev() {
        without_allocations(|| {
            b.handle_with(packet(p), |action| match action {
                Delivery::Send(batch) => sent = batch.get(0).unwrap()[18] == 35,
                Delivery::Control(Action::Audit(Audit::AuthenticationFailed)) => failed = true,
                Delivery::Control(Action::Closed) => closed = true,
                Delivery::Control(Action::SetFragmentTimer { .. }) => (),
                _ => panic!("unexpected IKE action"),
            })
            .unwrap()
        });
    }
    assert!(sent && failed && closed);
}

#[test]
fn caller_buffer_ike_codec_and_outbound_fragment_planning_do_not_allocate() {
    let mut sa = [0; 32];
    let transforms = [Transform {
        kind: 4,
        id: 20,
        attributes: &[],
    }];
    let selectors = encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: u16::MAX,
        start: &[10, 0, 0, 1],
        end: &[10, 0, 0, 1],
    }])
    .unwrap();
    let signature = [0; 4627];
    let auth = encode_auth(Scheme::Ml87, &signature).unwrap();
    let header = Header {
        initiator: 1,
        responder: 2,
        exchange: 35,
        flags: 8,
        id: 2,
    };
    let mut frame = [0; 8192];
    let mut inner = [0; 8192];
    let mut packet = [0; 576];
    let provider = RustCrypto;
    without_allocations(|| {
        let n = encode_proposal_into(1, 1, &[], &transforms, false, &mut sa).unwrap();
        let payloads = [
            Payload::new(33, &sa[..n]),
            Payload::new(44, &selectors),
            Payload::new(39, &auth),
        ];
        let full = encode_into(header, payloads.into_iter(), &mut frame).unwrap();
        let view = MessageView::parse(&frame[..full]).unwrap();
        assert!(view.payloads.iter().eq(payloads));
        let length = encode_chain_into(payloads.into_iter(), &mut inner).unwrap();
        assert!(encode_into(header, payloads.into_iter(), &mut frame[..full - 1]).is_err());
        assert!(encrypted_parts(33, &inner[..length], Some(576), false).is_err());
        let parts = encrypted_parts(33, &inner[..length], Some(576), true).unwrap();
        let count = parts.len();
        assert!(count > 1);
        for (index, part) in parts.enumerate() {
            let iv = (index as u64).to_be_bytes();
            let mut nonce = [0; 12];
            nonce[4..].copy_from_slice(&iv);
            let (aad, body) = part.encode_into(header, &iv, &mut packet).unwrap();
            provider
                .aead_with_key_bytes(Cipher::Aes256Gcm, true, &[1; 32], &nonce, aad, body)
                .unwrap();
            let decoded = MessageView::parse(&packet[..part.encoded_len()]).unwrap();
            let first = decoded.payloads.first().unwrap();
            assert_eq!(first.kind, 53);
            assert_eq!(first.inner, if index == 0 { 33 } else { 0 });
            assert_eq!(&first.body[..2], &((index + 1) as u16).to_be_bytes());
            assert_eq!(&first.body[2..4], &(count as u16).to_be_bytes());
        }
    });
}

struct FixedFlight {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}
impl FixedFlight {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(65535 + 128 * 61),
            ends: Vec::with_capacity(128),
        }
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }
    fn iter(&self) -> impl DoubleEndedIterator<Item = &[u8]> {
        (0..self.ends.len()).map(|i| {
            let start = i.checked_sub(1).map_or(0, |index| self.ends[index]);
            &self.bytes[start..self.ends[i]]
        })
    }
    fn copy_batch(&mut self, batch: PacketBatch<'_>) {
        for packet in batch.iter() {
            assert!(self.bytes.len() + packet.len() <= self.bytes.capacity());
            assert!(self.ends.len() < self.ends.capacity());
            self.bytes.extend_from_slice(packet);
            self.ends.push(self.bytes.len());
        }
    }
}

struct FixedEndpoint<P = RustCrypto> {
    peer: Peer,
    plane: Plane<P>,
    installs: usize,
    retires: usize,
    auth_rejection: Option<u16>,
    fragmented: bool,
    fault: Option<HostFault>,
    failed_spi: Option<u32>,
}

#[derive(Clone, Copy, PartialEq)]
enum HostFault {
    RejectStage,
    RejectActivation,
    #[cfg(panic = "unwind")]
    UnwindBeforeStage,
    #[cfg(panic = "unwind")]
    UnwindAfterStage,
}

#[cfg(panic = "unwind")]
struct InstallInterrupted;

impl FixedEndpoint {
    fn new(peer: Peer) -> Self {
        Self::with_provider(peer, RustCrypto)
    }
}

impl<P: Provider> FixedEndpoint<P> {
    fn with_provider(peer: Peer, provider: P) -> Self {
        Self {
            peer,
            plane: Plane::with_capacity(provider, 2).unwrap(),
            installs: 0,
            retires: 0,
            auth_rejection: None,
            fragmented: false,
            fault: None,
            failed_spi: None,
        }
    }

    fn relocate(self, move_peer: &mut impl FnMut(Peer) -> Peer) -> Self {
        Self {
            peer: move_peer(self.peer),
            ..self
        }
    }

    fn handle(&mut self, event: Event<'_>, now: u64, output: &mut FixedFlight) {
        let mut pending = Some(event);
        for _ in 0..4 {
            let Some(event) = pending.take() else { return };
            self.peer
                .handle_with(event, |action| match action {
                    Delivery::Send(batch) => {
                        self.fragmented |= batch.iter().any(|packet| packet[16] == 53);
                        output.copy_batch(batch);
                    }
                    Delivery::Install(child) => {
                        assert!(pending.is_none());
                        let spi = child.inbound;
                        #[cfg(panic = "unwind")]
                        if self.fault == Some(HostFault::UnwindBeforeStage) {
                            std::panic::resume_unwind(Box::new(InstallInterrupted));
                        }
                        let reject = self.fault == Some(HostFault::RejectStage);
                        let limits = if reject {
                            Limits {
                                hard_secs: 0,
                                ..LIMITS
                            }
                        } else {
                            LIMITS
                        };
                        let success = self.plane.stage(child, now, limits).is_ok();
                        assert_eq!(success, !reject);
                        if success {
                            self.installs += 1;
                        } else {
                            self.fault = None;
                            self.failed_spi = Some(spi);
                        }
                        #[cfg(panic = "unwind")]
                        if self.fault == Some(HostFault::UnwindAfterStage) {
                            std::panic::resume_unwind(Box::new(InstallInterrupted));
                        }
                        pending = Some(Event::Installed { spi, success });
                    }
                    Delivery::Control(Action::ActivateChildSa(spi)) => {
                        assert!(pending.is_none());
                        let success = self.fault != Some(HostFault::RejectActivation);
                        if success {
                            self.plane
                                .apply(Action::ActivateChildSa(spi), now, LIMITS)
                                .unwrap();
                        } else {
                            self.fault = None;
                            self.failed_spi = Some(spi);
                        }
                        pending = Some(Event::Activated { spi, success });
                    }
                    Delivery::Control(Action::DeleteChildSa(spi)) => {
                        self.plane
                            .apply(Action::DeleteChildSa(spi), now, LIMITS)
                            .unwrap();
                        self.retires += 1;
                    }
                    Delivery::Control(Action::Audit(Audit::ChildRejected(code))) => {
                        self.auth_rejection = Some(code);
                    }
                    Delivery::Control(
                        Action::SetTimer { .. }
                        | Action::SetFragmentTimer { .. }
                        | Action::Audit(
                            Audit::ChildActivated
                            | Audit::IkeRotated
                            | Audit::SoftQueued
                            | Audit::InstallFailed,
                        ),
                    ) => (),
                    Delivery::Control(Action::Closed) => (),
                    _ => panic!("unexpected IKE lifecycle action"),
                })
                .unwrap();
        }
        assert!(pending.is_none());
    }
}

fn fixed_exchange<P: Provider>(
    left: &mut FixedEndpoint<P>,
    right: &mut FixedEndpoint<P>,
    initial: Event<'_>,
    now: u64,
    a: &mut FixedFlight,
    b: &mut FixedFlight,
) {
    a.clear();
    left.handle(initial, now, a);
    for round in 0..32 {
        b.clear();
        let dst = if round % 2 == 0 {
            &mut *right
        } else {
            &mut *left
        };
        for bytes in a.iter().rev() {
            dst.handle(packet(bytes), now, b);
        }
        if b.ends.is_empty() {
            return;
        }
        std::mem::swap(a, b);
    }
    panic!("IKE exchange did not finish")
}

fn exchange_with_peer_moves(
    mut endpoints: [FixedEndpoint; 2],
    command: Command,
    now: u64,
    input: &mut FixedFlight,
    output: &mut FixedFlight,
    move_peer: &mut impl FnMut(Peer) -> Peer,
) -> [FixedEndpoint; 2] {
    without_allocations(|| {
        input.clear();
        endpoints[0].handle(Event::Control(command), now, input);
        endpoints = endpoints.map(|endpoint| endpoint.relocate(move_peer));
        for round in 0..32 {
            output.clear();
            for bytes in input.iter().rev() {
                endpoints[(round + 1) % 2].handle(packet(bytes), now, output);
            }
            endpoints = endpoints.map(|endpoint| endpoint.relocate(move_peer));
            if output.ends.is_empty() {
                return endpoints;
            }
            std::mem::swap(input, output);
        }
        panic!("IKE exchange did not finish after peer moves");
    })
}

pub(crate) fn reference_live_relocation(mut move_peer: impl FnMut(Peer) -> Peer) {
    let (mut initiator, mut responder) = pair(vec![Group::P384, Group::Kem1024], true);
    let address = "127.0.0.1:500".parse().unwrap();
    initiator.endpoints(address, address);
    responder.endpoints(address, address);
    let mut endpoints = [FixedEndpoint::new(initiator), FixedEndpoint::new(responder)];
    let (mut input, mut output) = (FixedFlight::new(), FixedFlight::new());
    let mut exchange = |endpoints, command, now| {
        exchange_with_peer_moves(
            endpoints,
            command,
            now,
            &mut input,
            &mut output,
            &mut move_peer,
        )
    };

    endpoints = exchange(endpoints, Command::Start, 0);
    assert!(
        endpoints
            .iter()
            .all(|e| e.peer.established() && e.fragmented)
    );
    let [left, right] = &mut endpoints;
    let old_child = without_allocations(|| fixed_esp(left, right, 1));
    left.fault = Some(HostFault::RejectStage);

    endpoints = exchange(endpoints, Command::RekeyChild, 2);
    let [left, right] = &mut endpoints;
    assert!(left.failed_spi.is_some());
    assert_eq!(without_allocations(|| fixed_esp(left, right, 3)), old_child);

    endpoints = exchange(endpoints, Command::RekeyChild, 4);
    let [left, right] = &mut endpoints;
    let rekeyed_child = without_allocations(|| fixed_esp(left, right, 5));
    assert_ne!(rekeyed_child, old_child);
    let old_ike = left.peer.spis();

    endpoints = exchange(endpoints, Command::RekeyIke, 6);
    let [left, right] = &mut endpoints;
    assert!(left.peer.established() && right.peer.established());
    assert_ne!(left.peer.spis(), old_ike);
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_eq!(
        without_allocations(|| fixed_esp(left, right, 7)),
        rekeyed_child
    );

    endpoints = exchange(endpoints, Command::Delete, 8);
    assert!(endpoints.iter().all(|e| e.peer.spis() == (0, 0)));
    let [left, right] = &mut endpoints;
    assert!(left.plane.protect(&ip(1, 2), 8).is_err());
    assert!(right.plane.protect(&ip(2, 1), 8).is_err());
}

#[test]
fn moving_live_peers_preserves_allocation_free_lifecycle() {
    reference_live_relocation(std::hint::black_box);
}

fn fixed_esp(left: &mut FixedEndpoint, right: &mut FixedEndpoint, now: u64) -> u32 {
    let outbound = ip(1, 2);
    let inbound = ip(2, 1);
    let mut ciphertext = [0; 128];
    let mut plaintext = [0; 128];
    let n = left
        .plane
        .protect_into(&outbound, now, &mut ciphertext)
        .unwrap();
    let spi = u32::from_be_bytes(ciphertext[..4].try_into().unwrap());
    let len = right
        .plane
        .unprotect_into(&ciphertext[..n], now, &mut plaintext)
        .unwrap();
    assert_eq!(&plaintext[..len], outbound);
    let n = right
        .plane
        .protect_into(&inbound, now, &mut ciphertext)
        .unwrap();
    let len = left
        .plane
        .unprotect_into(&ciphertext[..n], now, &mut plaintext)
        .unwrap();
    assert_eq!(&plaintext[..len], inbound);
    spi
}

fn measured_lifecycle(
    group: Group,
    additional: Option<Group>,
    scheme: Scheme,
    cipher: Cipher,
    ppk: bool,
    mut on_live_sa: impl FnMut(),
) {
    let groups = std::iter::once(group).chain(additional).collect();
    let (mut a, mut b) = configured_for_scheme(groups, ppk, scheme, |_, cfg| {
        cfg.cipher = cipher;
        cfg.prf = if ppk { Prf::Sha512 } else { Prf::Sha384 };
    });
    let address = "127.0.0.1:500".parse().unwrap();
    a.endpoints(address, address);
    b.endpoints(address, address);
    let (mut left, mut right) = (FixedEndpoint::new(a), FixedEndpoint::new(b));
    let (mut a, mut b) = (FixedFlight::new(), FixedFlight::new());
    let mut exchange = |l: &mut FixedEndpoint, r: &mut FixedEndpoint, initial, now| {
        without_allocations(|| fixed_exchange(l, r, initial, now, &mut a, &mut b))
    };

    exchange(&mut left, &mut right, Event::Control(Command::Start), 0);
    assert!(left.peer.established() && right.peer.established());
    assert!(left.fragmented && right.fragmented);
    assert_eq!((left.installs, right.installs), (1, 1));
    on_live_sa();
    let old_child = without_allocations(|| fixed_esp(&mut left, &mut right, 1));
    let mut soft = None;
    without_allocations(|| left.plane.poll_with(60, |expiry| soft = Some(expiry)));
    assert!(matches!(soft, Some(Expiry::Soft(_))));
    exchange(&mut left, &mut right, Event::Lifetime(soft.unwrap()), 60);
    assert_eq!((left.installs, right.installs), (2, 2));
    assert_eq!((left.retires, right.retires), (1, 1));
    let new_child = without_allocations(|| fixed_esp(&mut left, &mut right, 61));
    assert_ne!(old_child, new_child);
    let old_ike = left.peer.spis();
    exchange(&mut left, &mut right, Event::Control(Command::RekeyIke), 62);
    assert!(left.peer.established() && right.peer.established());
    assert_eq!(left.peer.spis(), right.peer.spis());
    assert_ne!(left.peer.spis(), old_ike);
    assert_eq!(
        new_child,
        without_allocations(|| fixed_esp(&mut left, &mut right, 63))
    );
    exchange(&mut left, &mut right, Event::Control(Command::Delete), 64);
    assert_eq!((left.retires, right.retires), (2, 2));
    assert_eq!(left.peer.spis(), (0, 0));
    assert_eq!(right.peer.spis(), (0, 0));
}

#[test]
fn application_suites_do_not_allocate_after_setup() {
    for (first, extra) in [(Group::Kem1024, None), (Group::P384, Some(Group::Kem1024))] {
        measured_lifecycle(first, extra, Scheme::Ml87, Cipher::Aes256Gcm, false, || {});
    }
}

#[test]
fn successful_negotiation_and_rekeys_do_not_allocate() {
    reference_lifecycle(|| {});
}

pub(crate) fn reference_lifecycle(mut on_live_sa: impl FnMut()) {
    measured_lifecycle(
        Group::P384,
        Some(Group::Kem1024),
        Scheme::Ml87,
        Cipher::Aes256Gcm,
        true,
        &mut on_live_sa,
    );
    measured_lifecycle(
        Group::X25519,
        Some(Group::Kem768),
        Scheme::Ml65,
        Cipher::ChaCha20Poly1305,
        false,
        &mut on_live_sa,
    );
    measured_lifecycle(
        Group::Kem768,
        None,
        Scheme::SlhSha2_256s,
        Cipher::Aes256Gcm,
        false,
        on_live_sa,
    );
}

#[test]
fn borrowed_keymat_install_rejection_and_activation_rollback() {
    reference_rollback();
}

pub(crate) fn reference_rollback() {
    for fault in [HostFault::RejectStage, HostFault::RejectActivation] {
        let (a, b) = pair(vec![Group::P384, Group::Kem1024], true);
        let (mut left, mut right) = (FixedEndpoint::new(a), FixedEndpoint::new(b));
        let (mut a, mut b) = (FixedFlight::new(), FixedFlight::new());
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Start),
            0,
            &mut a,
            &mut b,
        );
        let old = fixed_esp(&mut left, &mut right, 1);

        left.fault = Some(fault);
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::RekeyChild),
            2,
            &mut a,
            &mut b,
        );
        let failed_spi = left.failed_spi.take().unwrap();
        assert!(
            left.plane
                .apply(Action::ActivateChildSa(failed_spi), 3, LIMITS)
                .is_err()
        );
        assert_eq!(fixed_esp(&mut left, &mut right, 3), old);

        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::RekeyChild),
            4,
            &mut a,
            &mut b,
        );
        assert_ne!(fixed_esp(&mut left, &mut right, 5), old);
        fixed_exchange(
            &mut left,
            &mut right,
            Event::Control(Command::Delete),
            6,
            &mut a,
            &mut b,
        );
        assert_eq!((left.peer.spis(), right.peer.spis()), ((0, 0), (0, 0)));
        assert!(left.plane.protect(&ip(1, 2), 6).is_err());
        assert!(right.plane.protect(&ip(2, 1), 6).is_err());
    }
}

pub(crate) fn reference_auth_rejection() {
    use std::net::SocketAddr;
    let addr: SocketAddr = "127.0.0.1:500".parse().unwrap();
    for (fault, expected) in [
        (None, 14),
        (Some(HostFault::RejectStage), 43),
        (Some(HostFault::RejectActivation), 43),
    ] {
        let (mut left, mut right) = pair(vec![Group::P384, Group::Kem1024], true);
        left.endpoints(addr, addr);
        right.endpoints(addr, addr);
        if fault.is_none() {
            right.set_esp_iv_policy(EspIvPolicy::ExplicitOnly).unwrap();
        }
        let (mut left, mut right) = (FixedEndpoint::new(left), FixedEndpoint::new(right));
        right.fault = fault;
        let (mut input, mut output) = (FixedFlight::new(), FixedFlight::new());
        without_allocations(|| {
            for (command, now) in [(Command::Start, 0), (Command::Ping, 1)] {
                fixed_exchange(
                    &mut left,
                    &mut right,
                    Event::Control(command),
                    now,
                    &mut input,
                    &mut output,
                );
                assert_eq!(left.auth_rejection, Some(expected));
                assert_eq!(right.auth_rejection, Some(expected));
                assert!(left.peer.established() && right.peer.established());
                assert_eq!(left.peer.spis(), right.peer.spis());
            }
        });
    }
}

#[test]
fn authenticated_child_rejections_do_not_allocate() {
    reference_auth_rejection();
}

#[cfg(panic = "unwind")]
#[test]
fn borrowed_keymat_install_callback_unwinds_before_and_after_stage() {
    reference_unwind();
}

#[cfg(panic = "unwind")]
pub(crate) fn reference_unwind() {
    for fault in [HostFault::UnwindBeforeStage, HostFault::UnwindAfterStage] {
        let outcome = std::panic::catch_unwind(|| {
            let (a, b) = pair(vec![Group::P384, Group::Kem1024], true);
            let (mut left, mut right) = (FixedEndpoint::new(a), FixedEndpoint::new(b));
            let (mut a, mut b) = (FixedFlight::new(), FixedFlight::new());
            right.fault = Some(fault);
            fixed_exchange(
                &mut left,
                &mut right,
                Event::Control(Command::Start),
                0,
                &mut a,
                &mut b,
            );
        });
        assert!(outcome.unwrap_err().is::<InstallInterrupted>());
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "support/stack_budget.rs"]
mod stack_budget;

#[test]
fn child_auth_rejection_keeps_authenticated_ike_usable() {
    let (mut initiator, mut responder) = pair(vec![Group::P384, Group::Kem1024], false);
    responder
        .set_esp_iv_policy(EspIvPolicy::ExplicitOnly)
        .unwrap();
    let mut rejected = [false; 2];
    dispatch(
        &mut initiator,
        &mut responder,
        Event::Control(Command::Start),
        &mut vec![],
        |is_initiator, action| {
            match action {
                Action::Audit(Audit::ChildRejected(14)) => rejected[is_initiator as usize] = true,
                Action::InstallChildSa(_)
                | Action::Audit(Audit::AuthenticationFailed)
                | Action::Closed => panic!("Child rejection affected the IKE SA"),
                _ => (),
            }
            true
        },
    );
    assert_eq!(rejected, [true, true]);
    assert!(initiator.established() && responder.established());
    run(&mut initiator, &mut responder, Command::Ping);
    assert_eq!(initiator.spis(), responder.spis());
}

#[test]
fn compatible_esp_mode_is_selected_and_retained_on_rekey() {
    for (remote_policy, expected) in [
        (EspIvPolicy::ExplicitOnly, EspIv::Explicit),
        (EspIvPolicy::PreferImplicit, EspIv::Implicit),
    ] {
        let (mut initiator, mut responder) = pair(vec![Group::P384, Group::Kem1024], false);
        initiator
            .set_esp_iv_policy(EspIvPolicy::PreferImplicit)
            .unwrap();
        responder.set_esp_iv_policy(remote_policy).unwrap();
        for command in [Command::Start, Command::RekeyChild] {
            let children = run(&mut initiator, &mut responder, command);
            assert_eq!(children.len(), 2);
            assert!(children.iter().all(|c| c.iv == expected));
        }
    }
}

#[test]
fn pure_1024_explicit_lifecycle() {
    let (mut a, mut b) =
        configured_for_scheme(vec![Group::Kem1024], false, Scheme::Ml87, |_, cfg| {
            cfg.prf = Prf::Sha384;
            cfg.cipher = Cipher::Aes256Gcm;
        });
    for peer in [&mut a, &mut b] {
        peer.set_esp_iv_policy(EspIvPolicy::ExplicitOnly).unwrap();
    }
    let mut trace = Vec::new();
    for cmd in [Command::Start, Command::RekeyChild] {
        let children = drive(&mut a, &mut b, Event::Control(cmd), &mut trace);
        assert_eq!(children.len(), 2);
        assert!(
            children
                .iter()
                .all(|c| c.iv == EspIv::Explicit && matches!(c.cipher, Cipher::Aes256Gcm))
        );
        assert!(matches_tag(
            children[0].keymat.expose(),
            children[1].keymat.expose()
        ));
    }
    let old = a.spis();
    drive(
        &mut a,
        &mut b,
        Event::Control(Command::RekeyIke),
        &mut trace,
    );
    assert_ne!(old, a.spis());
    assert_eq!(a.spis(), b.spis());
    assert!(a.established() && b.established());
    // Only INIT, AUTH, CREATE_CHILD_SA and INFORMATIONAL. INIT cannot be SKF.
    assert!(
        trace.iter().all(
            |&(exchange, first)| matches!(exchange, 34..=37) && (exchange != 34 || first != 53)
        )
    );
    assert!(trace.iter().any(|&(exchange, _)| exchange == 34));
}

#[test]
fn combined_tcp_record_boundaries() {
    use usg_ipe::transport::{Frame, Stream, TCP_PREFIX};
    for invalid in [0u8, 1] {
        assert!(Stream::new(true).feed(&[0, invalid], |_| panic!()).is_err());
    }
    assert!(Stream::new(false).feed(b"BADTCP", |_| panic!()).is_err());
    let body = [7; 28];
    let record = Frame::Ike(&body).tcp().unwrap();
    assert_eq!(record[..2], [0, 34]);
    assert_eq!(record[2..6], [0; 4]);
    let mut stream = Stream::new(false);
    stream.feed(&TCP_PREFIX[..5], |_| panic!()).unwrap();
    stream.feed(&TCP_PREFIX[5..], |_| panic!()).unwrap();
    stream.feed(&record[..10], |_| panic!()).unwrap();
    drop(stream);
    let mut fresh = Stream::new(false);
    fresh.feed(TCP_PREFIX, |_| panic!()).unwrap();
    fresh.feed(&[0, 2], |_| panic!()).unwrap();
    let mut count = 0;
    fresh
        .feed(&record, |f| {
            assert_eq!(f, Frame::Ike(&body));
            count += 1;
        })
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn pure_does_not_retry_with_hybrid() {
    let (mut a, mut b) = configured(vec![Group::Kem1024], false, |initiator, cfg| {
        if !initiator {
            cfg.groups.insert(0, Group::P384);
        }
    });
    let start = a.handle(Event::Control(Command::Start)).unwrap();
    let rejected = b
        .handle(Event::Packet {
            bytes: &sent(&start)[0],
            source: "192.0.2.42:500".parse().unwrap(),
            half_open: 0,
        })
        .unwrap();
    let message = Message::parse(&sent(&rejected)[0]).unwrap();
    assert_eq!(notification(message.payloads[0].body).unwrap().code, 14);
    assert!(a.handle(packet(&sent(&rejected)[0])).is_err());
    let [Action::SendPackets(_), Action::SetTimer { token, .. }] = start.as_slice() else {
        panic!()
    };
    let retry = a.handle(Event::Timer(*token)).unwrap();
    assert_eq!(sent(&retry), sent(&start));
    assert!(!a.established() && !b.established());
}

#[test]
#[cfg(panic = "unwind")]
fn esp_failed_seals_consume_sequence_and_retire() {
    let (mut a, mut b) = pair(vec![Group::Kem1024], false);
    let mut child = run(&mut a, &mut b, Command::Start)
        .into_iter()
        .find(|c| c.initiator)
        .unwrap();
    child.iv = EspIv::Explicit;
    let spi = child.inbound;
    let fault = std::rc::Rc::new(std::cell::Cell::new(None));
    let mut plane = Plane::with_capacity(FallbackFaultProvider(fault.clone()), 1).unwrap();
    plane.install(child, 0, LIMITS).unwrap();
    let mut out = [0xa5; 68];
    let inner = ip(1, 2);
    fault.set(Some(false));
    assert!(plane.protect_into(&inner, 1, &mut out).is_err());
    assert_eq!(out, [0; 68]);
    out.fill(0xa5);
    fault.set(Some(true));
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        plane.protect_into(&inner, 1, &mut out)
    }));
    assert!(unwound.is_err());
    assert_eq!(out, [0; 68]);
    assert_eq!(plane.protect_into(&inner, 1, &mut out).unwrap(), 68);
    assert_eq!(out[4..8], 3u32.to_be_bytes());
    assert_eq!(out[8..16], 3u64.to_be_bytes());
    plane.apply(Action::DeleteChildSa(spi), 1, LIMITS).unwrap();
    assert!(plane.protect_into(&inner, 1, &mut out).is_err());
}

#[cfg(test)]
fn l2_range(first: u8, last: u8) -> Vec<u8> {
    encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: u16::MAX,
        start: &[10, 1, 0, first],
        end: &[10, 1, 0, last],
    }])
    .unwrap()
}

#[test]
fn targeted_narrowing_and_spi_rekey() {
    let (mut a, mut b) = pair(vec![Group::Kem1024], false);
    for (peer, start, end) in [(&mut a, 1, 8), (&mut b, 4, 12)] {
        peer.set_tunnels(
            vec![TunnelPolicy {
                tsi: l2_range(start, end),
                tsr: l2_range(50, 60),
            }],
            true,
        )
        .unwrap();
    }
    let initial = run(&mut a, &mut b, Command::Start);
    let spi = initial.iter().find(|c| c.initiator).unwrap().inbound;
    assert_eq!(a.tunnel_for_spi(spi), Some(0));
    let created = run(&mut a, &mut b, Command::CreateTunnel(1));
    assert_eq!(created.len(), 2);
    assert!(created.iter().all(|c| c.tsi == l2_range(4, 8)));
    let id = created.iter().find(|c| c.initiator).unwrap().inbound;
    assert_eq!(a.tunnel_for_spi(id), Some(1));
    assert!(a.handle(Event::Control(Command::CreateTunnel(1))).is_err());
    let renewed = run(&mut a, &mut b, Command::RekeySpi(id));
    assert_eq!(renewed.len(), 2);
    assert!(renewed.iter().all(|c| c.tsi == l2_range(4, 8)));
    assert_eq!(a.tunnel_for_spi(id), None);
    assert!(a.handle(Event::Control(Command::RekeySpi(id))).is_err());
    assert_eq!(a.tunnel_for_spi(spi), Some(0));
    for child in renewed {
        let peer = if child.initiator { &a } else { &b };
        assert_eq!(peer.tunnel_for_spi(child.inbound), Some(1));
    }
}

#[test]
fn targeted_ts_rejection_keeps_parent() {
    for (narrow, lo) in [(false, 2), (true, 12)] {
        let (mut a, mut b) = pair(vec![Group::Kem1024], false);
        for (peer, start) in [(&mut a, 1), (&mut b, lo)] {
            peer.set_tunnels(
                vec![TunnelPolicy {
                    tsi: l2_range(start, start + 5),
                    tsr: l2_range(50, 60),
                }],
                narrow,
            )
            .unwrap();
        }
        run(&mut a, &mut b, Command::Start);
        let request = a.handle(Event::Control(Command::CreateTunnel(1))).unwrap();
        let reply = deliver(&mut b, &request);
        let result = deliver(&mut a, &reply);
        assert!(matches!(
            &result[..],
            [Action::Audit(Audit::ChildRejected(38))]
        ));
        assert!(a.established() && b.established());
        assert_eq!(run(&mut a, &mut b, Command::RekeyChild).len(), 2);
    }
}

#[test]
fn ordered_negotiation_and_rekey_pin() {
    for hybrid_only in [false, true] {
        let (mut a, mut b) = configured(vec![Group::Kem1024], false, |i, c| {
            if !i && hybrid_only {
                c.groups.insert(0, Group::P384)
            }
        });
        a.offer_both().unwrap();
        if hybrid_only {
            a.initial_hybrid_ke().unwrap();
        } else {
            b.offer_both().unwrap();
        }
        let mut trace = vec![];
        assert_eq!(
            drive(&mut a, &mut b, Event::Control(Command::Start), &mut trace).len(),
            2
        );
        assert_eq!(trace.iter().any(|(x, _)| *x == 43), hybrid_only);
        trace.clear();
        drive(
            &mut a,
            &mut b,
            Event::Control(Command::RekeyIke),
            &mut trace,
        );
        assert_eq!(trace.iter().any(|(x, _)| *x == 44), hybrid_only);
        let expected = if hybrid_only {
            vec![Group::P384, Group::Kem1024]
        } else {
            vec![Group::Kem1024]
        };
        for peer in [&a, &b] {
            assert_eq!(peer.negotiated_groups(), Some(expected.as_slice()))
        }
    }
}

#[test]
fn reversed_proposals_select_pure_and_check_number() {
    let (mut a, mut b) = configured(vec![Group::Kem1024], false, |_, c| c.half_open_limit = 2);
    a.offer_both().unwrap();
    b.offer_both().unwrap();
    let request = a.handle(Event::Control(Command::Start)).unwrap();
    let mut bytes = sent(&request)[0].clone();
    let end = 28 + usize::from(u16::from_be_bytes([bytes[30], bytes[31]]));
    let list = proposals(&bytes[32..end]).unwrap();
    assert_eq!(list.len(), 2);
    let mut first = list[1].encode(true).unwrap();
    first[4] = 1;
    let mut second = list[0].encode(false).unwrap();
    second[4] = 2;
    bytes[32..end].copy_from_slice(&[first, second].concat());
    let response = b.handle(packet(&bytes)).unwrap();
    let reply = &sent(&response)[0];
    assert_eq!(reply[36], 2);
    assert!(a.handle(packet(reply)).is_err());
    assert_eq!(a.spis().1, 0);
}

#[test]
fn rejection_never_enables_hybrid() {
    let (mut a, mut b) = configured(vec![Group::Kem1024], false, |i, c| {
        c.half_open_limit = 2;
        if !i {
            c.groups.insert(0, Group::P384)
        }
    });
    a.offer_both().unwrap();
    let request = a.handle(Event::Control(Command::Start)).unwrap();
    let reply = deliver(&mut b, &request);
    let response = &sent(&reply)[0];
    assert_eq!(
        notification(Message::parse(response).unwrap().payloads[0].body)
            .unwrap()
            .code,
        17
    );
    assert!(a.handle(packet(response)).is_err());
    assert!(a.initial_hybrid_ke().is_err());
    let token = request
        .iter()
        .find_map(|act| match act {
            Action::SetTimer { token, .. } => Some(*token),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        sent(&a.handle(Event::Timer(token)).unwrap()),
        sent(&request)
    );
    assert!(a.negotiated_groups().is_none());
}

#[test]
fn overlapping_rekeys_preserve_one_window_and_exhaust_timers() {
    for (first, second) in [
        (Command::RekeyChild, Command::RekeyIke),
        (Command::RekeyIke, Command::RekeyChild),
    ] {
        let (mut a, mut b) = pair(vec![Group::Kem1024], false);
        run(&mut a, &mut b, Command::Start);
        let mut flight = a.handle(Event::Control(first)).unwrap();
        assert!(a.handle(Event::Control(second)).is_err());
        let wire = sent(&flight).to_vec();
        for attempt in 0..=5 {
            let token = flight
                .iter()
                .find_map(|x| match x {
                    Action::SetTimer { token, .. } => Some(*token),
                    _ => None,
                })
                .unwrap();
            flight = a.handle(Event::Timer(token)).unwrap();
            if attempt < 5 {
                assert_eq!(sent(&flight), wire);
            }
        }
        assert!(flight.iter().any(|a| matches!(a, Action::Closed)));
        assert_eq!(a.spis(), (0, 0));
    }
}

#[test]
fn hybrid_requires_ordered_group_assignments() {
    for variant in 0..3 {
        let (mut a, mut b) = configured(vec![Group::P384, Group::Kem1024], false, |_, c| {
            c.half_open_limit = 2
        });
        let request = a.handle(Event::Control(Command::Start)).unwrap();
        let mut m = Message::parse(&sent(&request)[0]).unwrap();
        let sa = m.payloads.iter_mut().find(|p| p.kind == 33).unwrap();
        let mut offer = proposals(sa.body).unwrap().remove(0);
        let t = &mut offer.transforms;
        let base = t.iter().position(|x| x.kind == 4).unwrap();
        let extra = t.iter().position(|x| x.kind == 6).unwrap();
        match variant {
            0 => {
                t.remove(extra);
            }
            1 => {
                t[base].id = Group::Kem1024 as u16;
                t[extra].id = Group::P384 as u16;
            }
            _ => t[extra].id = u16::MAX,
        }
        let encoded = offer.encode(false).unwrap();
        sa.body = &encoded;
        let response = b.handle(packet(&m.encode().unwrap())).unwrap();
        let notify = Message::parse(&sent(&response)[0]).unwrap();
        assert_eq!(notification(notify.payloads[0].body).unwrap().code, 14);
        assert!(!b.established() && b.negotiated_groups().is_none());
        assert!(
            response
                .iter()
                .all(|v| !matches!(v, Action::InstallChildSa(_)))
        );
    }
}

#[test]
fn standalone_init_envelopes() {
    use usg_ipe::transport::{Frame, TCP_PREFIX};
    for tcp in [false, true] {
        let (mut a, mut b) = pair(vec![Group::Kem1024], false);
        let addr = "127.0.0.1:500".parse().unwrap();
        for p in [&mut a, &mut b] {
            p.endpoints(addr, addr);
            if tcp {
                p.use_tcp();
            }
            p.datagram_limit(if tcp { 576 } else { 1920 }).unwrap();
        }
        let request = a.handle(Event::Control(Command::Start)).unwrap();
        let challenge = deliver(&mut b, &request);
        let retry = deliver(&mut a, &challenge);
        let answer = deliver(&mut b, &retry);
        for (i, flight) in [request, challenge, retry, answer].iter().enumerate() {
            let [p] = sent(flight) else {
                panic!("INIT must be one packet")
            };
            assert_eq!(p[18], 34);
            assert_ne!(p[16], 53);
            let n = p.len();
            let framed = Frame::Ike(p).tcp().unwrap().len();
            assert_eq!(framed, n + 6);
            let prefix = if i == 0 { TCP_PREFIX.len() } else { 0 };
            if !tcp {
                assert!(n <= 1920);
            }
            println!(
                "tcp={tcp} flight={i} ike={n} udp_ip4={} udp_ip6={} tcp_stream={}",
                n + 28,
                n + 48,
                framed + prefix
            );
        }
    }
}

#[test]
fn fragment_integrity_and_recovery() {
    let (mut a, mut b) = pair(vec![Group::P384, Group::Kem1024], false);
    let request = a.handle(Event::Control(Command::Start)).unwrap();
    let challenge = deliver(&mut b, &request);
    let retry = deliver(&mut a, &challenge);
    let answer = deliver(&mut b, &retry);
    let flight = deliver(&mut a, &answer);
    let parts = sent(&flight);
    assert!(parts.len() >= 2);
    let mut invalid = parts[0].clone();
    *invalid.last_mut().unwrap() ^= 1;
    assert!(b.handle(packet(&invalid)).is_err());
    assert!(!b.established());
    for piece in parts[1..].iter().rev() {
        let actions = b.handle(packet(piece)).unwrap();
        assert!(
            actions
                .iter()
                .all(|x| matches!(x, Action::SetFragmentTimer { .. }))
        );
        assert!(b.handle(packet(piece)).unwrap().is_empty());
    }
    let response = b.handle(packet(&parts[0])).unwrap();
    assert_eq!(sent(&response)[0][18], 43);
}

#[test]
fn targeted_delete_retry_and_absent_child() {
    for missing in [false, true] {
        let fault = std::rc::Rc::new(std::cell::Cell::new(None));
        let (mut a, mut b) = configured(vec![Group::Kem1024], false, |initiator, c| {
            if !initiator {
                c.provider = Box::new(FallbackFaultProvider(fault.clone()));
            }
        });
        let first = run(&mut a, &mut b, Command::Start);
        let second = run(&mut a, &mut b, Command::CreateChild);
        let local = second.iter().find(|v| v.initiator).unwrap().inbound;
        let remote = second.iter().find(|v| !v.initiator).unwrap().inbound;
        if missing {
            b.handle(Event::Lifetime(Expiry::Hard(remote))).unwrap();
        }
        let request = a.handle(Event::Control(Command::DeleteSpi(local))).unwrap();
        assert!(a.tunnel_for_spi(local).is_none());
        fault.set(Some(false));
        assert!(b.handle(packet(&sent(&request)[0])).is_err());
        assert_eq!(b.tunnel_for_spi(remote).is_none(), missing);
        let response = deliver(&mut b, &request);
        assert!(b.tunnel_for_spi(remote).is_none());
        assert_eq!(sent(&response), sent(&deliver(&mut b, &request)));
        deliver(&mut a, &response);
        run(&mut a, &mut b, Command::Ping);
        for child in first {
            let peer = if child.initiator { &a } else { &b };
            assert_eq!(peer.tunnel_for_spi(child.inbound), Some(0));
        }
    }
}

#[test]
fn responder_shutdown_has_independent_request_counter() {
    for busy in [false, true] {
        let (mut a, mut b) = pair(vec![Group::Kem1024], false);
        run(&mut a, &mut b, Command::Start);
        if busy {
            a.handle(Event::Control(Command::RekeyChild)).unwrap();
        }
        let request = b.handle(Event::Control(Command::Delete)).unwrap();
        let wire = &sent(&request)[0];
        assert_eq!(&wire[18..24], &[37, 0, 0, 0, 0, 0]);
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(a.handle(packet(&bad)).is_err());
        assert!(a.authenticated());
        let reply = deliver(&mut a, &request);
        assert_eq!(&sent(&reply)[0][18..24], &[37, 40, 0, 0, 0, 0]);
        let done = deliver(&mut b, &reply);
        for actions in [&reply, &done] {
            assert!(actions.iter().any(|x| matches!(x, Action::Closed)));
            assert!(
                actions
                    .iter()
                    .any(|x| matches!(x, Action::DeleteChildSa(_)))
            );
        }
        assert_eq!((a.spis(), b.spis()), ((0, 0), (0, 0)));
    }
}

#[test]
fn crossing_terminal_requests_reply_in_both_directions() {
    for reverse_first in [true, false] {
        let (mut a, mut b) = pair(vec![Group::Kem1024], false);
        run(&mut a, &mut b, Command::Start);
        let left = a.handle(Event::Control(Command::Delete)).unwrap();
        let right = b.handle(Event::Control(Command::Delete)).unwrap();
        let (ra, rb) = if reverse_first {
            (deliver(&mut a, &right), deliver(&mut b, &left))
        } else {
            let response = deliver(&mut b, &left);
            (deliver(&mut a, &right), response)
        };
        for (request, response, flags) in [(&left, &rb, 32), (&right, &ra, 40)] {
            let packet = &sent(response)[0];
            assert_eq!(packet[19], flags);
            assert_eq!(packet[20..24], sent(request)[0][20..24]);
            assert!(response.iter().any(|x| matches!(x, Action::Closed)));
            assert!(
                !response
                    .iter()
                    .any(|x| matches!(x, Action::SetTimer { .. }))
            );
        }
        assert_eq!((a.spis(), b.spis()), ((0, 0), (0, 0)));
    }
}
