//! Exercise real IKE provider callbacks with synthetic sessions and faults.
use super::{tunnel, wipe_check};
use std::cell::Cell;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::rc::Rc;
use usg_ipe::crypto::{Cipher, Error, Group, Prf, Provider, Result, RustCrypto, Scheme, Secret};
use usg_ipe::ike_fsm::{Action, Audit, Command, Event, Peer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Sign,
    Verify,
    Seal,
    Open,
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Success,
    Error,
    Unwind,
}

#[derive(Debug)]
struct InjectedUnwind;

type Observation = Rc<Cell<Option<(usize, usize)>>>;

struct ObserveProvider {
    operation: Operation,
    outcome: Outcome,
    observation: Observation,
    packet_plain: Option<u8>,
    opened_len: Cell<usize>,
}

impl ObserveProvider {
    fn finish<T>(&self, operation: Operation, message: &[u8], result: Result<T>) -> Result<T> {
        if operation != self.operation
            || (matches!(operation, Operation::Seal | Operation::Open)
                && self.observation.get().is_some())
        {
            return result;
        }
        assert!(
            result.is_ok(),
            "real provider callback must succeed before injection"
        );
        match operation {
            Operation::Sign | Operation::Verify => {
                assert!(message.len() > 3 * 64 + 4);
                assert!(message.iter().any(|&byte| byte != 0));
            }
            Operation::Seal | Operation::Open => assert_eq!(message.len(), 12),
        }
        assert!(
            self.observation
                .replace(Some((message.as_ptr().addr(), message.len())))
                .is_none()
        );
        match self.outcome {
            Outcome::Success => result,
            Outcome::Error => Err(Error),
            Outcome::Unwind => panic_any(InjectedUnwind),
        }
    }
}

impl Provider for ObserveProvider {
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
    ) -> Result<Vec<u8>> {
        RustCrypto.aead(c, encrypt, key, nonce, aad, input)
    }

    fn aead_with_key_bytes(
        &self,
        c: Cipher,
        encrypt: bool,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<()> {
        if let Some(kind) = self.packet_plain {
            if aad[18] == 35 {
                assert_eq!(aad[16], kind);
                if encrypt && self.operation == Operation::Seal && self.observation.get().is_none()
                {
                    assert!(body.iter().any(|&byte| byte != 0));
                    self.observation
                        .set(Some((body.as_ptr().addr(), body.len())));
                    match self.outcome {
                        Outcome::Success => (),
                        Outcome::Error => return Err(Error),
                        Outcome::Unwind => panic_any(InjectedUnwind),
                    }
                }
                let result = RustCrypto.aead_with_key_bytes(c, encrypt, key, nonce, aad, body);
                if !encrypt && self.operation == Operation::Verify && result.is_ok() {
                    let end = body.len() - 16;
                    let len = end - 1 - usize::from(body[end - 1]);
                    self.opened_len.set(self.opened_len.get() + len);
                }
                return result;
            }
            return RustCrypto.aead_with_key_bytes(c, encrypt, key, nonce, aad, body);
        }
        let operation = if encrypt {
            Operation::Seal
        } else {
            Operation::Open
        };
        self.finish(
            operation,
            nonce,
            RustCrypto.aead_with_key_bytes(c, encrypt, key, nonce, aad, body),
        )
    }

    fn initiate_into(&self, group: Group, offer: &mut [u8], private: &mut Secret) -> Result<usize> {
        RustCrypto.initiate_into(group, offer, private)
    }

    fn respond_into(
        &self,
        group: Group,
        offer: &[u8],
        response: &mut [u8],
        shared: &mut Secret,
    ) -> Result<usize> {
        RustCrypto.respond_into(group, offer, response, shared)
    }

    fn finish_into(
        &self,
        group: Group,
        private: &Secret,
        response: &[u8],
        shared: &mut Secret,
    ) -> Result<()> {
        RustCrypto.finish_into(group, private, response, shared)
    }

    fn signing_key_into(&self, scheme: Scheme, private: &mut Secret) -> Result<Vec<u8>> {
        RustCrypto.signing_key_into(scheme, private)
    }

    fn sign(&self, scheme: Scheme, key: &Secret, msg: &[u8]) -> Result<Vec<u8>> {
        self.finish(Operation::Sign, msg, RustCrypto.sign(scheme, key, msg))
    }

    fn sign_into(
        &self,
        scheme: Scheme,
        key: &Secret,
        msg: &[u8],
        output: &mut [u8],
    ) -> Result<usize> {
        self.finish(
            Operation::Sign,
            msg,
            RustCrypto.sign_into(scheme, key, msg, output),
        )
    }

    fn verify(&self, scheme: Scheme, key: &[u8], msg: &[u8], signature: &[u8]) -> Result<()> {
        if self.packet_plain.is_some() {
            let result = RustCrypto.verify(scheme, key, msg, signature);
            if self.operation != Operation::Verify {
                return result;
            }
            assert!(result.is_ok());
            assert!(matches!(scheme, Scheme::Ml87));
            // Fixture AUTH plaintext begins with IDr (4-byte payload header,
            // 4-byte ID header, one-byte identity), then AUTH (4-byte payload
            // header, 4-byte method, 14-byte algorithm encoding, signature).
            let offset = 9 + 4 + 4 + 14;
            let base = signature.as_ptr().addr().checked_sub(offset).unwrap();
            let len = self.opened_len.get();
            assert!(len >= offset + signature.len());
            self.observation.set(Some((base, len)));
            return match self.outcome {
                Outcome::Success => result,
                Outcome::Error => Err(Error),
                Outcome::Unwind => {
                    // SAFETY: The fixture derives the original allocation
                    // base from its known payload layout and sums the lengths
                    // of the authenticated decrypted payloads in this flight.
                    unsafe { wipe_check::watch(base, &[(0, len)]) };
                    panic_any(InjectedUnwind)
                }
            };
        }
        self.finish(
            Operation::Verify,
            msg,
            RustCrypto.verify(scheme, key, msg, signature),
        )
    }
}

fn enqueue(
    peer: &mut Peer,
    queue: &mut VecDeque<(bool, Vec<u8>)>,
    actions: Vec<Action>,
    dest: bool,
) -> Result<()> {
    let mut pending = VecDeque::from(actions);
    for _ in 0..24 {
        match pending.pop_front() {
            Some(Action::SendPackets(packets)) => {
                queue.extend(packets.into_iter().map(|packet| (dest, packet)));
            }
            Some(Action::InstallChildSa(child)) => {
                pending.extend(peer.handle(Event::Installed {
                    spi: child.inbound,
                    success: true,
                })?);
            }
            Some(Action::ActivateChildSa(spi)) => {
                pending.extend(peer.handle(Event::Activated { spi, success: true })?);
            }
            Some(_) => {}
            None => return Ok(()),
        }
    }
    panic!("too many local AUTH actions");
}

fn reach_callback(
    initiator: &mut Peer,
    responder: &mut Peer,
    seen: &Observation,
) -> Result<Vec<Action>> {
    let mut queue = VecDeque::new();
    let start = initiator.handle(Event::Control(Command::Start))?;
    enqueue(initiator, &mut queue, start, false)?;
    for _ in 0..64 {
        let (dest, packet) = queue
            .pop_front()
            .expect("packet to reach observed operation");
        let peer = if dest {
            &mut *initiator
        } else {
            &mut *responder
        };
        let output = peer.handle(Event::Packet {
            bytes: &packet,
            source: "127.0.0.1:500".parse().unwrap(),
            half_open: 0,
        });
        if seen.get().is_some() {
            return output;
        }
        enqueue(peer, &mut queue, output?, !dest)?;
    }
    panic!("did not reach observed IKE operation");
}

pub(super) fn assert_cleared(address: usize, len: usize) {
    let mut observed = vec![0xffu8; len];
    let local = libc::iovec {
        iov_base: observed.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: Read only this process, into the initialized local slice. The
    // fixture still owns the peer that supplied the synthetic address and length.
    let actual = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
    assert_eq!(
        usize::try_from(actual).ok(),
        Some(len),
        "read live AUTH scratch"
    );
    let cleared = observed.iter().all(|&byte| byte == 0);
    observed.fill(0);
    assert!(
        cleared,
        "AUTH scratch must be cleared before the peer is dropped"
    );
}

fn exercise(prf: Prf, cipher: Cipher, operation: Operation, outcome: Outcome) {
    let seen = Observation::default();
    let provider = Box::new(ObserveProvider {
        operation,
        outcome,
        observation: Rc::clone(&seen),
        packet_plain: None,
        opened_len: Cell::new(0),
    });
    let (mut initiator, mut responder) = tunnel::reference_auth_peers(prf, cipher, provider);
    let result = catch_unwind(AssertUnwindSafe(|| {
        reach_callback(&mut initiator, &mut responder, &seen)
    }));
    match (operation, outcome) {
        (_, Outcome::Success) => assert!(result.unwrap().is_ok()),
        (Operation::Sign | Operation::Seal | Operation::Open, Outcome::Error) => {
            assert!(result.unwrap().is_err());
        }
        (Operation::Verify, Outcome::Error) => {
            let actions = result.unwrap().unwrap();
            assert!(
                actions
                    .iter()
                    .any(|a| matches!(a, Action::Audit(Audit::AuthenticationFailed)))
            );
            assert!(actions.iter().any(|a| matches!(a, Action::Closed)));
            assert_eq!(initiator.spis(), (0, 0));
        }
        (_, Outcome::Unwind) => {
            assert!(matches!(result, Err(error) if error.is::<InjectedUnwind>()));
        }
    }
    let (address, len) = seen.get().expect("observed provider callback");
    // The AUTH allocation is still live here. A retired nonce stack slot is
    // verified in linked instructions, so we never sample it after return.
    if matches!(operation, Operation::Sign | Operation::Verify) {
        assert_cleared(address, len);
    }
    std::hint::black_box((&initiator, &responder));
}

pub(super) fn run() {
    for prf in [Prf::Sha384, Prf::Sha512] {
        for operation in [Operation::Sign, Operation::Verify] {
            for outcome in [Outcome::Success, Outcome::Error, Outcome::Unwind] {
                exercise(prf, Cipher::Aes256Gcm, operation, outcome);
            }
        }
    }
    println!(
        "PASS IKE_AUTH sign and verify scratch cleared before peer drop on success, error and caught unwind for both PRFs"
    );
}

pub(super) fn nonce_paths() {
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for operation in [Operation::Seal, Operation::Open] {
            for outcome in [Outcome::Success, Outcome::Error, Outcome::Unwind] {
                exercise(Prf::Sha384, cipher, operation, outcome);
            }
        }
    }
    println!(
        "PASS IKE nonce seal and open success, provider error and caught unwind for both AEADs"
    );
}

fn check_plaintext_case(cipher: Cipher, kind: u8, operation: Operation, outcome: Outcome) {
    let seen = Rc::new(Cell::new(None));
    let provider = Box::new(ObserveProvider {
        operation,
        outcome,
        observation: Rc::clone(&seen),
        packet_plain: Some(kind),
        opened_len: Cell::new(0),
    });
    let (mut initiator, mut responder) =
        tunnel::reference_auth_peers(Prf::Sha384, cipher, provider);
    if kind == 46 {
        initiator.datagram_limit(16000).unwrap();
        responder.datagram_limit(16000).unwrap();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        reach_callback(&mut initiator, &mut responder, &seen)
    }));
    let (address, len) = seen.get().expect("observed AUTH plaintext");
    match (operation, outcome) {
        (Operation::Seal, Outcome::Success) => {
            let actions = result.unwrap().unwrap();
            let token = actions
                .iter()
                .find_map(|action| match action {
                    Action::SetTimer { token, .. } => Some(*token),
                    _ => None,
                })
                .unwrap();
            let packets = |actions: Vec<Action>| {
                actions
                    .into_iter()
                    .find_map(|action| match action {
                        Action::SendPackets(packets) => Some(packets),
                        _ => None,
                    })
                    .unwrap()
            };
            let original = packets(actions);
            assert!(
                original
                    .iter()
                    .all(|packet| packet[16] == kind && packet[18] == 35)
            );
            assert_eq!(
                packets(initiator.handle(Event::Timer(token)).unwrap()),
                original
            );
        }
        (Operation::Seal, Outcome::Error) => {
            assert!(result.unwrap().is_err());
            assert_cleared(address, len);
        }
        (Operation::Seal, Outcome::Unwind) => {
            assert!(matches!(result, Err(error) if error.is::<InjectedUnwind>()));
            assert_cleared(address, len);
        }
        (Operation::Verify, Outcome::Success) => {
            assert!(
                result
                    .unwrap()
                    .unwrap()
                    .iter()
                    .any(|a| matches!(a, Action::InstallChildSa(_)))
            );
            assert_cleared(address, len);
        }
        (Operation::Verify, Outcome::Error) => {
            assert!(
                result
                    .unwrap()
                    .unwrap()
                    .iter()
                    .any(|a| matches!(a, Action::Audit(Audit::AuthenticationFailed)))
            );
            assert_cleared(address, len);
        }
        (Operation::Verify, Outcome::Unwind) => {
            assert!(matches!(result, Err(error) if error.is::<InjectedUnwind>()));
            wipe_check::assert_cleared();
        }
        _ => unreachable!(),
    }
    std::hint::black_box((&initiator, &responder));
}

pub(super) fn plaintext_paths() {
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for kind in [46, 53] {
            for operation in [Operation::Seal, Operation::Verify] {
                for outcome in [Outcome::Success, Outcome::Error, Outcome::Unwind] {
                    check_plaintext_case(cipher, kind, operation, outcome);
                }
            }
        }
    }
    println!(
        "PASS SK and SKF plaintext seal and dispatch on return, error and unwind, with encrypted retransmits"
    );
}
