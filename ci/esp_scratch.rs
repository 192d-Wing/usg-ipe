//! Observe the original ESP destination during synthetic provider failures.
use super::{tunnel::without_allocations, wipe_check};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use usg_ipe::crypto::{Cipher, Error, Group, Prf, Provider, Result, RustCrypto, Scheme, Secret};
use usg_ipe::esp_dataplane::{Limits, Plane};
use usg_ipe::ike_fsm::{Child, ChildKeymat, EspIv};
use usg_ipe::wire::{Selector, encode_selectors};

const IP: [u8; 28] = [
    0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 102, 207, 10, 0, 0, 1, 10, 0, 0, 2, 0, 1, 0, 53, 0, 8, 0, 0,
];
const LIMITS: Limits = Limits {
    soft_secs: 10,
    hard_secs: 20,
    soft_bytes: 1000,
    hard_bytes: 2000,
};

#[derive(Clone, Copy)]
enum Fault {
    None,
    Error,
    Unwind,
}

#[derive(Debug)]
struct Interrupted;

struct ProviderFault<'a> {
    fault: &'a Cell<Fault>,
    allocated: bool,
    iv_len: usize,
}

impl Provider for ProviderFault<'_> {
    fn aead_in_place(
        &self,
        c: Cipher,
        seal: bool,
        k: &Secret,
        n: &[u8; 12],
        a: &[u8],
        body: &mut [u8],
    ) -> Result<()> {
        let fault = self.fault.get();
        if matches!(fault, Fault::None) {
            return RustCrypto.aead_in_place(c, seal, k, n, a, body);
        }
        if !seal {
            RustCrypto.aead_in_place(c, false, k, n, a, body)?;
        }
        assert_eq!(&body[..IP.len()], &IP);
        if self.allocated {
            let prefix = if seal { 8 + self.iv_len } else { 0 };
            let base = body.as_ptr().addr().checked_sub(prefix).unwrap();
            let len = body.len() + if seal { 16 } else { self.iv_len };
            // SAFETY: The allocating wrappers pass their original Vec to the
            // in-place path. Seal reserves eight header and eight possible IV
            // bytes, while open reserves the wire body including explicit IV.
            // These harness allocations are initialized to their full lengths.
            unsafe { wipe_check::watch(base, &[(0, len)]) };
        }
        match fault {
            Fault::None => unreachable!(),
            Fault::Error => Err(Error),
            Fault::Unwind => resume_unwind(Box::new(Interrupted)),
        }
    }

    fn aead(
        &self,
        _: Cipher,
        _: bool,
        _: &Secret,
        _: &[u8; 12],
        _: &[u8],
        _: &[u8],
    ) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn prf_into(&self, _: Prf, _: &[u8], _: &[&[u8]], _: &mut Secret) {
        unreachable!()
    }
    fn initiate_into(&self, _: Group, _: &mut [u8], _: &mut Secret) -> Result<usize> {
        unreachable!()
    }
    fn respond_into(&self, _: Group, _: &[u8], _: &mut [u8], _: &mut Secret) -> Result<usize> {
        unreachable!()
    }
    fn finish_into(&self, _: Group, _: &Secret, _: &[u8], _: &mut Secret) -> Result<()> {
        unreachable!()
    }
    fn signing_key_into(&self, _: Scheme, _: &mut Secret) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn sign(&self, _: Scheme, _: &Secret, _: &[u8]) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn verify(&self, _: Scheme, _: &[u8], _: &[u8], _: &[u8]) -> Result<()> {
        unreachable!()
    }
}

fn plane<P: Provider>(provider: P, initiator: bool, cipher: Cipher, iv: EspIv) -> Plane<P> {
    let selector = |last| {
        let ip = [10, 0, 0, last];
        encode_selectors(&[Selector {
            protocol: 17,
            start_port: 1,
            end_port: 53,
            start: &ip,
            end: &ip,
        }])
        .unwrap()
    };
    let (inbound, outbound) = if initiator { (256, 257) } else { (257, 256) };
    let mut plane = Plane::new(provider);
    plane
        .install(
            Child {
                inbound,
                outbound,
                initiator,
                cipher,
                iv,
                keymat: ChildKeymat::new(&[0x32; 72]).unwrap(),
                tsi: selector(1),
                tsr: selector(2),
            },
            0,
            LIMITS,
        )
        .unwrap();
    plane
}

fn expect_fault(fault: Fault, allocated: bool, mut run: impl FnMut() -> Result<()>) {
    match fault {
        Fault::Error if allocated => assert!(run().is_err()),
        Fault::Error => without_allocations(|| assert!(run().is_err())),
        Fault::Unwind => {
            assert!(matches!(catch_unwind(AssertUnwindSafe(run)), Err(e) if e.is::<Interrupted>()))
        }
        Fault::None => unreachable!(),
    }
}

fn assert_wiped(output: &[u8], used: usize) {
    assert!(output[..used].iter().all(|&byte| byte == 0));
    assert!(output[used..].iter().all(|&byte| byte == 0xa5));
}

fn case(cipher: Cipher, iv: EspIv, allocated: bool, fault: Fault) {
    let iv_len = if iv == EspIv::Explicit { 8 } else { 0 };
    let state = Cell::new(fault);
    let provider = || ProviderFault {
        fault: &state,
        allocated,
        iv_len,
    };
    let mut sender = plane(provider(), true, cipher, iv);
    let mut receiver = plane(provider(), false, cipher, iv);
    let wire_len = 56 + iv_len;
    let mut wire = [0xa5; 128];
    expect_fault(fault, allocated, || {
        if allocated {
            sender.protect(&IP, 1).map(drop)
        } else {
            sender.protect_into(&IP, 1, &mut wire).map(|_| ())
        }
    });
    if allocated {
        wipe_check::assert_cleared();
    } else {
        assert_wiped(&wire, wire_len);
    }

    state.set(Fault::None);
    // The failed send consumed sequence 1. The first usable packet is 2.
    let n = without_allocations(|| sender.protect_into(&IP, 1, &mut wire)).unwrap();
    assert_eq!(n, wire_len);
    assert_eq!(&wire[4..8], &2u32.to_be_bytes());
    if iv_len != 0 {
        assert_eq!(&wire[8..16], &2u64.to_be_bytes());
    }

    let mut output = [0xa5; 128];
    state.set(fault);
    expect_fault(fault, allocated, || {
        if allocated {
            receiver.unprotect(&wire[..n], 1).map(drop)
        } else {
            receiver
                .unprotect_into(&wire[..n], 1, &mut output)
                .map(|_| ())
        }
    });
    if allocated {
        wipe_check::assert_cleared();
    } else {
        assert_wiped(&output, 48);
    }

    state.set(Fault::None);
    let mut tampered = wire;
    tampered[n - 1] ^= 1;
    without_allocations(|| {
        assert!(
            receiver
                .unprotect_into(&tampered[..n], 1, &mut output)
                .is_err()
        );
        assert_wiped(&output, 48);
        // Neither the provider fault nor rejection committed the sequence.
        let length = receiver.unprotect_into(&wire[..n], 1, &mut output).unwrap();
        assert_eq!(&output[..length], &IP);
        assert_wiped(&output[IP.len()..], 48 - IP.len());
        output.fill(0xa5);
        assert!(receiver.unprotect_into(&wire[..n], 1, &mut output).is_err());
        assert!(output.iter().all(|&byte| byte == 0xa5));
    });
    if allocated {
        let next = sender.protect(&IP, 2).unwrap();
        assert_eq!(&next[4..8], &3u32.to_be_bytes());
        assert_eq!(receiver.unprotect(&next, 2).unwrap(), IP);
    }
}

pub(super) fn run() {
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for iv in [EspIv::Implicit, EspIv::Explicit] {
            for allocated in [false, true] {
                for fault in [Fault::Error, Fault::Unwind] {
                    case(cipher, iv, allocated, fault);
                }
            }
        }
    }
    println!(
        "PASS ESP borrowed and allocated cleanup on provider error and unwind, both AEADs and IVs, nonce and replay, zero packet allocations"
    );
}
