//! Exercise the shipped PPK API from the independently linked Rust host.
use std::any::Any;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use usg_ipe::crypto::{Cipher, Group, Prf, Provider, Result, RustCrypto, Scheme, Secret};
use usg_ipe::schedule::{IntAuth, Intermediate, Keys, Schedule};

#[derive(Clone, Copy)]
pub(super) enum Fault {
    ShortOutput,
    Unwind,
}

struct InjectedUnwind;

pub(super) struct FaultingPrf {
    calls: Cell<usize>,
    fault_call: usize,
    fault: Fault,
}

impl FaultingPrf {
    pub(super) fn new(fault_call: usize, fault: Fault) -> Self {
        Self {
            calls: Cell::new(0),
            fault_call,
            fault,
        }
    }

    pub(super) fn calls(&self) -> usize {
        self.calls.get()
    }
}

impl Provider for FaultingPrf {
    fn prf_into(&self, prf: Prf, key: &[u8], parts: &[&[u8]], output: &mut Secret) {
        self.calls.set(self.calls.get() + 1);
        RustCrypto.prf_into(prf, key, parts, output);
        if self.calls.get() == self.fault_call {
            match self.fault {
                Fault::ShortOutput => {
                    output.inline_output(1).unwrap()[0] = 0x9b;
                }
                Fault::Unwind => panic_any(InjectedUnwind),
            }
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

fn seed(keys: &mut Keys, width: usize) {
    keys.d.inline_output(width).unwrap().fill(0x11);
    keys.ei.inline_output(36).unwrap().fill(0x21);
    keys.er.inline_output(36).unwrap().fill(0x22);
    keys.pi.inline_output(width).unwrap().fill(0x33);
    keys.pr.inline_output(width).unwrap().fill(0x44);
}

fn assert_empty(keys: &Keys) {
    for key in [&keys.d, &keys.ei, &keys.er, &keys.pi, &keys.pr] {
        assert!(key.expose().is_empty());
    }
}

fn schedule(provider: &dyn Provider, prf: Prf) -> Schedule<'_> {
    Schedule {
        provider,
        prf,
        ni: &[0x8d; 32],
        nr: &[0xc7; 32],
        spi_i: 3,
        spi_r: 4,
    }
}

fn assert_expected(bytes: &[u8], expected: &str) {
    assert_eq!(bytes.len() * 2, expected.len());
    for (byte, hex) in bytes.iter().zip(expected.as_bytes().chunks_exact(2)) {
        let expected = u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap();
        assert!(*byte == expected);
    }
}

pub(super) fn is_injected(payload: &(dyn Any + Send)) -> bool {
    payload.is::<InjectedUnwind>()
}

// Keep the externally linked call sites and their landing pads visible in
// the host ELF. All secret inputs are synthetic and filled in their owners.
#[inline(never)]
fn exercise(prf: Prf, width: usize, expected: [&str; 3]) {
    let mut keys = Keys::default();
    let mut ppk = Secret::empty();
    ppk.inline_output(32).unwrap().fill(0xa7);
    let real = schedule(&RustCrypto, prf);

    seed(&mut keys, width);
    real.mix_ppk(&mut keys, &ppk).unwrap();
    assert_expected(keys.d.expose(), expected[0]);
    assert_expected(keys.pi.expose(), expected[1]);
    assert_expected(keys.pr.expose(), expected[2]);
    assert!(keys.ei.expose() == [0x21; 36] && keys.er.expose() == [0x22; 36]);

    seed(&mut keys, width);
    assert!(real.mix_ppk(&mut keys, &Secret::empty()).is_err());
    assert_empty(&keys);

    for fault in [Fault::ShortOutput, Fault::Unwind] {
        seed(&mut keys, width);
        let provider = FaultingPrf::new(2, fault);
        let schedule = schedule(&provider, prf);
        match fault {
            Fault::ShortOutput => assert!(schedule.mix_ppk(&mut keys, &ppk).is_err()),
            Fault::Unwind => {
                let payload = catch_unwind(AssertUnwindSafe(|| schedule.mix_ppk(&mut keys, &ppk)))
                    .expect_err("second PRF must unwind");
                assert!(is_injected(payload.as_ref()));
            }
        }
        assert_eq!(provider.calls(), 2);
        assert_empty(&keys);
    }
}

#[inline(never)]
fn exercise_signed(prf: Prf, width: usize, expected: [&str; 2]) {
    let mut keys = Keys::default();
    seed(&mut keys, width);
    let transcript = IntAuth::default();
    let real = schedule(&RustCrypto, prf);
    let long_init = [0x19; 200];
    for (initiator, init, nonce, mac) in [
        (true, &b"INIT"[..], real.nr, expected[0]),
        (false, long_init.as_slice(), real.ni, expected[1]),
    ] {
        let signed = transcript.signed(&real, &keys, initiator, init, b"ID", 3).unwrap();
        let (prefix, remainder) = signed.expose().split_at(init.len());
        let (actual_nonce, actual_mac) = remainder.split_at(nonce.len());
        assert!(prefix == init && actual_nonce == nonce);
        assert_expected(actual_mac, mac);
    }

    for initiator in [false, true] {
        let provider = FaultingPrf::new(1, Fault::ShortOutput);
        let injected = schedule(&provider, prf);
        assert!(transcript.signed(&injected, &keys, initiator, b"INIT", b"ID", 3).is_err());
        assert_eq!(provider.calls(), 1);
    }

    let provider = FaultingPrf::new(1, Fault::Unwind);
    let injected = schedule(&provider, prf);
    let error = catch_unwind(AssertUnwindSafe(|| {
        let _ = transcript.signed(&injected, &keys, true, b"INIT", b"ID", 3);
    }))
    .expect_err("signed octets must unwind after the first PRF");
    assert!(is_injected(error.as_ref()));
    assert_eq!(provider.calls(), 1);
}

pub(super) fn signed_octets() {
    // Independently computed HMAC(SK_p, ID) for each role and PRF.
    exercise_signed(
        Prf::Sha384,
        48,
        [
            "cb2991e93306279297022260418c0c59ef0764a9d2f943d7e3023ffe00d2938259e463de554feff34c2d5bf2d07aa663",
            "9fc130ea61bff4a5a2c7cf20a4adc1a95de44ecaec3e1a03dc111ec45f4f297f718e13cd9664c0548f33fbe98bb34de8",
        ],
    );
    exercise_signed(
        Prf::Sha512,
        64,
        [
            "410aa684128b0f0a0b5fea2058b8cb1a920118cea743fd97d4e5af85606c9bd84ae55588acd7aab4e0f12cb401682d2c98a392d4f6ecd07bfb8a5b9f15dbe5b5",
            "aa695311c392ef9657ba0601fb6089708cca16dc6b085de2ef618c1ea5c39d563da238a6af60225564cf51e3f29c8eb895c5c561776aa0ac3d226432e758e1bb",
        ],
    );
    println!("PASS external signed octets SHA-384 and SHA-512 short/long return and PRF unwind");
}

#[inline(never)]
fn relocate_transcript(source: IntAuth, destination: &mut Option<IntAuth>) {
    *destination = Some(source);
}

fn record_pair(
    transcript: &mut IntAuth,
    schedule: &Schedule<'_>,
    keys: &Keys,
    id: u8,
    valid: bool,
) -> Result<()> {
    let mut request = [0; 32];
    request[16..20].copy_from_slice(&[46, 32, 43, 8]);
    request[23] = id;
    let mut response = request;
    response[19] = if valid { 32 } else { 8 };
    transcript.record(
        schedule,
        keys,
        Intermediate {
            aad: &request,
            plaintext: &[0, 0, 0, 4],
        },
        Intermediate {
            aad: &response,
            plaintext: &[0, 0, 0, 5, 1],
        },
    )
}

pub(super) fn live_transcript() {
    assert_eq!(size_of::<IntAuth>(), size_of::<usize>());
    for (prf, width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
        let mut keys = Keys::default();
        seed(&mut keys, width);
        let real = schedule(&RustCrypto, prf);
        let mut transcript = IntAuth::default();
        for id in 1..=2 {
            record_pair(&mut transcript, &real, &keys, id, true).unwrap();
        }
        let signed =
            |transcript: &IntAuth| transcript.signed(&real, &keys, true, b"INIT", b"ID", 3).unwrap();
        let before = signed(&transcript);
        assert_eq!(before.expose().len(), 4 + real.nr.len() + 3 * width + 4);
        let mut destination = None;
        relocate_transcript(std::hint::black_box(transcript), &mut destination);
        let mut transcript = destination.take().unwrap();
        assert!(record_pair(&mut transcript, &real, &keys, 3, false).is_err());
        assert!(signed(&transcript).expose() == before.expose());

        let provider = FaultingPrf::new(2, Fault::Unwind);
        let injected = schedule(&provider, prf);
        let error = catch_unwind(AssertUnwindSafe(|| {
            record_pair(&mut transcript, &injected, &keys, 3, true)
        }))
        .expect_err("the second transcript PRF must unwind");
        assert!(is_injected(error.as_ref()));
        assert_eq!(provider.calls(), 2);
        assert!(signed(&transcript).expose() == before.expose());
        record_pair(&mut transcript, &real, &keys, 3, true).unwrap();
        assert!(signed(&transcript).expose() != before.expose());
        drop(transcript);
    }
    println!(
        "PASS external live transcript relocation, rejection, PRF unwind and reuse with both PRFs"
    );
}

pub(super) fn run() {
    // Independently computed HMAC(PPK, original key | 0x01) fixtures.
    exercise(
        Prf::Sha384,
        48,
        [
            "e2f5ed28148ab84b7dcde0ae3178b63ed1841175e12abff75e033aef2d59040c47f7b02ecbdae827d476bda7c112032d",
            "74a0ca7957a2f7b5247c9b8cedf809c6ea1f4e6d8b9b8310f4208a0dc49b895b6c48fb0f0e4cfd432f633b13a15776ad",
            "0ab86b634486e532a6c342949bc77437c3613c3a8fe694034da53cf36da2c54bce865ecc24a473d99399d9a16c4ae335",
        ],
    );
    println!("PASS external inline PPK SHA-384 return, empty/short output error and unwind");
    exercise(
        Prf::Sha512,
        64,
        [
            "e0fac0325cbcbf4f5557633db4a7d1a98333722af3d0d3fcec9c3fe3995617e1cdada495efc6910a8500e01168d4cce91c4f31955b4b35dd4bcafc91727ac443",
            "94089dbc113449e05898c52f2c17ab6ad49ce084bfffcb70d29e34e74393f2667cb6dd156ee0cc26043997be557f38e6addd3b2846aee307086f9b18bd5d9617",
            "e0cba9e85b341b38c3aa354b7cc7cabd6044e0821caf22f859ba7eccc41c891486fd50a452924fcc79016286c0b307ff413d66247cb7e45c42ff2c4309a70d69",
        ],
    );
    println!("PASS external inline PPK SHA-512 return, empty/short output error and unwind");
}
