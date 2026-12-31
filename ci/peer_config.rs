//! Check the original credential bytes immediately before the CI host frees them.
use super::wipe_check;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use usg_ipe::crypto::{Cipher, Group, Prf, Provider, Result, RustCrypto, Scheme, Secret};
use usg_ipe::ike_fsm::{Config, Peer, Ppk};
use usg_ipe::wire::{Selector, encode_selectors};

const LEN: usize = 32;

fn watch(config: &Config) {
    let base = std::ptr::from_ref(config).addr();
    let keys = [
        &config.signing,
        &config.cookie_key,
        &config.ppk.as_ref().unwrap().key,
    ];
    let ranges = keys.map(|key| {
        let bytes = key.expose();
        assert_eq!(bytes.len(), LEN);
        assert!(bytes.iter().all(|&byte| byte != 0));
        let offset = bytes.as_ptr().addr().checked_sub(base).unwrap();
        assert!(offset <= size_of::<Config>() - LEN);
        (offset, LEN)
    });
    // SAFETY: Config is the watched allocation. Each range is an initialized
    // fixed inline payload, and the fixture neither replaces nor moves it.
    unsafe { wipe_check::watch(base, &ranges) };
}

fn fixture(provider: Box<dyn Provider>) -> Box<Config> {
    let ts = encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: 65535,
        start: &[0; 4],
        end: &[255; 4],
    }])
    .unwrap();
    let mut config = Box::new(Config {
        provider,
        cipher: Cipher::Aes256Gcm,
        prf: Prf::Sha384,
        groups: vec![Group::Kem768],
        scheme: Scheme::Ml65,
        signing: Secret::empty(),
        peer_key: Vec::new(),
        local_id: vec![1],
        peer_id: vec![2],
        tsi: ts.clone(),
        tsr: ts,
        ppk: Some(Ppk {
            id: vec![1],
            key: Secret::empty(),
            mandatory: true,
        }),
        cookie_key: Secret::empty(),
        half_open_limit: 1,
    });
    config.signing.inline_output(LEN).unwrap().fill(0x71);
    config.cookie_key.inline_output(LEN).unwrap().fill(0x82);
    config
        .ppk
        .as_mut()
        .unwrap()
        .key
        .inline_output(LEN)
        .unwrap()
        .fill(0x93);
    config
}

#[derive(Debug)]
struct InjectedUnwind;

struct PanicOnDrop;

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        panic_any(InjectedUnwind);
    }
}

impl Provider for PanicOnDrop {
    fn prf_into(&self, _: Prf, _: &[u8], _: &[&[u8]], _: &mut Secret) {
        unreachable!()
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

#[inline(never)]
fn construct(config: Box<Config>, default_capacity: bool) -> Result<Peer> {
    if default_capacity {
        Peer::new(config, true)
    } else {
        Peer::with_child_capacity(config, true, 2)
    }
}

pub(super) fn run() {
    for default_capacity in [true, false] {
        let valid = fixture(Box::new(RustCrypto));
        watch(&valid);
        let peer = construct(valid, default_capacity).unwrap();
        wipe_check::assert_pending();
        drop(peer);
        wipe_check::assert_cleared();

        let mut invalid = fixture(Box::new(RustCrypto));
        invalid.groups.clear();
        watch(&invalid);
        assert!(construct(invalid, default_capacity).is_err());
        wipe_check::assert_cleared();

        let mut invalid = fixture(Box::new(PanicOnDrop));
        invalid.groups.clear();
        watch(&invalid);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = construct(invalid, default_capacity);
        }));
        assert!(result.unwrap_err().is::<InjectedUnwind>());
        wipe_check::assert_cleared();
    }

    let overflow = fixture(Box::new(RustCrypto));
    watch(&overflow);
    assert!(Peer::with_child_capacity(overflow, true, usize::MAX).is_err());
    wipe_check::assert_cleared();
    println!(
        "PASS external boxed peer credentials cleared at free on drop, rejection, reservation failure and unwind"
    );
}
