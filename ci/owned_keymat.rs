//! Exercise the public owned SA route across the host and provider boundary.
use super::{tunnel, wipe_check};
use std::collections::VecDeque;
use std::panic::{catch_unwind, panic_any};
use usg_ipe::crypto::{Cipher, RustCrypto};
use usg_ipe::esp_dataplane::{Limits, Plane};
use usg_ipe::ike_fsm::{Action, Child, ChildKeymat, EspIv};
use usg_ipe::wire::{Selector, encode_selectors};

const LIMITS: Limits = Limits {
    soft_bytes: 1000,
    hard_bytes: 2000,
    soft_secs: 60,
    hard_secs: 90,
};

fn child() -> Child {
    let selector = |host| {
        let address = [10, 0, 0, host];
        encode_selectors(&[Selector {
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start: &address,
            end: &address,
        }])
        .unwrap()
    };
    Child {
        inbound: 300,
        outbound: 301,
        initiator: true,
        cipher: Cipher::Aes256Gcm,
        iv: EspIv::Implicit,
        keymat: ChildKeymat::new(&[0x97; 72]).unwrap(),
        tsi: selector(1),
        tsr: selector(2),
    }
}

fn watch(keymat: &ChildKeymat) {
    let bytes = keymat.expose();
    assert_eq!(bytes.len(), 72);
    assert!(bytes.iter().any(|&byte| byte != 0));
    // SAFETY: ChildKeymat exposes its entire initialized, fixed-length heap
    // allocation. The fixture only moves the owner or destroys it after this.
    unsafe { wipe_check::watch(bytes.as_ptr().addr(), &[(0, bytes.len())]) };
}

#[derive(Debug)]
struct InjectedUnwind;

#[inline(never)]
fn unwind_with_keymat(staged: bool) {
    let mut plane = Plane::new(RustCrypto);
    let child = child();
    watch(&child.keymat);
    let mut queue = VecDeque::from([Action::InstallChildSa(child)]);
    if staged {
        plane.apply(queue.pop_front().unwrap(), 0, LIMITS).unwrap();
        wipe_check::assert_cleared();
    }
    std::hint::black_box((&mut plane, &mut queue));
    panic_any(InjectedUnwind);
}

#[inline(never)]
fn direct_install() {
    let mut plane = Plane::new(RustCrypto);
    for accepted in [true, false] {
        let child = child();
        watch(&child.keymat);
        assert_eq!(plane.install(child, 0, LIMITS).is_ok(), accepted);
        wipe_check::assert_cleared();
    }
    plane.apply(Action::DeleteChildSa(300), 0, LIMITS).unwrap();
    assert!(
        plane
            .apply(Action::ActivateChildSa(300), 0, LIMITS)
            .is_err()
    );
}

pub(super) fn run() {
    let mut checked = 0;
    tunnel::reference_owned_keymat(|key| {
        if let Some(key) = key {
            watch(key);
        } else {
            wipe_check::assert_cleared();
            checked += 1;
        }
    });
    assert!(checked >= 8);
    direct_install();
    for staged in [false, true] {
        let error = catch_unwind(|| unwind_with_keymat(staged)).unwrap_err();
        assert!(error.is::<InjectedUnwind>());
        wipe_check::assert_cleared();
    }
    println!(
        "PASS owned Child KEYMAT wiped at free across queued delivery, apply, install, rejection and unwind; rekeys, rollback and delete passed"
    );
}
