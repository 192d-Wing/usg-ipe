#[path = "support/allocations.rs"]
mod allocations;
use allocations::ALLOCATIONS;
use usg_ipe::{
    crypto::{Cipher, RustCrypto, Secret},
    esp_dataplane::{Expiry, Limits, Plane},
    ike_fsm::{Child, ChildKeymat, EspIv},
    wire::{Selector, encode_selectors},
};
const LIMITS: Limits = Limits {
    soft_bytes: 28,
    hard_bytes: 56,
    soft_secs: 10,
    hard_secs: 20,
};

fn plane(initiator: bool, cipher: Cipher, iv: EspIv) -> Plane {
    let selector = |ip: &[u8]| {
        encode_selectors(&[Selector {
            protocol: 17,
            start_port: 1,
            end_port: 53,
            start: ip,
            end: ip,
        }])
        .unwrap()
    };
    let mut plane = Plane::new(RustCrypto);
    let (inbound, outbound) = if initiator { (256, 257) } else { (257, 256) };
    plane
        .install(
            Child {
                inbound,
                outbound,
                initiator,
                cipher,
                iv,
                keymat: ChildKeymat::new(&std::array::from_fn::<_, 72, _>(|i| i as u8)).unwrap(),
                tsi: selector(&[10, 0, 0, 1]),
                tsr: selector(&[10, 0, 0, 2]),
            },
            0,
            LIMITS,
        )
        .unwrap();
    plane
}

#[test]
fn established_esp_uses_no_heap_after_installation() {
    ALLOCATIONS.set(Some(0));
    let probe = std::hint::black_box(Box::new(std::hint::black_box(1_u8)));
    assert!(ALLOCATIONS.replace(None).unwrap() > 0);
    drop(probe);

    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        for iv in [EspIv::Implicit, EspIv::Explicit] {
            measured_esp(cipher, iv);
        }
    }
}
fn measured_esp(cipher: Cipher, iv: EspIv) {
    let mut left = plane(true, cipher, iv);
    let mut right = plane(false, cipher, iv);
    let mut output = [0; 128];
    let mut plaintext = [0; 128];
    let inner = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 102, 207, 10, 0, 0, 1, 10, 0, 0, 2, 0, 1, 0, 53, 0, 8,
        0, 0,
    ];

    ALLOCATIONS.set(Some(0));
    assert!(left.protect_into(&inner, 1, &mut output[..55]).is_err());
    let length = left.protect_into(&inner, 1, &mut output).unwrap();
    assert_eq!(&output[4..8], &1u32.to_be_bytes());
    let has_iv = iv == EspIv::Explicit;
    let iv_len = if has_iv { 8 } else { 0 };
    assert_eq!(length, 56 + iv_len);
    if has_iv {
        assert_eq!(&output[8..16], &1u64.to_be_bytes());
        output[15] ^= 1;
        assert!(
            right
                .unprotect_into(&output[..length], 1, &mut plaintext)
                .is_err()
        );
        output[15] ^= 1;
    }
    assert!(
        right
            .unprotect_into(&output[..length], 1, &mut plaintext[..length - 9 - iv_len])
            .is_err()
    );
    output[length - 1] ^= 1;
    assert!(
        right
            .unprotect_into(&output[..length], 1, &mut plaintext)
            .is_err()
    );
    assert!(plaintext[..length - 8 - iv_len].iter().all(|&b| b == 0));
    output[length - 1] ^= 1;
    let size = right
        .unprotect_into(&output[..length], 1, &mut plaintext)
        .unwrap();
    assert_eq!(&plaintext[..size], &inner);
    assert!(
        right
            .unprotect_into(&output[..length], 1, &mut plaintext)
            .is_err()
    );
    let length = left.protect_into(&inner, 2, &mut output).unwrap();
    assert_eq!(
        right
            .unprotect_into(&output[..length], 2, &mut plaintext)
            .unwrap(),
        size
    );
    assert!(left.protect_into(&inner, 3, &mut output).is_err());
    assert_eq!(ALLOCATIONS.replace(None), Some(0));
    assert_eq!(left.poll(3), [Expiry::Hard(256)]);
    assert_eq!(right.poll(3), [Expiry::Hard(257)]);
}

#[test]
fn full_sad_rejects_without_allocating_and_reuses_retired_slot() {
    use usg_ipe::ike_fsm::{Action, ChildInstall};
    let ts = encode_selectors(&[Selector {
        protocol: 0,
        start_port: 0,
        end_port: u16::MAX,
        start: &[10, 0, 0, 1],
        end: &[10, 0, 0, 255],
    }])
    .unwrap();
    let keymat = Secret::new(&[1; 72]);
    let child = |spi| ChildInstall {
        inbound: spi,
        outbound: spi + 10,
        initiator: true,
        cipher: Cipher::Aes256Gcm,
        iv: usg_ipe::ike_fsm::EspIv::Implicit,
        keymat: &keymat,
        tsi: &ts,
        tsr: &ts,
    };
    let mut plane = Plane::with_capacity(RustCrypto, 1).unwrap();
    ALLOCATIONS.set(Some(0));
    plane.stage(child(256), 0, LIMITS).unwrap();
    assert!(plane.stage(child(257), 0, LIMITS).is_err());
    plane
        .apply(Action::ActivateChildSa(256), 0, LIMITS)
        .unwrap();
    plane.apply(Action::DeleteChildSa(256), 1, LIMITS).unwrap();
    assert!(
        plane
            .apply(Action::ActivateChildSa(256), 1, LIMITS)
            .is_err()
    );
    plane.stage(child(257), 1, LIMITS).unwrap();
    plane
        .apply(Action::ActivateChildSa(257), 1, LIMITS)
        .unwrap();
    assert_eq!(ALLOCATIONS.replace(None), Some(0));
}
