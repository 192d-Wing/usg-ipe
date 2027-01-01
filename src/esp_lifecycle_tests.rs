use super::*;
use crate::wire::encode_selectors;

const LIMIT: Limits = Limits {
    soft_bytes: 1 << 18,
    hard_bytes: 1 << 20,
    soft_secs: 60,
    hard_secs: 120,
};
const IP: [u8; 28] = [
    0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 1, 0, 53, 0, 8, 0, 0,
];

fn stage(p: &mut Plane, spi: u32, iv: EspIv, left: bool, dst: u8) -> Result<()> {
    stage_with_limits(p, spi, iv, left, dst, LIMIT)
}
fn stage_with_limits(
    p: &mut Plane,
    spi: u32,
    iv: EspIv,
    left: bool,
    dst: u8,
    limits: Limits,
) -> Result<()> {
    let ts = |addr: [u8; 4]| {
        encode_selectors(&[Selector {
            protocol: 17,
            start_port: 0,
            end_port: 65535,
            start: &addr,
            end: &addr,
        }])
        .unwrap()
    };
    let (inbound, outbound) = if left { (spi, spi + 1) } else { (spi + 1, spi) };
    let key = Secret::new(&[spi as u8 + 1; 72]);
    p.stage(
        ChildInstall {
            inbound,
            outbound,
            initiator: left,
            cipher: Cipher::Aes256Gcm,
            iv,
            keymat: &key,
            tsi: &ts([10, 0, 0, 1]),
            tsr: &ts([10, 0, 0, dst]),
        },
        0,
        limits,
    )
}
fn activate(p: &mut Plane, spi: u32) {
    p.apply(Action::ActivateChildSa(spi), 0, LIMIT).unwrap();
}
fn pair(iv: EspIv) -> (Plane, Plane) {
    let mut tx = Plane::new(RustCrypto);
    let mut rx = Plane::new(RustCrypto);
    stage(&mut tx, 256, iv, true, 2).unwrap();
    stage(&mut rx, 256, iv, false, 2).unwrap();
    activate(&mut tx, 256);
    activate(&mut rx, 257);
    (tx, rx)
}

#[test]
fn esn_wire_window_and_exhaustion() {
    for iv in [EspIv::Explicit, EspIv::Implicit] {
        let (mut tx, mut rx) = pair(iv);
        let base = u64::from(u32::MAX) - 2;
        tx.sad[0].as_mut().unwrap().seq = base;
        rx.sad[0].as_mut().unwrap().replay.top = base;
        let packets: Vec<_> = (0..66).map(|_| tx.protect(&IP, 1).unwrap()).collect();
        assert_eq!(
            packets[2].len(),
            if iv == EspIv::Explicit { 64 } else { 56 }
        );
        assert_eq!(&packets[2][4..8], &[0; 4]);
        if iv == EspIv::Explicit {
            assert_eq!(&packets[2][8..16], &(1u64 << 32).to_be_bytes());
            for missing in [1, 4, 8] {
                let mut short = packets[2].clone();
                short.drain(8..8 + missing);
                assert!(rx.unprotect(&short, 1).is_err());
                assert_eq!(rx.sad[0].as_ref().unwrap().replay.top, base);
            }
        }
        let mut corrupt = packets[65].clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(rx.unprotect(&corrupt, 1).is_err());
        assert_eq!(rx.sad[0].as_ref().unwrap().replay.top, base);
        let (_, mut edge) = pair(iv);
        edge.sad[0].as_mut().unwrap().replay.top = base;
        assert_eq!(edge.unprotect(&packets[65], 1).unwrap(), IP);
        assert!(edge.unprotect(&packets[1], 1).is_err()); // 64 behind
        assert_eq!(edge.unprotect(&packets[2], 1).unwrap(), IP); // 63 behind
        for n in [2, 1, 65, 3] {
            assert_eq!(rx.unprotect(&packets[n], 1).unwrap(), IP);
            assert!(rx.unprotect(&packets[n], 1).is_err());
        }
        assert!(rx.unprotect(&packets[0], 1).is_err());
        tx.sad[0].as_mut().unwrap().seq = u64::MAX - 1;
        assert!(tx.protect(&IP, 1).is_ok());
        assert!(tx.protect(&IP, 1).is_err());
        assert_eq!(tx.poll(1), [Expiry::Hard(256)]);
        assert!(!tx.retire_child(256).unwrap());
    }
}

#[test]
fn authenticated_padding_and_selector_rejection() {
    for iv in [EspIv::Explicit, EspIv::Implicit] {
        let (mut tx, mut rx) = pair(iv);
        for (offset, value) in [(28, 9), (30, 255), (31, 41), (17, 3)] {
            // Each fixture consumes a distinct ESN, including discarded packets.
            let mut wire = tx.protect(&IP, 1).unwrap();
            let sa = tx.sad[0].as_ref().unwrap();
            let seq = sa.seq;
            let body = &mut wire[HEADER + sa.iv_len()..];
            body[..28].copy_from_slice(&IP);
            body[28..32].copy_from_slice(&[1, 2, 2, 4]);
            body[offset] = value;
            // Construct a self-contained invalid inner fixture with a separate
            // sequence number from the valid packet used for layout.
            let n = seq + 1;
            wire[4..8].copy_from_slice(&(n as u32).to_be_bytes());
            if iv == EspIv::Explicit {
                wire[8..16].copy_from_slice(&n.to_be_bytes());
            }
            sa.crypt(
                &RustCrypto,
                true,
                n,
                &n.to_be_bytes(),
                &mut wire[HEADER + sa.iv_len()..],
            )
            .unwrap();
            tx.sad[0].as_mut().unwrap().seq = n;
            let mut plain = [0xa5; 48];
            assert!(rx.unprotect_into(&wire, 1, &mut plain).is_err());
            assert_eq!(plain, [0; 48]);
            let state = rx.sad[0].as_ref().unwrap();
            assert_eq!((state.replay.top, state.bytes), (0, 0));
        }
        assert_eq!(rx.unprotect(&tx.protect(&IP, 1).unwrap(), 1).unwrap(), IP);
    }
}

#[test]
fn reject_unsupported_inner_headers() {
    let (mut tx, _) = pair(EspIv::Explicit);
    for (idx, value) in [(0, 0x46), (6, 32), (6, 128), (7, 1), (9, 50), (9, 51)] {
        let mut ip = IP;
        ip[idx] = value;
        assert!(flow(&ip).is_err());
        assert!(tx.protect(&ip, 1).is_err());
    }
    let mut v6 = [0; 48];
    v6[0] = 96;
    v6[5] = 8;
    for next in [0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254] {
        v6[6] = next;
        assert!(flow(&v6).is_err());
    }
    v6[6] = 17;
    assert!(flow(&v6).is_ok());
    assert_eq!(tx.sad[0].as_ref().unwrap().seq, 0);
}

#[test]
fn overlap_capacity_and_sibling_isolation() {
    for iv in [EspIv::Explicit, EspIv::Implicit] {
        let mut tx = Plane::with_capacity(RustCrypto, 4).unwrap();
        let mut rx = Plane::with_capacity(RustCrypto, 4).unwrap();
        for (spi, dst) in [(256, 2), (258, 3), (260, 2), (262, 3)] {
            stage_with_limits(
                &mut tx,
                spi,
                iv,
                true,
                dst,
                if spi == 262 {
                    Limits {
                        soft_secs: 1,
                        hard_secs: 2,
                        ..LIMIT
                    }
                } else {
                    LIMIT
                },
            )
            .unwrap();
            stage(&mut rx, spi, iv, false, dst).unwrap();
            if spi < 260 {
                activate(&mut tx, spi);
                activate(&mut rx, spi + 1);
            }
        }
        assert!(stage(&mut tx, 264, iv, true, 2).is_err());
        let owner = |spi| Some(if spi % 4 == 0 { 0 } else { 1 });
        let old = tx.select_outbound(&IP, 1, owner).unwrap();
        assert_eq!((old.inbound, old.outbound), (256, 257));
        let mut sibling = IP;
        sibling[19] = 3;
        let first = tx.protect(&sibling, 1).unwrap();
        assert_eq!(rx.unprotect(&first, 1).unwrap(), sibling);
        let delayed = tx.protect(&IP, 1).unwrap();
        assert!(tx.apply(Action::ActivateChildSa(262), 2, LIMIT).is_err());
        tx.apply(Action::DeleteChildSa(262), 2, LIMIT).unwrap();
        assert_eq!(tx.select_outbound(&sibling, 2, owner).unwrap().inbound, 258);
        tx.apply(Action::ActivateChildSa(260), 2, LIMIT).unwrap();
        rx.apply(Action::ActivateChildSa(261), 2, LIMIT).unwrap();
        assert!(
            tx.select_outbound(&IP, 2, |n| Some((n - 256) as u8))
                .is_err()
        );
        let next = tx.select_outbound(&IP, 2, owner).unwrap();
        assert!(next.generation > old.generation);
        assert_eq!(next.inbound, 260);
        let fresh = tx.protect(&IP, 2).unwrap();
        assert_eq!(&fresh[..4], &next.outbound.to_be_bytes());
        assert_eq!(rx.unprotect(&fresh, 2).unwrap(), IP);
        assert_eq!(rx.unprotect(&delayed, 2).unwrap(), IP);
        for (p, spi) in [(&mut tx, 256), (&mut rx, 257)] {
            let slot = p.ordered[p.lookup(spi).unwrap()].1;
            assert!(p.retire_child(spi).unwrap());
            assert!(!p.retire_child(spi).unwrap());
            let sa = p.sad[slot].as_ref().unwrap();
            for key in [&sa.send, &sa.recv] {
                assert!(key.key.inline_is_wiped());
                assert_eq!(*key.salt, [0; 4]);
            }
        }
        assert!(rx.unprotect(&first, 2).is_err());
        let second = tx.protect(&sibling, 2).unwrap();
        assert_eq!(&second[4..8], &2u32.to_be_bytes());
        assert_eq!(rx.unprotect(&second, 2).unwrap(), sibling);
        assert!(tx.select_outbound(&IP, 120, owner).is_err());
    }
}

#[test]
fn expired_winner_does_not_fall_back() {
    for iv in [EspIv::Explicit, EspIv::Implicit] {
        let mut tx = Plane::with_capacity(RustCrypto, 2).unwrap();
        stage(&mut tx, 256, iv, true, 2).unwrap();
        activate(&mut tx, 256);
        stage_with_limits(
            &mut tx,
            258,
            iv,
            true,
            2,
            Limits {
                soft_secs: 1,
                hard_secs: 2,
                ..LIMIT
            },
        )
        .unwrap();
        activate(&mut tx, 258);
        assert_eq!(
            tx.select_outbound(&IP, 1, |_| Some(0)).unwrap().inbound,
            258
        );
        assert!(tx.select_outbound(&IP, 2, |_| Some(0)).is_err());
        assert_eq!(
            tx.select_outbound(&IP, 2, |spi| (spi == 256).then_some(0))
                .unwrap()
                .inbound,
            256
        );
    }
}
