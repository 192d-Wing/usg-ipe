use usg_ipe::{crypto::*, schedule::*, wire::*};
#[test]
fn lengths() {
    let sa = Proposal {
        number: 1,
        protocol: 1,
        spi: &[],
        transforms: vec![
            Transform {
                kind: 1,
                id: 20,
                attributes: &[128, 14, 1, 0],
            },
            Transform {
                kind: 6,
                id: 37,
                attributes: &[],
            },
        ],
    }
    .encode(false)
    .unwrap();
    let m = Message {
        header: Header {
            initiator: 1,
            responder: 0,
            exchange: 34,
            flags: 8,
            id: 0,
        },
        payloads: vec![Payload::new(33, &sa), Payload::new(40, &[7; 32])],
    };
    let v = m.encode().unwrap();
    assert_eq!(Message::parse(&v).unwrap(), m);
    for n in 0..v.len() {
        assert!(Message::parse(&v[..n]).is_err())
    }
    for i in [30, 34, 42, 54] {
        let mut bad = v.clone();
        bad[i] = 255;
        assert!(Message::parse(&bad).is_err())
    }
    assert_eq!(
        parse_chain(250, &[0, 128, 0, 4], false),
        Err(NotifyError::UnsupportedCritical)
    );
    assert!(parse_chain(46, &[0, 0, 0, 29, 0], true).is_err());
    assert!(key_exchange(&[0, 36, 0, 0, 1]).is_err());
}
#[test]
fn bodies() {
    let t = encode_selectors(&[Selector {
        protocol: 6,
        start_port: 1,
        end_port: 443,
        start: &[0; 4],
        end: &[255; 4],
    }])
    .unwrap();
    assert_eq!(selectors(&t).unwrap()[0].end_port, 443);
    for n in 0..t.len() {
        assert!(selectors(&t[..n]).is_err())
    }
    let mut a = encode_auth(Scheme::Ml87, &[0; 4627]).unwrap();
    assert!(authentication(&a).is_ok());
    a[17] = 0;
    assert!(authentication(&a).is_err());
    assert!(
        notification(&[0, 0, 64, 47, 0, 5])
            .unwrap()
            .supports_identity()
    )
}
#[test]
fn schedule() {
    let s = Schedule {
        provider: &RustCrypto,
        prf: Prf::Sha384,
        ni: &[1; 32],
        nr: &[2; 32],
        spi_i: 3,
        spi_r: 4,
    };
    let k = s.initial(&Secret::new(&[5; 48])).unwrap();
    let mut k = s.stir(&k, &Secret::new(&[6; 32])).unwrap();
    assert_eq!(
        hex::encode(k.d.expose()),
        "69f8e7ede0caad9ad686a95e7036d3c33caf722ffa738b258458431b726bac1165eb023fce66ac10c40515fdf417346c"
    );
    s.mix_ppk(&mut k, &Secret::new(&[7; 32])).unwrap();
    assert_eq!(
        hex::encode(s.child(&k.d, KexInputs::new(0).unwrap()).unwrap().expose()),
        "5a82439eb0ecf3c4f19c19ab3bd9e048802e01e6150f38043a2020495422931d0e9190e9ad8f6eae6aaefae6dce501ad3db41a33e41b19c081294b6a5b1e620f557419e5966988cd"
    );
}
#[test]
fn transcript_adjusts_both_lengths_and_chains_directions() {
    let s = Schedule {
        provider: &RustCrypto,
        prf: Prf::Sha384,
        ni: &[1; 32],
        nr: &[2; 32],
        spi_i: 3,
        spi_r: 4,
    };
    let mut transcript = IntAuth::default();
    for mid in 1..=2u8 {
        let keys = Keys {
            d: Secret::new(&[]),
            ei: Secret::new(&[]),
            er: Secret::new(&[]),
            pi: Secret::new(&[mid; 48]),
            pr: Secret::new(&[mid + 2; 48]),
        };
        let mut a = [0; 32];
        a[16..20].copy_from_slice(&[46, 32, 43, 8]);
        a[23] = mid;
        a[27] = 61;
        a[28] = 41;
        a[31] = 33;
        let mut r = a;
        r[19] = 32;
        if mid == 2 {
            assert!(
                transcript
                    .record(
                        &s,
                        &keys,
                        Intermediate {
                            aad: &a,
                            plaintext: &[0, 0, 0, 4]
                        },
                        Intermediate {
                            aad: &a,
                            plaintext: &[0, 0, 0, 5, 1]
                        },
                    )
                    .is_err()
            );
        }
        transcript
            .record(
                &s,
                &keys,
                Intermediate {
                    aad: &a,
                    plaintext: &[0, 0, 0, 4],
                },
                Intermediate {
                    aad: &r,
                    plaintext: &[0, 0, 0, 5, 1],
                },
            )
            .unwrap();
        if mid == 2 {
            assert_eq!(size_of::<IntAuth>(), size_of::<usize>());
            let moved = Box::new(std::hint::black_box(transcript));
            let signed = moved.signed(&s, &keys, true, b"INIT", b"ID", 3).unwrap();
            assert_eq!(
                hex::encode(signed.expose()),
                "494e49540202020202020202020202020202020202020202020202020202020202020202de19d17706860e2749497d0d62bff262a47ce5c08956763325f441a0a1077d3155eb8b656274223b152ff369d1ca5f1acfa076af2e30b33ee38f8e7d6aab4c13012dee632b1acc704804bec2dd06e224bc40bea363a7d6c8161fb66969490cf1727dda1c0bd70a773f74ec0547e8fe27fa61993be0386f2af29a9e4a89a62e51023b4ed96e4099ca727a5fa97990b36500000003"
            );
            transcript = *moved;
        }
    }
}
#[test]
fn kem_roles() {
    for (group, response, n) in [
        (36, false, 1184),
        (36, true, 1088),
        (37, false, 1568),
        (37, true, 1568),
    ] {
        assert!(check_kem(group, response, &vec![0; n]).is_ok());
        assert!(check_kem(group, response, &vec![0; n - 1]).is_err());
    }
    assert!(check_kem(36, true, &[0; 1184]).is_err());
    assert!(check_kem(36, false, &[0; 1088]).is_err())
}

// RFC 7296 §§3.3.1–3.3.5. Handwritten wire image, independent of encoder.
#[test]
fn proposal_list_and_attributes() {
    let image = hex::decode(
        "02000014010100010000000c01000014800e010000000016020100010000000eff00ffff000f0002abcd",
    )
    .unwrap();
    let list = proposals(&image).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].transforms[0].attributes, [128, 14, 1, 0]);
    let t = &list[1].transforms[0];
    assert_eq!((t.kind, t.id), (255, 65535));
    assert_eq!(t.attributes, [0, 15, 0, 2, 171, 205]);
    assert_eq!(
        [
            list[0].encode(true).unwrap(),
            list[1].encode(false).unwrap()
        ]
        .concat(),
        image
    );
    for (offset, value) in [(0, 0), (7, 2), (8, 3), (23, 21), (24, 3), (31, 13), (39, 3)] {
        let mut bad = image.clone();
        bad[offset] = value;
        assert!(proposals(&bad).is_err(), "offset {offset}");
    }
    let mut short = [0xa5; 19];
    assert!(encode_proposal_into(1, 1, &[], &list[0].transforms, true, &mut short).is_err());
    assert_eq!(short, [0xa5; 19]);
}

#[test]
fn mixed_selector_list() {
    let mut image =
        hex::decode("0200000007060010005000500a0000010a000002080000280000ffff").unwrap();
    image.extend([0; 16]);
    image.extend([255; 16]);
    let ts = selectors(&image).unwrap();
    assert_eq!((ts.len(), ts[0].start_port, ts[1].end.len()), (2, 80, 16));
    assert_eq!(encode_selectors(&ts).unwrap(), image);
    for (index, value) in [(0, 1), (0, 3), (15, 3), (20, 9), (23, 39), (25, 1)] {
        let mut bad = image.clone();
        bad[index] = value;
        assert!(selectors(&bad).is_err());
    }
}

#[test]
fn extension_chain_and_wire_ceiling() {
    for inside in [true, false] {
        let mut chain = vec![40, 0, 0, 4, 0, 0, 0, 20];
        chain.extend([1; 16]);
        let parsed = Payloads::parse(250, &chain, inside).unwrap();
        assert_eq!(parsed.iter().map(|p| p.kind).collect::<Vec<_>>(), [250, 40]);
        chain[1] = 128;
        assert_eq!(
            parse_chain(250, &chain, inside),
            Err(NotifyError::UnsupportedCritical)
        );
    }
    let h = Header {
        initiator: 1,
        responder: 0,
        exchange: 34,
        flags: 8,
        id: 0,
    };
    let data = vec![1; 65504];
    let mut out = vec![0; 65536];
    let p = Payload::new(250, &data[..65503]);
    assert_eq!(encode_into(h, [p].into_iter(), &mut out).unwrap(), 65535);
    assert!(MessageView::parse(&out[..65535]).is_ok());
    assert!(MessageView::parse(&out).is_err());
    // Make header and payload lengths self-consistent to isolate the ceiling.
    out[24..28].copy_from_slice(&65536u32.to_be_bytes());
    out[30..32].copy_from_slice(&65508u16.to_be_bytes());
    assert!(MessageView::parse(&out).is_err());
    assert!(encode_into(h, [Payload::new(250, &data)].into_iter(), &mut out).is_err());
}

#[test]
fn pinned_profile_identifiers() {
    // draft-ietf-ipsecme-ikev2-mlkem-09 Table 1, pqc-auth-12 Appendix B.3.
    for response in [true, false] {
        for n in [1567, 1568, 1569] {
            let mut ke = vec![0, 37, 0, 0];
            ke.resize(n + 4, 1);
            assert_eq!(key_exchange(&ke).is_ok(), n == 1568);
            assert_eq!(check_kem(37, response, &ke[4..]).is_ok(), n == 1568);
        }
    }
    let mut auth = hex::decode("0e0000000d300b0609608648016503040313").unwrap();
    auth.extend([7; 4627]);
    assert_eq!(encode_auth(Scheme::Ml87, &[7; 4627]).unwrap(), auth);
    assert!(matches!(authentication(&auth), Ok((Scheme::Ml87, _))));
    assert!(authentication(&auth[..auth.len() - 1]).is_err());
    auth[4] = 15;
    auth[6] = 13;
    auth.splice(18..18, [5, 0]);
    assert!(authentication(&auth).is_err());
}
