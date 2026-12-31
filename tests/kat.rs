use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::{DecapsulationKey, MlKem768, MlKem1024, kem::KeyExport};
use serde_json::Value;
use signature::Keypair;
use usg_ipe::crypto::*;

#[test]
fn sha256_compression_dispatch_known_answers() {
    use sha2::{Digest, Sha224, Sha256};

    assert_eq!(
        Sha224::digest(b"abc").as_slice(),
        hex::decode("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7").unwrap()
    );
    // NIST's 56-byte sample uses two compression blocks after padding.
    let mut hash = Sha256::new();
    for part in b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".chunks(7) {
        hash.update(part);
    }
    assert_eq!(
        hash.finalize().as_slice(),
        hex::decode("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1").unwrap()
    );

    // The empty compression slice must preserve the caller's full state.
    let expected = [0x31, 0x67, 0xffff_ffff, 0x80, 0, 5, 6, 7];
    let mut state = expected;
    sha2::block_api::compress256(&mut state, &[]);
    assert_eq!(state, expected);
}

#[cfg(panic = "unwind")]
#[test]
fn sha256_original_owner_unwinds_after_compressing_and_buffering() {
    use sha2::{Digest, Sha256};
    use std::panic::{catch_unwind, resume_unwind};

    struct Interrupted;
    let result = catch_unwind(|| {
        let mut hash = Sha256::new();
        hash.update([0x5a; 117]);
        std::hint::black_box(&mut hash);
        resume_unwind(Box::new(Interrupted));
    });
    assert!(result.unwrap_err().is::<Interrupted>());
}

#[test]
fn shake_in_place_output_and_boundaries() {
    use shake::{ExtendableOutput, Shake, ShakeXof, Update, XofReader};

    fn check<const RATE: usize>(expected: &str) {
        let expected = hex::decode(expected).unwrap();
        let mut empty = ShakeXof::<RATE>::default();
        let mut short = [0; 64];
        empty.read(&mut []);
        assert!(empty.absorber().is_none());
        empty.read(&mut short[..expected.len()]);
        assert_eq!(&short[..expected.len()], &expected);

        let input = [0x7b; 401];
        for len in [RATE - 1, RATE, RATE + 1, 2 * RATE + 11] {
            let mut reference = Shake::<RATE>::default();
            reference.update(&input[..len]);
            let mut expected = [0; 405];
            reference.finalize_xof().read(&mut expected);

            let mut sponge = ShakeXof::<RATE>::default();
            for part in input[..len].chunks(19) {
                sponge.absorber().unwrap().update(part);
            }
            let mut output = [0; 405];
            for part in output.chunks_mut(37) {
                sponge.read(part);
                sponge.read(&mut []);
            }
            assert_eq!(output, expected);
        }
    }

    // NIST's SHAKE128 and SHAKE256 examples for the zero-bit message.
    check::<168>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    check::<136>(concat!(
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd",
        "75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
    ));
}

#[cfg(target_endian = "little")]
#[test]
fn shake_short_input_crosses_rate_boundaries() {
    use shake::{ExtendableOutput, Shake256, Update, XofReader, with_short_shake256};

    let input: [u8; 135] = core::array::from_fn(|i| (i * 11) as u8);
    for len in [0, 32, 48, 64, 134, 135] {
        let mut reference = Shake256::default();
        reference.update(&input[..len]);
        let mut expected = [0; 293];
        reference.finalize_xof().read(&mut expected);
        let mut output = [0; 293];
        with_short_shake256(&input[..len], |reader| {
            reader.read(&mut output[..8]);
            for byte in &mut output[8..138] {
                reader.read(core::slice::from_mut(byte));
            }
            reader.read(&mut []);
            reader.read(&mut output[138..]);
        });
        assert_eq!(output, expected);
    }
}

#[cfg(all(target_endian = "little", panic = "unwind"))]
#[test]
fn shake_short_input_scope_unwinds() {
    use std::panic::{catch_unwind, resume_unwind};

    struct Interrupted;
    let result = catch_unwind(|| {
        shake::with_short_shake256(&[0x31; 64], |reader| {
            reader.read(&mut [0; 137]);
            resume_unwind(Box::new(Interrupted));
        });
    });
    assert!(result.unwrap_err().is::<Interrupted>());
}

#[cfg(panic = "unwind")]
#[test]
fn shake_in_place_owner_unwinds_in_both_phases() {
    use shake::{ShakeXof, Update, XofReader};
    use std::panic::{catch_unwind, resume_unwind};

    struct Interrupted(bool);
    for squeezing in [false, true] {
        let result = catch_unwind(|| {
            let mut sponge = ShakeXof::<136>::default();
            sponge.absorber().unwrap().update(&[0x5a; 161]);
            if squeezing {
                sponge.read(&mut [0; 137]);
            }
            std::hint::black_box(&mut sponge);
            resume_unwind(Box::new(Interrupted(squeezing)));
        });
        assert_eq!(
            result.unwrap_err().downcast::<Interrupted>().unwrap().0,
            squeezing
        );
    }
}

#[cfg(panic = "unwind")]
#[test]
fn aead_constructor_scopes_unwind() {
    use aes_gcm::aead::AeadInOut;
    use std::panic::{catch_unwind, resume_unwind};

    #[derive(Debug, PartialEq)]
    struct Interrupted(u8);

    let aes = catch_unwind(|| {
        aes_gcm::ScopedAes256Gcm::with_key((&[0x31; 32]).into(), |cipher| {
            let mut data = [0x55; 16];
            cipher
                .encrypt_inout_detached((&[0x42; 12]).into(), b"aad", data.as_mut_slice().into())
                .unwrap();
            resume_unwind(Box::new(Interrupted(1)));
        });
    });
    assert_eq!(
        aes.unwrap_err().downcast_ref::<Interrupted>(),
        Some(&Interrupted(1))
    );

    let fill = catch_unwind(|| {
        poly1305::Poly1305::with_generated_key(
            |key| {
                key.fill(0x63);
                resume_unwind(Box::new(Interrupted(2)));
            },
            |_, ()| panic!("unexpected continuation"),
        );
    });
    assert_eq!(
        fill.unwrap_err().downcast_ref::<Interrupted>(),
        Some(&Interrupted(2))
    );

    let poly = catch_unwind(|| {
        poly1305::PacketPoly1305::with_generated_key(
            |key| key.fill(0x63),
            |mac, ()| {
                use poly1305::universal_hash::UniversalHash;
                mac.update_padded(b"test message");
                let mut tag = zeroize::Zeroizing::new(poly1305::Tag::default());
                mac.finalize_into(&mut tag);
                std::hint::black_box(&*tag);
                resume_unwind(Box::new(Interrupted(3)));
            },
        );
    });
    assert_eq!(
        poly.unwrap_err().downcast_ref::<Interrupted>(),
        Some(&Interrupted(3))
    );
}

#[test]
fn aes_gcm_buffer_boundaries() {
    use aes_gcm::aead::{AeadInOut, inout::InOutBuf};

    let nonce = (&[0x42; 12]).into();
    aes_gcm::ScopedAes256Gcm::with_key((&[0x31; 32]).into(), |cipher| {
        let message = [0x6b; 145];
        for len in [0, 1, 15, 16, 17, 48, 63, 64, 65, 128, 145] {
            let input = &message[..len];
            let mut in_place = [0x6b; 145];
            let mut ciphertext = [0xa5; 145];
            let tag = cipher
                .encrypt_inout_detached(nonce, b"aad", (&mut in_place[..len]).into())
                .unwrap();
            let out_of_place_tag = cipher
                .encrypt_inout_detached(
                    nonce,
                    b"aad",
                    InOutBuf::new(input, &mut ciphertext[..len]).unwrap(),
                )
                .unwrap();
            assert_eq!(out_of_place_tag, tag);
            assert_eq!(&ciphertext[..len], &in_place[..len]);
            assert!(ciphertext[len..].iter().all(|&byte| byte == 0xa5));

            let mut output = [0xa5; 145];
            let mut invalid_tag = tag;
            invalid_tag[0] ^= 1;
            assert!(
                cipher
                    .decrypt_inout_detached(
                        nonce,
                        b"aad",
                        InOutBuf::new(&ciphertext[..len], &mut output[..len]).unwrap(),
                        &invalid_tag,
                    )
                    .is_err()
            );
            assert_eq!(output, [0xa5; 145]);
            cipher
                .decrypt_inout_detached(
                    nonce,
                    b"aad",
                    InOutBuf::new(&ciphertext[..len], &mut output[..len]).unwrap(),
                    &tag,
                )
                .unwrap();
            assert_eq!(&output[..len], input);
            assert!(output[len..].iter().all(|&byte| byte == 0xa5));
        }
    });
}

#[cfg(panic = "unwind")]
#[test]
fn ctr_keystream_owner_unwinds_after_backend_write() {
    use aes_gcm::{
        aead::{AeadInOut, KeyInit},
        aes::Aes256Enc,
        aes::cipher::{
            Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
            ParBlocksSizeUser,
            consts::{U4, U12, U16},
            inout::InOut,
        },
    };
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    };

    struct Interrupted;
    struct TestCipher {
        aes: Aes256Enc,
        calls: Cell<usize>,
        stop: usize,
    }

    impl BlockSizeUser for TestCipher {
        type BlockSize = U16;
    }
    impl ParBlocksSizeUser for TestCipher {
        type ParBlocksSize = U4;
    }
    impl BlockCipherEncrypt for TestCipher {
        fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
            f.call(self);
        }
    }
    impl BlockCipherEncBackend for TestCipher {
        fn encrypt_block(&self, block: InOut<'_, '_, Block<Self>>) {
            self.aes.encrypt_block_inout(block);
            let calls = self.calls.get();
            self.calls.set(calls + 1);
            if calls == self.stop {
                resume_unwind(Box::new(Interrupted));
            }
        }
    }

    let nonce = (&[0x42; 12]).into();
    let key = (&[0x31; 32]).into();
    let real = aes_gcm::AesGcm::<_, U12>::from(Aes256Enc::new(key));
    for len in [5, 16, 64] {
        let mut ciphertext = [0xa5; 64];
        let tag = real
            .encrypt_inout_detached(nonce, b"aad", (&mut ciphertext[..len]).into())
            .unwrap();
        for encrypt in [false, true] {
            // Stop after the tag mask (1) or the first payload block (2).
            for stop in [1, 2] {
                let backend = TestCipher {
                    aes: Aes256Enc::new(key),
                    calls: Cell::new(0),
                    stop,
                };
                let cipher = aes_gcm::AesGcm::<_, U12>::from(&backend);
                let original = if encrypt { [0xa5; 64] } else { ciphertext };
                let mut body = original;
                let result = catch_unwind(AssertUnwindSafe(|| {
                    if encrypt {
                        cipher
                            .encrypt_inout_detached(nonce, b"aad", (&mut body[..len]).into())
                            .map(|_| ())
                    } else {
                        cipher.decrypt_inout_detached(
                            nonce,
                            b"aad",
                            (&mut body[..len]).into(),
                            &tag,
                        )
                    }
                }));
                assert!(result.unwrap_err().is::<Interrupted>());
                assert_eq!(backend.calls.get(), stop + 1);
                assert_eq!(body, original);
            }
        }
    }
}

fn vectors(file: &str) -> Vec<Value> {
    serde_json::from_slice(&std::fs::read(format!("tests/vectors/{file}.json")).unwrap()).unwrap()
}
fn b(t: &Value, k: &str) -> Vec<u8> {
    hex::decode(t[k].as_str().unwrap()).unwrap()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", panic = "unwind"))]
#[test]
fn digest_finalizer_preserves_truncation_and_unwinds() {
    use sha2::digest::{
        InvalidOutputSize, Output,
        block_api::{
            Block, BlockSizeUser, Buffer, BufferKindUser, CtOutWrapper, Eager, FixedOutputCore,
            OutputSizeUser, TruncSide, UpdateCore, VariableOutputCore,
        },
        typenum::{U16, U32, U64},
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct FixtureCore {
        panic_after_output: bool,
    }

    impl BlockSizeUser for FixtureCore {
        type BlockSize = U64;
    }
    impl BufferKindUser for FixtureCore {
        type BufferKind = Eager;
    }
    impl OutputSizeUser for FixtureCore {
        type OutputSize = U64;
    }
    impl UpdateCore for FixtureCore {
        fn update_blocks(&mut self, _: &[Block<Self>]) {}
    }
    impl VariableOutputCore for FixtureCore {
        const TRUNC_SIDE: TruncSide = TruncSide::Right;

        fn new(output_size: usize) -> std::result::Result<Self, InvalidOutputSize> {
            Ok(Self {
                panic_after_output: output_size == 16,
            })
        }

        fn finalize_variable_core(&mut self, _: &mut Buffer<Self>, output: &mut Output<Self>) {
            for (index, byte) in output.iter_mut().enumerate() {
                *byte = u8::try_from(index).unwrap();
            }
            assert!(
                !self.panic_after_output,
                "fixture unwind after digest write"
            );
        }
    }

    let mut regular = CtOutWrapper::<FixtureCore, U32>::default();
    let mut truncated = Output::<CtOutWrapper<FixtureCore, U32>>::default();
    regular.finalize_fixed_core(
        &mut Buffer::<CtOutWrapper<FixtureCore, U32>>::default(),
        &mut truncated,
    );
    assert!(truncated.iter().copied().eq(32..64));

    let mut panicking = CtOutWrapper::<FixtureCore, U16>::default();
    let mut untouched = Output::<CtOutWrapper<FixtureCore, U16>>::default();
    untouched.fill(0xa5);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        panicking.finalize_fixed_core(
            &mut Buffer::<CtOutWrapper<FixtureCore, U16>>::default(),
            &mut untouched,
        );
    }));
    assert!(unwound.is_err());
    assert_eq!(untouched.as_slice(), &[0xa5; 16]);
}

#[test]
fn acvp_hmac() {
    let mut output = Secret::new(&[0xa5; 129]);
    for (name, p) in [("384", Prf::Sha384), ("512", Prf::Sha512)] {
        let rows = vectors(name);
        assert!(rows.len() >= 13);
        for t in rows {
            let tag = b(&t, "mac");
            assert!(!tag.is_empty());
            RustCrypto.prf_into(p, &b(&t, "key"), &[&b(&t, "msg")], &mut output);
            assert_eq!(output.expose().len(), if name == "384" { 48 } else { 64 });
            assert_eq!(&output.expose()[..tag.len()], tag);
        }
    }
}
#[test]
fn acvp_kem() {
    let keys = vectors("kem");
    let enc = vectors("ML-KEM-encapDecap-FIPS203");
    assert_eq!((keys.len(), enc.len()), (2, 2));
    for (t, e) in keys.iter().zip(enc) {
        let seed = [b(t, "d"), b(t, "z")].concat();
        macro_rules! run {
            ($ty:ty,$group:expr) => {{
                let dk = DecapsulationKey::<$ty>::from_seed(seed.as_slice().try_into().unwrap());
                assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), b(t, "ek"));
                let ek = ml_kem::EncapsulationKey::<$ty>::new(
                    b(&e, "ek").as_slice().try_into().unwrap(),
                )
                .unwrap();
                let (ct, ss) =
                    ek.encapsulate_deterministic(b(&e, "m").as_slice().try_into().unwrap());
                assert_eq!(ct.as_slice(), b(&e, "c"));
                assert_eq!(ss.as_slice(), b(&e, "k"));
                let mut short = vec![0xa5; ct.len() - 1];
                let mut shared = Secret::new(&[0xa5; 48]);
                assert!(
                    RustCrypto
                        .respond_into($group, &b(&e, "ek"), &mut short, &mut shared)
                        .is_err()
                );
                assert!(short.iter().all(|&byte| byte == 0xa5));
                assert_eq!(shared.expose(), &[0xa5; 48]);
                let (ct, ss) = dk
                    .encapsulation_key()
                    .encapsulate_deterministic(b(&e, "m").as_slice().try_into().unwrap());
                let private = Secret::new(&seed);
                assert!(
                    RustCrypto
                        .finish_into($group, &private, &ct[1..], &mut shared)
                        .is_err()
                );
                assert_eq!(shared.expose(), &[0xa5; 48]);
                RustCrypto
                    .finish_into($group, &private, &ct, &mut shared)
                    .unwrap();
                assert_eq!(shared.expose(), ss.as_slice());
            }};
        }
        match t["parameter"].as_str().unwrap() {
            "ML-KEM-768" => run!(MlKem768, Group::Kem768),
            "ML-KEM-1024" => run!(MlKem1024, Group::Kem1024),
            _ => panic!(),
        }
    }
}
#[test]
fn acvp_dsa() {
    let keys = vectors("ML-DSA-keyGen-FIPS204");
    let sigs = vectors("ML-DSA-sigVer-FIPS204");
    assert_eq!((keys.len(), sigs.len()), (2, 4));
    for t in keys.iter().chain(&sigs) {
        macro_rules! run {
            ($ty:ty) => {{
                let pk = b(t, "pk");
                if t["seed"].is_string() {
                    let seed = Secret::new(&b(t, "seed"));
                    ml_dsa::ExpandedSigningKey::<$ty>::with_seed(
                        seed.expose().try_into().unwrap(),
                        |_, public| assert_eq!(public.as_slice(), pk),
                    );
                } else {
                    let vk = ml_dsa::VerifyingKey::<$ty>::decode(pk.as_slice().try_into().unwrap());
                    let valid = ml_dsa::Signature::try_from(b(t, "signature").as_slice())
                        .is_ok_and(|sig| {
                            vk.verify_with_context(&b(t, "message"), &b(t, "context"), &sig)
                        });
                    assert_eq!(valid, t["testPassed"].as_bool().unwrap());
                }
            }};
        }
        match t["parameter"].as_str().unwrap() {
            "ML-DSA-65" => run!(MlDsa65),
            "ML-DSA-87" => run!(MlDsa87),
            _ => panic!(),
        }
    }
}
fn check(c: Cipher, key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8], mut ct: Vec<u8>) {
    let key = Secret::new(key);
    let iv = iv.try_into().unwrap();
    assert_eq!(RustCrypto.aead(c, true, &key, iv, aad, pt).unwrap(), ct);
    assert_eq!(RustCrypto.aead(c, false, &key, iv, aad, &ct).unwrap(), pt);
    let mut in_place = pt.to_vec();
    in_place.resize(pt.len() + 16, 0);
    RustCrypto
        .aead_in_place(c, true, &key, iv, aad, &mut in_place)
        .unwrap();
    assert_eq!(in_place, ct);
    RustCrypto
        .aead_in_place(c, false, &key, iv, aad, &mut in_place)
        .unwrap();
    assert_eq!(&in_place[..pt.len()], pt);
    ct[0] ^= 1;
    assert!(RustCrypto.aead(c, false, &key, iv, aad, &ct).is_err());
    assert!(
        RustCrypto
            .aead_in_place(c, false, &key, iv, aad, &mut ct)
            .is_err()
    );
}
#[test]
fn cavp_gcm() {
    let rows = vectors("aes");
    assert!(!rows.is_empty());
    for t in rows {
        check(
            Cipher::Aes256Gcm,
            &b(&t, "Key"),
            &b(&t, "IV"),
            &b(&t, "AAD"),
            &b(&t, "PT"),
            [b(&t, "CT"), b(&t, "Tag")].concat(),
        )
    }
}
#[test]
fn rfc8439() {
    check(Cipher::ChaCha20Poly1305,&(128..160).collect::<Vec<_>>(),&hex::decode("070000004041424344454647").unwrap(),&hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap(),b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",hex::decode("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691").unwrap())
}
#[test]
fn poly1305_packet_modulus_edges() {
    use poly1305::{PacketPoly1305, Tag, universal_hash::UniversalHash};

    // RFC 8439 Appendix A.3 vectors 8 and 9 exercise p and p - 1.
    let mut at_p = [0xff; 48];
    at_p[16..32].fill(0xfe);
    at_p[16] = 0xfb;
    at_p[32..].fill(1);
    let mut below_p = [0xff; 16];
    below_p[0] = 0xfd;
    let mut below_tag = [0xff; 16];
    below_tag[0] = 0xfa;

    for (r, message, expected) in [(1, &at_p[..], [0; 16]), (2, &below_p[..], below_tag)] {
        PacketPoly1305::with_generated_key(
            |key| key[0] = r,
            |mac, ()| {
                mac.update_padded(message);
                let mut tag = Tag::default();
                mac.finalize_into(&mut tag);
                assert_eq!(tag.as_slice(), expected);
            },
        );
    }
}

#[test]
fn exchanges() {
    for g in [Group::P384, Group::X25519, Group::Kem768, Group::Kem1024] {
        let mut sk = Secret::new(&[0xa5; 64]);
        let mut short = [0xa5; 31];
        assert!(RustCrypto.initiate_into(g, &mut short, &mut sk).is_err());
        assert_eq!(short, [0xa5; 31]);
        assert_eq!(sk.expose(), &[0xa5; 64]);
        let mut pk = [0; MAX_KE_BYTES];
        let len = RustCrypto.initiate_into(g, &mut pk, &mut sk).unwrap();
        let pk = &pk[..len];
        let mut k = Secret::empty();
        let mut finished = Secret::empty();
        let mut ct = [0; MAX_KE_BYTES];
        assert!(
            RustCrypto
                .respond_into(g, &pk[1..], &mut ct, &mut k)
                .is_err()
        );
        let len = RustCrypto.respond_into(g, pk, &mut ct, &mut k).unwrap();
        RustCrypto
            .finish_into(g, &sk, &ct[..len], &mut finished)
            .unwrap();
        assert!(matches_tag(k.expose(), finished.expose()));
    }
}
#[test]
fn signatures() {
    for s in [Scheme::Ml65, Scheme::Ml87, Scheme::SlhSha2_256s] {
        let mut sk = Secret::empty();
        let pk = RustCrypto.signing_key_into(s, &mut sk).unwrap();
        let mut short = [0xa5];
        assert!(RustCrypto.sign_into(s, &sk, b"msg", &mut short).is_err());
        assert_eq!(short, [0xa5]);
        assert!(
            RustCrypto
                .sign_into(s, &Secret::empty(), b"msg", &mut short)
                .is_err()
        );
        assert_eq!(short, [0xa5]);
        let sig = RustCrypto.sign(s, &sk, b"msg").unwrap();
        RustCrypto.verify(s, &pk, b"msg", &sig).unwrap();
        assert!(RustCrypto.verify(s, &pk, b"other", &sig).is_err())
    }
}

#[cfg(panic = "unwind")]
#[test]
fn signing_key_scopes_unwind() {
    use std::panic::{catch_unwind, resume_unwind};

    struct Interrupted;
    let seed = Secret::new(&[0x31; 32]);
    let result = catch_unwind(|| {
        ml_dsa::ExpandedSigningKey::<MlDsa87>::with_seed(
            seed.expose().try_into().unwrap(),
            |_, _| {
                resume_unwind(Box::new(Interrupted));
            },
        );
    });
    assert!(result.unwrap_err().is::<Interrupted>());

    let serialized = Secret::new(&[0x42; 128]);
    let result = catch_unwind(|| {
        slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::with_serialized_key(serialized.expose(), |_| {
            resume_unwind(Box::new(Interrupted));
        })
        .unwrap();
    });
    assert!(result.unwrap_err().is::<Interrupted>());
}

// ACVP supplies expanded test keys, whereas production only accepts seeds.
#[test]
#[allow(deprecated)]
fn acvp_decap() {
    let cases = vectors("decap");
    assert_eq!(cases.len(), 4);
    for (t, (id, valid)) in cases
        .iter()
        .zip([(86, true), (87, false), (96, true), (97, false)])
    {
        assert_eq!(t["tcId"], id);
        assert_eq!(t["testPassed"], valid);
        macro_rules! run {
            ($ty:ty) => {{
                let raw = Secret::new(&b(t, "dk"));
                let dk = DecapsulationKey::<$ty>::from_expanded(raw.expose().try_into().unwrap())
                    .unwrap();
                let mut k = Secret::empty();
                dk.decapsulate_into(
                    b(t, "c").as_slice().try_into().unwrap(),
                    k.inline_output(32).unwrap().try_into().unwrap(),
                );
                assert!(matches_tag(k.expose(), &b(t, "k")));
            }};
        }
        if id < 96 {
            run!(MlKem768)
        } else {
            run!(MlKem1024)
        }
    }
}
#[test]
#[allow(deprecated)]
fn acvp_sign() {
    let cases = vectors("sigGen");
    assert_eq!(cases.len(), 2);
    for (t, id) in cases.iter().zip([45, 66]) {
        assert_eq!(t["tcId"], id);
        assert!(b(t, "context").is_empty());
        macro_rules! run {
            ($ty:ty) => {{
                let raw = Secret::new(&b(t, "sk"));
                let sk = ml_dsa::ExpandedSigningKey::<$ty>::from_expanded(
                    raw.expose().try_into().unwrap(),
                );
                let sig = sk.sign_deterministic(&b(t, "message"), &[]).unwrap();
                assert_eq!(sig.encode().as_slice(), b(t, "signature"));
            }};
        }
        if id == 45 {
            run!(MlDsa65)
        } else {
            run!(MlDsa87)
        }
    }
}
#[test]
fn drop_contracts() {
    fn requires_drop<T: zeroize::ZeroizeOnDrop>() {
        assert!(std::mem::needs_drop::<T>())
    }
    requires_drop::<Secret>();
    requires_drop::<DecapsulationKey<MlKem768>>();
    requires_drop::<DecapsulationKey<MlKem1024>>();
    requires_drop::<ml_dsa::SigningKey<MlDsa65>>();
    requires_drop::<ml_dsa::SigningKey<MlDsa87>>();
    requires_drop::<shake::ShakeXof<136>>();
    requires_drop::<shake::ShakeXof<168>>();
    requires_drop::<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>();
    requires_drop::<zeroize::Zeroizing<curve25519_dalek::MontgomeryPoint>>();
    requires_drop::<p384::SecretKey>();
}
#[test]
fn acvp_slh_sha2_256s() {
    let t = vectors("slh");
    let k = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &b(&t[0], "skSeed"),
        &b(&t[0], "skPrf"),
        &b(&t[0], "pkSeed"),
    );
    assert_eq!(k.to_bytes().as_slice(), b(&t[0], "sk"));
    assert_eq!(k.verifying_key().to_bytes().as_slice(), b(&t[0], "pk"));
    let scheme = Scheme::SlhSha2_256s;
    let sig = RustCrypto
        .sign(scheme, &Secret::new(&b(&t[1], "sk")), &b(&t[1], "message"))
        .unwrap();
    assert!(matches_tag(&sig, &b(&t[1], "signature")));
    for row in &t[1..] {
        assert!(b(row, "context").is_empty());
        let r = RustCrypto.verify(
            scheme,
            &b(row, "pk"),
            &b(row, "message"),
            &b(row, "signature"),
        );
        assert_eq!(r.is_ok(), row["testPassed"].as_bool().unwrap_or(true));
    }
}
