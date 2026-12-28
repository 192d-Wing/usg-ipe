use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::{DecapsulationKey, MlKem768, MlKem1024, kem::KeyExport};
use serde_json::Value;
use signature::Keypair;
use usg_ipe::crypto::*;
fn vectors(file: &str) -> Vec<Value> {
    serde_json::from_slice(&std::fs::read(format!("tests/vectors/{file}.json")).unwrap()).unwrap()
}
fn b(t: &Value, k: &str) -> Vec<u8> {
    hex::decode(t[k].as_str().unwrap()).unwrap()
}
#[test]
fn acvp_hmac() {
    for (name, p) in [("384", Prf::Sha384), ("512", Prf::Sha512)] {
        let rows = vectors(name);
        assert!(rows.len() >= 13);
        for t in rows {
            let tag = b(&t, "mac");
            assert!(!tag.is_empty());
            assert_eq!(
                &RustCrypto.prf(p, &b(&t, "key"), &[&b(&t, "msg")]).expose()[..tag.len()],
                tag
            );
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
                let (ct, ss) = dk
                    .encapsulation_key()
                    .encapsulate_deterministic(b(&e, "m").as_slice().try_into().unwrap());
                assert_eq!(
                    RustCrypto
                        .finish($group, Secret::new(&seed), &ct)
                        .unwrap()
                        .expose(),
                    ss.as_slice()
                );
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
                    let sk = ml_dsa::SigningKey::<$ty>::from_seed(
                        b(t, "seed").as_slice().try_into().unwrap(),
                    );
                    assert_eq!(sk.verifying_key().encode().as_slice(), pk);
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
    ct[0] ^= 1;
    assert!(RustCrypto.aead(c, false, &key, iv, aad, &ct).is_err());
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
fn exchanges() {
    for g in [Group::P384, Group::X25519, Group::Kem768, Group::Kem1024] {
        let (sk, pk) = RustCrypto.initiate(g).unwrap();
        assert!(RustCrypto.respond(g, &pk[1..]).is_err());
        let (k, ct) = RustCrypto.respond(g, &pk).unwrap();
        assert!(matches_tag(
            k.expose(),
            RustCrypto.finish(g, sk, &ct).unwrap().expose()
        ))
    }
}
#[test]
fn signatures() {
    for s in [Scheme::Ml65, Scheme::Ml87, Scheme::SlhSha2_256s] {
        let (sk, pk) = RustCrypto.signing_key(s).unwrap();
        let sig = RustCrypto.sign(s, &sk, b"msg").unwrap();
        RustCrypto.verify(s, &pk, b"msg", &sig).unwrap();
        assert!(RustCrypto.verify(s, &pk, b"other", &sig).is_err())
    }
}

// ACVP supplies expanded test keys, whereas production only accepts seeds.
#[test]
#[allow(deprecated)]
fn acvp_decap() {
    use ml_kem::kem::Decapsulate;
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
                let k = dk.decapsulate(b(t, "c").as_slice().try_into().unwrap());
                assert!(matches_tag(&k, &b(t, "k")));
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
    requires_drop::<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>();
    requires_drop::<x25519_dalek::StaticSecret>();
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
