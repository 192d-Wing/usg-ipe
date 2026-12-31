use usg_ipe::crypto::{
    Cipher, Group, MAX_KE_BYTES, MAX_SIGNATURE_BYTES, Prf, Provider, RustCrypto, Scheme, Secret,
    matches_tag,
};

fn main() {
    if std::env::args().any(|arg| arg == "--portable-ghash-kat") {
        assert!(!RustCrypto::ghash_hardware_accelerated());
        check_portable_ghash();
        return;
    }
    if std::env::args().any(|arg| arg == "--exercise-rekey-schedule") {
        check_rekey_schedule();
        return;
    }
    if std::env::args().any(|arg| arg == "--exercise-ml-dsa-attempts") {
        for scheme in [Scheme::Ml65, Scheme::Ml87] {
            let seed = Secret::new(&[0x31; 32]);
            for message in 0u8..8 {
                let signature = RustCrypto.sign(scheme, &seed, &[message]).unwrap();
                assert!(!signature.is_empty());
            }
        }
        return;
    }

    #[cfg(target_arch = "x86_64")]
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--require-sse2-only")
    {
        assert!(std::arch::is_x86_feature_detected!("sse2"));
        assert!(!std::arch::is_x86_feature_detected!("avx"));
        assert!(!std::arch::is_x86_feature_detected!("avx2"));
        assert!(!std::arch::is_x86_feature_detected!("avx512f"));
        println!("SSE2 is enabled; AVX and AVX-512F are unavailable");
    }
    #[cfg(target_arch = "x86_64")]
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--require-avx512")
    {
        assert!(
            std::arch::is_x86_feature_detected!("avx")
                && std::arch::is_x86_feature_detected!("avx512f"),
            "E1b AVX-512 validation requires CPU and OS support for AVX and AVX-512F"
        );
        println!("AVX-512F and OS vector state are enabled");
    }
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--require-soft-aes")
    {
        assert!(
            !RustCrypto::aes_hardware_accelerated(),
            "E1b requires the software AES backend"
        );
        println!("Packaged provider reports software AES");
    }
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--require-hardware-gcm")
    {
        assert!(
            RustCrypto::aes_hardware_accelerated(),
            "AES hardware dispatch required"
        );
        assert!(
            RustCrypto::ghash_hardware_accelerated(),
            "GHASH hardware dispatch required"
        );
        #[cfg(target_arch = "x86_64")]
        if std::env::args()
            .skip(1)
            .any(|arg| arg == "--require-avx512")
        {
            assert!(
                std::arch::is_x86_feature_detected!("vaes"),
                "VAES dispatch required"
            );
        }
        println!("Packaged provider reports hardware AES and GHASH");
    }
    check_packet(
        Cipher::Aes256Gcm,
        [0x43; 12],
        [
            0x27, 0x91, 0xe2, 0xa8, 0x19, 0xa6, 0x21, 0x20, 0xed, 0xc6, 0xee, 0x8a, 0x08, 0x85,
            0x9a, 0xe1,
        ],
    );
    // RFC 4231 cases 1 and 6 cover keys on both sides of the block size.
    check_hmac(
        &[0x0b; 20],
        b"Hi There",
        [
            (
                Prf::Sha384,
                concat!(
                    "afd03944d84895626b0825f4ab46907f",
                    "15f9dadbe4101ec682aa034c7cebc59c",
                    "faea9ea9076ede7f4af152e8b2fa9cb6"
                ),
            ),
            (
                Prf::Sha512,
                concat!(
                    "87aa7cdea5ef619d4ff0b4241a1d6cb0",
                    "2379f4e2ce4ec2787ad0b30545e17cde",
                    "daa833b7d6b8a702038b274eaea3f4e4",
                    "be9d914eeb61f1702e696c203a126854"
                ),
            ),
        ],
    );
    check_hmac(
        &[0xaa; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        [
            (
                Prf::Sha384,
                concat!(
                    "4ece084485813e9088d2c63a041bc5b4",
                    "4f9ef1012a2b588f3cd11f05033ac4c6",
                    "0c2ef6ab4030fe8296248df163f44952"
                ),
            ),
            (
                Prf::Sha512,
                concat!(
                    "80b24263c7c1a3ebb71493c1dd7be8b4",
                    "9b46d1f41b4aeec1121b013783f8f352",
                    "6b56d037e05f2598bd0fd2215d6a1e52",
                    "95e64f73f63f0aec8b915a985d786598"
                ),
            ),
        ],
    );
    for group in [Group::P384, Group::X25519, Group::Kem768, Group::Kem1024] {
        let mut private = Secret::empty();
        let mut public = [0; MAX_KE_BYTES];
        let public_len = RustCrypto
            .initiate_into(group, &mut public, &mut private)
            .unwrap();
        let mut encapsulated = Secret::empty();
        let mut decapsulated = Secret::empty();
        let mut ciphertext = [0; MAX_KE_BYTES];
        let len = RustCrypto
            .respond_into(
                group,
                &public[..public_len],
                &mut ciphertext,
                &mut encapsulated,
            )
            .unwrap();
        RustCrypto
            .finish_into(group, &private, &ciphertext[..len], &mut decapsulated)
            .unwrap();
        assert!(matches_tag(encapsulated.expose(), decapsulated.expose()));
        if matches!(group, Group::Kem768 | Group::Kem1024) {
            let mut rejected = ciphertext;
            rejected[0] ^= 1;
            RustCrypto
                .finish_into(group, &private, &rejected[..len], &mut decapsulated)
                .unwrap();
            assert!(!matches_tag(encapsulated.expose(), decapsulated.expose()));
            let previous = decapsulated.expose().to_vec();
            assert!(
                RustCrypto
                    .finish_into(group, &private, &rejected[..len - 1], &mut decapsulated)
                    .is_err()
            );
            assert_eq!(decapsulated.expose(), previous);
        }
        if matches!(group, Group::P384 | Group::X25519) {
            let invalid = [0; 96];
            for peer in [&invalid[..len], &ciphertext[..len - 1]] {
                assert!(
                    RustCrypto
                        .finish_into(group, &private, peer, &mut decapsulated)
                        .is_err()
                );
                assert!(matches_tag(encapsulated.expose(), decapsulated.expose()));
                let mut rejected_public = [0; MAX_KE_BYTES];
                assert!(
                    RustCrypto
                        .respond_into(group, peer, &mut rejected_public, &mut decapsulated)
                        .is_err()
                );
                assert!(matches_tag(encapsulated.expose(), decapsulated.expose()));
            }
        }
    }
    check_packet(
        Cipher::ChaCha20Poly1305,
        [0x44; 12],
        [
            0x89, 0x0f, 0xc1, 0x34, 0x09, 0xe4, 0x59, 0xf9, 0x17, 0x27, 0x01, 0x9b, 0xe1, 0x19,
            0xe7, 0x1a,
        ],
    );
    check_aead_and_signatures();
    println!(
        "Linked provider checks passed for HMAC, four key exchanges, both AEADs and three signature schemes"
    );
    check_hmac_unwind();
    check_rekey_schedule();
}

fn check_packet(cipher: Cipher, nonce: [u8; 12], expected_tag: [u8; 16]) {
    // Covers full blocks and a partial tail. The tags come from OpenSSL.
    const BODY: usize = 1041;
    let key = [0x31; 32];
    let mut packet = [0; BODY + 16];
    packet[..BODY].fill(0x6b);
    let apply = |encrypt, data: &mut [u8]| {
        RustCrypto.aead_with_key_bytes(cipher, encrypt, &key, &nonce, b"aad", data)
    };
    apply(true, &mut packet).unwrap();
    assert_eq!(&packet[BODY..], &expected_tag);
    let mut rejected = packet;
    rejected[BODY] ^= 1;
    let untouched = rejected;
    assert!(apply(false, &mut rejected).is_err());
    assert_eq!(rejected, untouched);
    apply(false, &mut packet).unwrap();
    assert!(packet[..BODY].iter().all(|&byte| byte == 0x6b));
    let name = match cipher {
        Cipher::Aes256Gcm => "AES-256-GCM",
        Cipher::ChaCha20Poly1305 => "ChaCha20-Poly1305",
    };
    println!("{name} full blocks, tail and rejected-tag checks passed");
}

fn check_aead_and_signatures() {
    for cipher in [Cipher::Aes256Gcm, Cipher::ChaCha20Poly1305] {
        let key = [0x31; 32];
        let nonce = [0x42; 12];
        let mut packet = [0; 85];
        packet[..69].fill(0x6b);
        RustCrypto
            .aead_with_key_bytes(cipher, true, &key, &nonce, b"aad", &mut packet)
            .unwrap();
        if matches!(cipher, Cipher::Aes256Gcm) {
            // Black-box OpenSSL output for one four-block batch and a partial block.
            assert_eq!(
                packet,
                [
                    0x11, 0xa9, 0x99, 0x08, 0x01, 0xa0, 0x89, 0xda, 0xd5, 0xa2, 0x6a, 0xa6, 0x0e,
                    0x22, 0x93, 0xf5, 0x7d, 0xc7, 0x6b, 0xed, 0x30, 0xa6, 0x35, 0xed, 0xea, 0xd6,
                    0x5f, 0x1e, 0x79, 0x59, 0x12, 0x2b, 0x19, 0x19, 0xdb, 0x9f, 0x01, 0x44, 0xc6,
                    0x89, 0x71, 0x38, 0xc1, 0x8e, 0x52, 0xe6, 0x5d, 0xdd, 0x70, 0xa4, 0xf9, 0x11,
                    0x97, 0x3f, 0x7b, 0x64, 0x3e, 0x0e, 0x13, 0xfb, 0xa9, 0x13, 0x61, 0xd1, 0x97,
                    0xa5, 0x6d, 0x1c, 0xc0, 0x09, 0x03, 0xae, 0xcb, 0xaa, 0x7d, 0x9c, 0xee, 0x50,
                    0x0f, 0x6e, 0x02, 0x4f, 0x13, 0x2c, 0xc5,
                ]
            );
        }
        let mut rejected = packet;
        rejected[84] ^= 1;
        assert!(
            RustCrypto
                .aead_with_key_bytes(cipher, false, &key, &nonce, b"aad", &mut rejected)
                .is_err()
        );
        RustCrypto
            .aead_with_key_bytes(cipher, false, &key, &nonce, b"aad", &mut packet)
            .unwrap();
        assert_eq!(&packet[..69], &[0x6b; 69]);
    }
    for scheme in [Scheme::Ml65, Scheme::Ml87, Scheme::SlhSha2_256s] {
        let mut private = Secret::empty();
        let public = RustCrypto.signing_key_into(scheme, &mut private).unwrap();
        let mut short = [0xa5];
        assert!(
            RustCrypto
                .sign_into(scheme, &private, b"message", &mut short)
                .is_err()
        );
        assert_eq!(short, [0xa5]);
        let mut signature = vec![0; MAX_SIGNATURE_BYTES];
        let len = RustCrypto
            .sign_into(scheme, &private, b"message", &mut signature)
            .unwrap();
        signature.truncate(len);
        RustCrypto
            .verify(scheme, &public, b"message", &signature)
            .unwrap();
        assert!(
            RustCrypto
                .verify(scheme, &public, b"other", &signature)
                .is_err()
        );
    }
}

fn check_hmac(key: &[u8], data: &[u8], expected_tags: [(Prf, &str); 2]) {
    for (prf, expected) in expected_tags {
        let mut tag = Secret::empty();
        RustCrypto.prf_into(prf, key, &[data], &mut tag);
        let expected: Vec<_> = expected
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert!(matches_tag(&expected, tag.expose()));
    }
}

fn check_hmac_unwind() {
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    struct Interrupted;
    let chunk = [0x34; 145];
    for key in [&[0x0b; 20][..], &[0xaa; 131][..]] {
        for (prf, width) in [(Prf::Sha384, 48), (Prf::Sha512, 64)] {
            let mut tag = Secret::new(&[0xa5; 64]);
            let mut parts = std::iter::once(chunk.as_slice())
                .chain(std::iter::from_fn(|| resume_unwind(Box::new(Interrupted))));
            let interrupted = catch_unwind(AssertUnwindSafe(|| {
                RustCrypto.prf_parts_into(prf, key, &mut parts, &mut tag);
            }));
            assert!(interrupted.unwrap_err().is::<Interrupted>());
            assert_eq!(tag.expose(), &[0; 64][..width]);
        }
    }
    println!("Linked HMAC short- and long-key unwind checks passed for SHA-384 and SHA-512");
}

fn check_rekey_schedule() {
    use usg_ipe::schedule::{KexInputs, Schedule};

    // Known answers calculated independently from the RFC 7296/9370
    // HMAC recurrence. The old PRF has a different width in each case.
    let old_d = Secret::new(&[5; 64]);
    let shared = || {
        let mut slots = KexInputs::new(2).unwrap();
        slots.slot(0).unwrap().inline_output(32).unwrap().fill(6);
        slots.slot(1).unwrap().inline_output(48).unwrap().fill(7);
        slots
    };
    for (prf, old_prf, expected_ike, expected_child) in [
        (
            Prf::Sha384,
            Prf::Sha512,
            concat!(
                "cf3e6305f54c8c270634a01e688f499fc4ee557d64250da0e3ef1a6e0e17a2cdbc80501f",
                "591149cb7db52a4f21fdaae16b778d8ab58b0786561d3ce060419aaa65987555a1039551",
                "f1b2beec600383a67b1f46848ddbb53c51723185b515ff72bbf09a7219c52c8b1f9ed171",
                "dd38cef50d8389b853795117c003a012860f1a435d81940bb5a77998479509599bf83b00",
                "6872bd3f0146d235370ff35111bdf2aff2e530630ffb8ce01fae1f96658ae3e41a58d975",
                "b2def9689b25671ac25b3c3796e06d401e19d9564cf8528720a5c12e2c9fc478cba4d9f9",
            ),
            concat!(
                "26d3e45d7c64271c4f7f7e88b7b8028850630b61c96d64062e4eff96a7d9d1923a691690",
                "acf04b9e251157e62beb4abc20c4edae55a3a16d030304bd47979872fe1a5663edfd7b83",
            ),
        ),
        (
            Prf::Sha512,
            Prf::Sha384,
            concat!(
                "80e8ca9018ab4d988c6c2462cb1844cb9f30c09dab82eb38085311c2bfd742a6df0c7cb7",
                "993975345ab05d0edba1759d8dedaf177bed43f7ba9dbcf67a8116fbe757ddb423a2d342",
                "016a7b05a8bdb5c9121b8cf83e872bc51d764cd2f584830be675f567b5f27922c93c22b6",
                "b5498dbb6151a630dc671e2849a4a880ca8f11e0a582e91d0c8767ad74e5a683c517a918",
                "56ff02d41538cdea0514a31ba2cbccbc3b7ef453758ed5c159d5fed25e461b69f7651246",
                "ec51798ef82abd388ec13a01305aa68b776168535bde1f5fd0c4e82a4f85e8fb4236fb9e",
                "2d037b0bdb43238a09e4ac990e142b4343a9358c48a27d6d4e20e42e677c1312c85d0c0b",
                "9f8e53febe66f76ac181ad3a",
            ),
            concat!(
                "ea519267f1ffd055a80467dd0ff60689a8a9dbe2cf2b66208ac92ad73a6cd26aa89b552c",
                "5dedca679949bd950e8e5123a4fd4818660a6dd504c7df3ffd403acdcda335ea3e8f3747",
            ),
        ),
    ] {
        let schedule = Schedule {
            provider: &RustCrypto,
            prf,
            ni: &[1; 32],
            nr: &[2; 32],
            spi_i: 3,
            spi_r: 4,
        };
        let keys = schedule.rekey(old_prf, &old_d, shared()).unwrap();
        let mut expected = expected_ike.as_bytes().chunks_exact(2);
        for key in [&keys.d, &keys.ei, &keys.er, &keys.pi, &keys.pr] {
            for &byte in key.expose() {
                let octet = std::str::from_utf8(expected.next().unwrap()).unwrap();
                assert_eq!(byte, u8::from_str_radix(octet, 16).unwrap());
            }
        }
        assert_eq!(expected.len(), 0);
        let child = schedule.child(&old_d, shared()).unwrap();
        assert_eq!(child.expose().len() * 2, expected_child.len());
        for (&byte, octet) in child
            .expose()
            .iter()
            .zip(expected_child.as_bytes().chunks_exact(2))
        {
            let octet = std::str::from_utf8(octet).unwrap();
            assert_eq!(byte, u8::from_str_radix(octet, 16).unwrap());
        }
    }
    println!("Linked SHA-384/512 IKE and Child SA rekey known answers passed");
}

// CAVP AES-256-GCM rows from tests/vectors/aes.json. The debugger changes
// only the POLYVAL CPU feature cache in this synthetic test process.
fn check_portable_ghash() {
    fn decode(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    for (key, iv, aad, pt, ct, tag) in [
        (
            "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b",
            "ac93a1a6145299bde902f21a",
            "1e0889016f67601c8ebea4943bc23ad6",
            "2d71bcfa914e4ac045b2aa60955fad24",
            "8995ae2e6df3dbf96fac7b7137bae67f",
            "eca5aa77d51d4a0a14d9c51e1da474ab",
        ),
        (
            "83688deb4af8007f9b713b47cfa6c73e35ea7a3aa4ecdb414dded03bf7a0fd3a",
            "0b459724904e010a46901cf3",
            "794a14ccd178c8ebfd1379dc704c5e208f9d8424",
            "33d893a2114ce06fc15d55e454cf90c3",
            "cc66bee423e3fcd4c0865715e9586696",
            "0fb291bd3dba94a1dfd8b286cfb97ac5",
        ),
        (
            "e4fed339c7b0cd267305d11ab0d5c3273632e8872d35bdc367a1363438239a35",
            "0365882cf75432cfd23cbd42",
            "8a97d2af5d41160ac2ff7dd8ba098e7aa4d618f0f455957d6a6d0801796747ba57c32dfbaaaf15176528fe3a0e4550c9",
            "fff39a087de39a03919fbd2f2fa5f513",
            "8d9e68f03f7e5f4a0ffaa7650d026d08",
            "3554542c478c0635285a61d1b51f6afa",
        ),
        (
            "80d755e24d129e68a5259ec2cf618e39317074a83c8961d3768ceb2ed8d5c3d7",
            "7598c07ba7b16cd12cf50813",
            "0e94f4c48fd0c9690c853ad2a5e197c5de262137b69ed0cdfa28d8d12413e4ffff15374e1cccb0423e8ed829a954a335ed705a272ad7f9abd1057c849bb0d54b768e9d79879ec552461cc04adb6ca0040c5dd5bc733d21a93702",
            "5e7fd1298c4f15aa0f1c1e47217aa7a9",
            "5762a38cf3f2fdf3645d2f6696a7eead",
            "8a6708e69468915c5367573924fe1ae3",
        ),
        (
            "dad89d9be9bba138cdcf8752c45b579d7e27c3dbb40f53e771dd8cfd500aa2d5",
            "cfb2aec82cfa6c7d89ee72ff",
            "6e43784a91851a77667a02198e28dc32",
            "b526ba1050177d05b0f72f8d67",
            "8b29e66e924ecae84f6d8f7d68",
            "1e365805c8f28b2ed8a5cadfd9079158",
        ),
        (
            "69b458f2644af9020463b40ee503cdf083d693815e2659051ae0d039e606a970",
            "8d1da8ab5f91ccd09205944b",
            "036ad5e5494ef817a8af2f5828784a4bfedd1653",
            "f3e0e09224256bf21a83a5de8d",
            "c0a62d77e6031bfdc6b13ae217",
            "a794a9aaee48cd92e47761bf1baff0af",
        ),
        (
            "5f671466378f470ba5f5160e2209f3d95a48b7e560625d5a08654414de23aee2",
            "6b3c08a663d04132243dd96c",
            "12965559c31d538f937bda6eee9c93b0387318dc5d9496fb1c3a0b9b978dbfebff2a5823974ee9d679834dbe59f7ec51",
            "c428592d9f8a7f107ec4d0df05",
            "1d8d7fe4357080c817303ce19c",
            "e88d6b566fdc7b4fd62106bd2eb806ec",
        ),
        (
            "ff9506b4d46ba54128876fadfcc673a4c927c618ea7d95cfcaa508cbc8f7fc66",
            "3742ad2208a0484345eee1be",
            "f1360a27fdc244be8739d85af6491c762a693aafe668c449515fdeeedb6a90aeee3891bbc8b69adc6a6426cb12fcdebc32c9f58c5259d128b91efa28620a3a9a0168b0ff5e76951cb41647ba4aa1f87fac0d97ac580e42cffc7e",
            "7fd0d6cadc92cad27bb2d7d8c8",
            "bdb8346b28eb4d7226493611a6",
            "7484d827b767647f44c7f94a39f8175c",
        ),
        (
            "37ccdba1d929d6436c16bba5b5ff34deec88ed7df3d15d0f4ddf80c0c731ee1f",
            "5c1b21c8998ed6299006d3f9",
            "22ed235946235a85a45bc5fad7140bfa",
            "ad4260e3cdc76bcc10c7b2c06b80b3be948258e5ef20c508a81f51e96a518388",
            "3b335f8b08d33ccdcad228a74700f1007542a4d1e7fc1ebe3f447fe71af29816",
            "1fbf49cc46f458bf6e88f6370975e6d4",
        ),
        (
            "5853c020946b35f2c58ec427152b840420c40029636adcbb027471378cfdde0f",
            "eec313dd07cc1b3e6b068a47",
            "1389b522c24a774181700553f0246bbabdd38d6f",
            "ce7458e56aef9061cb0c42ec2315565e6168f5a6249ffd31610b6d17ab64935e",
            "eadc3b8766a77ded1a58cb727eca2a9790496c298654cda78febf0da16b6903b",
            "3d49a5b32fde7eafcce90079217ffb57",
        ),
        (
            "dc776f0156c15d032623854b625c61868e5db84b7b6f9fbd3672f12f0025e0f6",
            "67130951c4a57f6ae7f13241",
            "fd0920faeb7b212932280a009bac969145e5c316cf3922622c3705c3457c4e9f124b2076994323fbcfb523f8ed16d241",
            "9378a727a5119595ad631b12a5a6bc8a91756ef09c8d6eaa2b718fe86876da20",
            "6d958c20870d401a3c1f7a0ac092c97774d451c09f7aae992a8841ff0ab9d60d",
            "b876831b4ecd7242963b040aa45c4114",
        ),
        (
            "26bf255bee60ef0f653769e7034db95b8c791752754e575c761059e9ee8dcf78",
            "cecd97ab07ce57c1612744f5",
            "afebbe9f260f8c118e52b84d8880a34622675faef334cdb41be9385b7d059b79c0f8a432d25f8b71e781b177fce4d4c57ac5734543e85d7513f96382ff4b2d4b95b2f1fdbaf9e78bbd1db13a7dd26e8a4ac83a3e8ab42d1d545f",
            "96983917a036650763aca2b4e927d95ffc74339519ed40c4336dba91edfbf9ad",
            "e34b1540a769f7913331d66796e00bdc3ee0f258cf244eb7663375cc5ad6c658",
            "3841f02beb7a7fca7e578922d0a2f80c",
        ),
        (
            "5fe01c4baf01cbe07796d5aaef6ec1f45193a98a223594ae4f0ef4952e82e330",
            "bd587321566c7f1a5dd8652d",
            "9013617817dda947e135ee6dd3653382",
            "881dc6c7a5d4509f3c4bd2daab08f165ddc204489aa8134562a4eac3d0bcad7965847b102733bb63d1e5c598ece0c3e5dadddd",
            "16e375b4973b339d3f746c1c5a568bc7526e909ddff1e19c95c94a6ccff210c9a4a40679de5760c396ac0e2ceb1234f9f5fe26",
            "abd3d26d65a6275f7a4f56b422acab49",
        ),
        (
            "24501ad384e473963d476edcfe08205237acfd49b5b8f33857f8114e863fec7f",
            "9ff18563b978ec281b3f2794",
            "adb5ec720ccf9898500028bf34afccbcaca126ef",
            "27f348f9cdc0c5bd5e66b1ccb63ad920ff2219d14e8d631b3872265cf117ee86757accb158bd9abb3868fdc0d0b074b5f01b2c",
            "eb7cb754c824e8d96f7c6d9b76c7d26fb874ffbf1d65c6f64a698d839b0b06145dae82057ad55994cf59ad7f67c0fa5e85fab8",
            "bc95c532fecc594c36d1550286a7a3f0",
        ),
        (
            "463b412911767d57a0b33969e674ffe7845d313b88c6fe312f3d724be68e1fca",
            "611ce6f9a6880750de7da6cb",
            "0a682fbc6192e1b47a5e0868787ffdafe5a50cead3575849990cdd2ea9b3597749403efb4a56684f0c6bde352d4aeec5",
            "e7d1dcf668e2876861940e012fe52a98dacbd78ab63c08842cc9801ea581682ad54af0c34d0d7f6f59e8ee0bf4900e0fd85042",
            "8886e196010cb3849d9c1a182abe1eeab0a5f3ca423c3669a4a8703c0f146e8e956fb122e0d721b869d2b6fcd4216d7d4d3758",
            "2469cecd70fd98fec9264f71df1aee9a",
        ),
        (
            "148579a3cbca86d5520d66c0ec71ca5f7e41ba78e56dc6eebd566fed547fe691",
            "b08a5ea1927499c6ecbfd4e0",
            "e4f963f015ffbb99ee3349bbaf7e8e8e6c2a71c230a48f9d59860a29091d2747e01a5ca572347e247d25f56ba7ae8e05cde2be3c97931292c02370208ecd097ef692687fecf2f419d3200162a6480a57dad408a0dfeb492e2c5d",
            "9d0b15fdf1bd595f91f8b3abc0f7dec927dfd4799935a1795d9ce00c9b879434420fe42c275a7cd7b39d638fb81ca52b49dc41",
            "2097e372950a5e9383c675e89eea1c314f999159f5611344b298cda45e62843716f215f82ee663919c64002a5c198d7878fd3f",
            "adbecdb0d5c2224d804d2886ff9a5760",
        ),
    ] {
        let key: [u8; 32] = decode(key).try_into().unwrap();
        let iv: [u8; 12] = decode(iv).try_into().unwrap();
        let aad = decode(aad);
        let plaintext = decode(pt);
        let mut expected = decode(ct);
        expected.extend(decode(tag));
        let mut packet = plaintext.clone();
        packet.resize(plaintext.len() + 16, 0);
        let apply = |seal, bytes: &mut [u8]| {
            RustCrypto.aead_with_key_bytes(Cipher::Aes256Gcm, seal, &key, &iv, &aad, bytes)
        };
        apply(true, &mut packet).unwrap();
        assert_eq!(packet, expected);
        let mut rejected = packet.clone();
        *rejected.last_mut().unwrap() ^= 1;
        let unchanged = rejected.clone();
        assert!(apply(false, &mut rejected).is_err());
        assert_eq!(rejected, unchanged);
        apply(false, &mut packet).unwrap();
        assert_eq!(&packet[..plaintext.len()], plaintext);
    }
    println!("PASS portable GHASH CAVP seal, open and bad-tag rejection");
}
