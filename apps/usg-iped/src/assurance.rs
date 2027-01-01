//! Local checks of the linked executable. No network or credential input.
use usg_ipe::crypto::{Cipher, Provider, RustCrypto};
const FAIL: &str = "linked AEAD check failed";

fn cpu(profile: &str) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    match profile {
        #[cfg(target_arch = "aarch64")]
        "arm64" => std::arch::is_aarch64_feature_detected!("neon"),
        #[cfg(target_arch = "x86_64")]
        "sse2" => cfg!(chacha20_backend = "sse2") && std::is_x86_feature_detected!("sse2"),
        #[cfg(target_arch = "x86_64")]
        "avx512" => {
            !cfg!(chacha20_backend = "sse2")
                && std::is_x86_feature_detected!("avx")
                && std::is_x86_feature_detected!("avx512f")
        }
        _ => false,
    }
}

pub fn run(profile: &str) -> Result<(), &'static str> {
    if !cpu(profile) {
        return Err("required Linux CPU or build profile unavailable");
    }
    vectors()?;
    report(profile, std::io::stdout().lock())
}

fn report(profile: &str, mut out: impl std::io::Write) -> Result<(), &'static str> {
    writeln!(out, "PASS {profile} CPU and linked AEAD vectors").map_err(|_| "output failed")
}

fn check(
    cipher: Cipher,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    expected: &[u8],
) -> Result<(), &'static str> {
    let mut buf = plain.to_vec();
    buf.resize(plain.len() + 16, 0);
    let apply =
        |seal, data: &mut [u8]| RustCrypto.aead_with_key_bytes(cipher, seal, key, nonce, aad, data);
    apply(true, &mut buf).map_err(|_| FAIL)?;
    if buf != expected {
        return Err(FAIL);
    }
    apply(false, &mut buf).map_err(|_| FAIL)?;
    if &buf[..plain.len()] != plain {
        return Err(FAIL);
    }
    buf.copy_from_slice(expected);
    buf[plain.len()] ^= 1;
    if apply(false, &mut buf).is_ok() {
        return Err(FAIL);
    }
    Ok(())
}

fn vectors() -> Result<(), &'static str> {
    // NIST CAVP, tests/vectors/aes.json first row.
    check(
        Cipher::Aes256Gcm,
        &[
            146, 225, 29, 205, 170, 134, 111, 92, 231, 144, 253, 36, 80, 31, 146, 80, 154, 172,
            244, 203, 139, 19, 57, 213, 12, 156, 18, 64, 147, 93, 208, 139,
        ],
        &[172, 147, 161, 166, 20, 82, 153, 189, 233, 2, 242, 26],
        &[
            30, 8, 137, 1, 111, 103, 96, 28, 142, 190, 164, 148, 59, 194, 58, 214,
        ],
        &[
            45, 113, 188, 250, 145, 78, 74, 192, 69, 178, 170, 96, 149, 95, 173, 36,
        ],
        &[
            137, 149, 174, 46, 109, 243, 219, 249, 111, 172, 123, 113, 55, 186, 230, 127, 236, 165,
            170, 119, 213, 29, 74, 10, 20, 217, 197, 30, 29, 164, 116, 171,
        ],
    )?;
    // RFC 8439 §2.8.2, same complete input and expected output as tests/kat.rs.
    check(
        Cipher::ChaCha20Poly1305,
        &[
            128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144,
            145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
        ],
        &[7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71],
        &[80, 81, 82, 83, 192, 193, 194, 195, 196, 197, 198, 199],
        &[
            76, 97, 100, 105, 101, 115, 32, 97, 110, 100, 32, 71, 101, 110, 116, 108, 101, 109,
            101, 110, 32, 111, 102, 32, 116, 104, 101, 32, 99, 108, 97, 115, 115, 32, 111, 102, 32,
            39, 57, 57, 58, 32, 73, 102, 32, 73, 32, 99, 111, 117, 108, 100, 32, 111, 102, 102,
            101, 114, 32, 121, 111, 117, 32, 111, 110, 108, 121, 32, 111, 110, 101, 32, 116, 105,
            112, 32, 102, 111, 114, 32, 116, 104, 101, 32, 102, 117, 116, 117, 114, 101, 44, 32,
            115, 117, 110, 115, 99, 114, 101, 101, 110, 32, 119, 111, 117, 108, 100, 32, 98, 101,
            32, 105, 116, 46,
        ],
        &[
            211, 26, 141, 52, 100, 142, 96, 219, 123, 134, 175, 188, 83, 239, 126, 194, 164, 173,
            237, 81, 41, 110, 8, 254, 169, 226, 181, 167, 54, 238, 98, 214, 61, 190, 164, 94, 140,
            169, 103, 18, 130, 250, 251, 105, 218, 146, 114, 139, 26, 113, 222, 10, 158, 6, 11, 41,
            5, 214, 165, 182, 126, 205, 59, 54, 146, 221, 189, 127, 45, 119, 139, 140, 152, 3, 174,
            227, 40, 9, 27, 88, 250, 179, 36, 228, 250, 214, 117, 148, 85, 133, 128, 139, 72, 49,
            215, 188, 63, 244, 222, 240, 142, 75, 122, 157, 229, 118, 210, 101, 134, 206, 198, 75,
            97, 22, 26, 225, 11, 89, 79, 9, 226, 106, 126, 144, 46, 203, 208, 96, 6, 145,
        ],
    )
}

#[test]
fn linked_checks_require_known_target() {
    assert!(run("unsupported").is_err());
    vectors().unwrap();
    assert_eq!(report("arm64", &mut [0u8; 0][..]), Err("output failed"));
}
