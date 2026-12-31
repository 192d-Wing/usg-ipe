# E1b provider scratch remediation and Linux evidence

**Release decision · HOLD · 2026-12-28 UTC**

The reported HMAC and ML-KEM scratch zeroization findings are resolved in the inspected code. Independent review passed the source remediation and confirmed constant-time implementation evidence for the inspected routines in both Linux release binaries. E1b remains open for native deployment assurance, including compiler-generated copies and physical CPU timing.

## Scope and snapshot

The working tree is based on `7fb3bf1`. The prior [stack and provider review](provider-and-stack-assurance.md) is the baseline. This pass covers the requested Linux ARM64 and x86 profiles, interpreted as `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu` with Rust's baseline CPU features and Cargo's default release optimization. Rust 1.100.0 (`0ef1bc386059596dada8fb65b50425aab2ea637a`), LLVM 23.1.5. The x86-64 build retained symbols for linked inspection. The existing IKE and ESP protocol logic was outside this pass. The only sources used for implementation were the application and pinned RustCrypto primitive crates.

- Prior source digest `9c808e1d68499b3c8c67c6ae5f57c8f4cd333afd3ac25b0075321f9206147858`.
- Final source digest `0efac35e96933befffb2cb8a49d6214f642d5d68ad0401e6956c9757f6f7082e`, covering the sources listed in the reproduction command.
- Vendored input digest `01e7d9ddc209aec25ccc60b828daf52e50f9ad34a4157126af8d69626721345d`. The [manifest](../../Cargo.toml) and lock select six local patches at their existing crate versions. Upstream licenses and VCS metadata are retained. The [SBOM](evidence/cargo.cdx.json) identifies each local component by its vendor path.

| Patched primitive | Original crates.io archive SHA-256 |
| --- | --- |
| digest 0.11.3 | `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` |
| hmac 0.13.0 | `6303bc9732ae41b04cb554b844a762b4115a61bfaa81e3e83050991eeb56863f` |
| keccak 0.2.4 | `28996985e93b439ec41d932c04b414f8cdfacc0d6b7e98814eee1fe68f1eceb8` |
| ml-kem 0.3.8 | `9925a4d0a6f32ee14147ecbc92a268e7caf4d763225c7c71241d2bae0ac61d4c` |
| module-lattice 0.2.7 | `c396ab437b035a3a853cb605424c527a62400ce0388cdd6391c2167b3e1e54b4` |
| sha2 0.11.3 | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` |

## Remediation and acceptance

| Finding | Result | Change and acceptance |
| --- | --- | --- |
| E1b HMAC temporary storage · High | PASS | Key normalization, pad blocks, inner PRF result and digest truncation buffer are guarded. SHA-512 software and ARM64/x86-64 hardware-path workspaces use explicit wipes. The SHA-512 final block is borrowed. Independent source review and SHA-384/SHA-512 ACVP cases cover both sides of the key-length boundary. [HMAC](../../vendor/hmac-0.13.0/src/block_api.rs) · [Digest output](../../vendor/digest-0.11.3/src/block_api/ct_variable.rs) · [SHA-512](../../vendor/sha2-0.11.3/src/sha512.rs) |
| E1b ML-KEM temporary storage · High | PASS | Seed storage is borrowed by the application wrapper. The patched provider guards RNG input, recovered messages, re-encryption randomness and ciphertext, candidate secrets, PKE and transform scratch, and the inspected SHA3/SHAKE workspaces. The locked ML-KEM feature graph enables Keccak, SHA3 and SHAKE wipes. Independent source review and ML-KEM-768/1024 ACVP cases verify key generation, encapsulation, decapsulation, and implicit rejection. [ML-KEM decapsulation](../../vendor/ml-kem-0.3.8/src/decapsulation_key.rs) · [PKE](../../vendor/ml-kem-0.3.8/src/pke.rs) · [Keccak](../../vendor/keccak-0.2.4/src/backends) |
| Linked constant-time and wipe mechanisms | PASS for inspected routines | Both Linux ELF files perform tag comparison over every byte of equal-length public inputs. ML-KEM uses a fixed-size comparison and conditional moves for candidate selection. Linked cleanup includes zero stores for candidate data and owned secret storage. See the artifact table below. |
| Production CPU and complete destruction assurance · High | BLOCKED | The two test builds establish code-generation and functional evidence. Physical x86-64 execution, exact production CPUs and binary configuration, hardware timing properties, and compiler-generated copies, spills and register contents still need evidence. The deployment and crypto owners must bind the acceptance evidence to the actual production profiles and obtain independent sign-off. |

FIPS 203 §3.3 governs destruction of intermediate ML-KEM data. The review distinguishes source-level guards and emitted writes to specific storage from the lifetime of machine-level copies. The release KATs verify outputs and destructor contracts. The existing AES-GCM CAVP and ChaCha20-Poly1305 RFC 8439 suites were also run as regression checks. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize 1.9.2 guarantees](https://docs.rs/zeroize/1.9.2/zeroize/)

## Linux builds and linked inspection

| Target | Functional execution | Linked KAT SHA-256 |
| --- | --- | --- |
| ARM64 Linux | 47 passed in the local ARM VM with glibc 2.41. The host reported ASIMD, SHA3, SHA512, AES, and PMULL. | `43bd9c5963576f19c7015154157c07c9e0ca1a419d2bca8b14e42bc11cad184f` |
| x86-64 Linux | 47 passed under QEMU `max` with glibc 2.36. All 11 KAT/contract tests passed again under the `qemu64` CPU model. | `1f02b5d1a86f197b4c91a54c9e935252512dc30a0ef587a8e6cbb9b63cda8e92` |

- ARM64 `matches_tag` at `0x903f0` uses `cmp`, `cset`, and `and` in a public-count loop. ML-KEM-768 and ML-KEM-1024 implicit rejection use `csel` in the inspected instances at `0xbc528` and `0xbc8f8`, respectively, followed by stack zero stores. SHA-512 at `0xdd470` has public HWCAP dispatch to linked extension and software implementations.
- x86-64 `matches_tag` at `0x119f50` uses `cmpb`, `sete`, and `andb` with a public-count loop. ML-KEM-768 and ML-KEM-1024 at `0x125c40` and `0x126160` use `cmov` for candidate selection followed by zero stores. SHA-384 `CtOutWrapper` at `0x11a270` calls the full-output guard's destructor on return and unwind. SHA-512 at `0x1564f0` has public CPU feature dispatch. The ELF includes Keccak AVX2 and AVX-512 implementations.
- The initial x86-64 KAT run lacked the vector directory. The final run supplied the directory read-only and used the same ELF inspected above. The ARM64 cross-link attempt with Zig rejected the default Cortex-A53 erratum flag. The final ARM64 test used native GNU/Linux tooling in the VM. Zig emitted a deprecated linker-option warning for the successful x86-64 test build. No high-resolution timing measurements were used.

## Reproduction

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/support/*.rs tests/vectors/*.json examples/{ike_interop,sbom}.rs | shasum -a 256
find vendor -type f | LC_ALL=C sort | while IFS= read -r artifact_path; do
    shasum -a 256 "$artifact_path"
done | shasum -a 256
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
cargo metadata --locked --offline --format-version 1 | cargo run --locked --offline --release --quiet --example sbom
cargo tree --locked --offline -e features -i keccak
git diff --check
```

Run the locked release suite on ARM64 GNU/Linux with the project as the working directory. The reviewed container image ID was `4c378312b6e03005c4d6885352bf14e82d5a25c4141dc02ded9cb86b999dc862` from `rust:1.100.0-slim-trixie`. For the reviewed x86-64 cross-build, set `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` to a wrapper executing `zig cc -target x86_64-linux-gnu.2.28 "$@"`, set `CARGO_PROFILE_RELEASE_STRIP=none`, and run `cargo test --locked --offline --release --target x86_64-unknown-linux-gnu --no-run --message-format=json`. From the emitted test executable paths, run the library and all four integration test executables with the project as working directory, or mount `tests/vectors` under the test working directory. The reviewed x86-64 container used `docker.io/library/debian@sha256:33fc44453a598baa52b37ff6508fda79efcf6a2accca7c211eb59251ced5c300`. Use `llvm-objdump --demangle --disassemble` on each KAT executable to locate the symbols in the inspection table.

Local formatting, locked Clippy with warnings denied, and the 47-test release suite passed. The existing macOS ARM64 guarded-stack fixture reproduced its previous overflow/completion brackets in three trials per bound after the changes. The thresholds remain 540/556 KiB for hybrid setup, 156/172 KiB for Child rekey, and 92/108 KiB for IKE rekey. This confirms the original measured fixture envelope. Linux deployment stack bounds were outside this pass.

The implementing agent authored the patches. Read-only automated reviewers `e1b_crypto_review` and `e1b_linux_qa` independently reviewed the final source and KATs, and the Linux ELF evidence and test scope, respectively. Their scoped sign-offs support the named-buffer fixes and the linked mechanism checks. The evidence maps to NIST SP 800-53 Rev. 5 SC-12, SC-13, and SA-11. The measured resource checks support Power of Ten rule 3 for the existing fixtures, the NEON flat wipe was reviewed under rule 9, and the local warning-free Clippy gate supports rule 10. This remains engineering evidence for the identified profiles. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)
