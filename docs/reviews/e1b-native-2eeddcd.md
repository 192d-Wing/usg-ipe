# E1b native Linux re-review of 2eeddcd

**Provider-wide release decision · HOLD**

## Scope and build snapshot

Assessment date 2026-12-28 UTC. The assessed revision is `2eeddcddc6dc41f9e2a9f7e11dc4d6072a6574ed`, tree `f2e444d754a70e4508263f64345982666e186a3b`. Codex authored the signing-frame split. Against the previous native review at `1ed40b3f43ca8c1019e4076a4f6865668e3b6af8`, only `src/crypto.rs` changes. The dispatch selects separate ML-DSA-65, ML-DSA-87 and SLH-DSA signing frames, with the existing borrowed input, caller-owned output and key destructor contracts. The native workflow used the clean commit on the existing private repository. [Native workflow](https://github.com/1456055067/usg-ipe/actions/runs/52345221540) · [ARM64 macOS stack review](e1b-macos-hybrid-stack.md) · [Prior CTR and register review](e1b-ctr-register-erasure.md)

Both native packaging jobs use Rust 1.100.0, LLVM 23.1.5, the locked dependency set, the `production` profile and `RUSTFLAGS='-Dwarnings --cfg aes_backend="soft"'`. The workflow checks the loaded library path and requires the linked provider to report software AES. The x86 CPU gate independently requires AVX-512F and OS vector state. Matching symbols are established by the build ID, GNU debug-link CRC and per-file SHA-256. The packaging script compares the original and stripped `.text` bytes before testing.

## Verification commands and gates

```sh
gh workflow run assurance.yml --repo 1456055067/usg-ipe --ref main \
    -f avx512=true -f arm64=true -f soft_aes=true
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
bash ci/package-linux-x86_64.sh evidence/e1b aarch64-unknown-linux-gnu
```

The native release tests include typed unwind after synthetic CTR backend writes and after use of scoped AEAD owners. The packaged consumer checks AES-GCM ciphertext and tag, authenticated round-trip, bad-tag rejection, all signing schemes and linked HMAC unwind. Exception-table and machine-code tracing establishes cleanup for AES and signing in the production ELF. The instrumented AES release test uses a synthetic backend so its result is separate from the production binary inspection. NIST CAVP AES-GCM and FIPS 204 ACVP known-answer tests compare complete expected results. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

| Gate | Disposition and evidence |
| --- | --- |
| ARM64 Linux production package and execution | PASS. Neoverse-N2 loaded the matching ELF with software AES forced. The native suite passed 51 tests, including the CTR and scoped-AEAD unwind fixtures. ELF SHA-256 `6c69f7842e968a8bb9b9a280e084eda3edcfc49885189d91a910dc7f3c2529f8`, symbols SHA-256 `f6de0147a7e7afe36bc5a63a7cd8aafd777a2aa2280beb8ee69f2a1828d9c71a`, shared GNU build ID `48c363f65a0a912b03d5a54a3f21c033`, debug-link CRC `638e2bb8`. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52345221540/job/161898502602) |
| x86-64 Linux production package and execution | PASS. Formatting, warnings-denied locked Clippy, 52 release tests and the advisory check passed. The library executed with software AES forced. ELF SHA-256 `a850cd73c18e745df8eecbc14d4961b01cbc3e653340a506617a47143b7a8f09`, symbols SHA-256 `030cccf2c727b6dda421036dfb7e6abbb2c9b374c8aa62fcd253083a175c0f73`, shared build ID `66b8db819946880bab0f41a5ec60abae`, debug-link CRC `2314a32b`. [x86-64 build job](https://github.com/1456055067/usg-ipe/actions/runs/52345221540/job/161898502156) |
| AVX-512 native execution of the packaged x86-64 ELF | PASS on attempt 2. The first host was AMD EPYC 7763 and failed the feature check. The retry reused the same x86-64 package. AMD EPYC 9V45 confirmed AVX-512F and OS vector-state support, resolved the packaged library, and passed forced-software and linked unwind checks. [First attempt](https://github.com/1456055067/usg-ipe/actions/runs/52345221540/job/161901705680) · [Passing AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52345221540/job/161902035503) |

All four manifest entries matched in both packages. The workflow ran as a manual dispatch. The private push-only provenance attestation is separate from these build and execution records. Local cross builds served as previews. The ARM cross preview filtered an unsupported Zig linker flag, while the native ELF used the native toolchain and the unmodified packaging script.

## Independent machine-code re-review

Read-only automated reviewer `e1b_soft_aes_review` traced ownership, live values, normal paths and language-specific data area (LSDA) landing pads on matched binaries. The reviewer compared signing copy patterns with the prior native revision and checked that the scoped software AES controls survived the new link.

On ARM64 the reviewer matched 40,208 disassembled bytes to the executable segments. CTR landing edges from `0x8f7cc`, `0x8f890` and `0x8f8e8` cover the original batch, scalar and partial workspaces. The normal paths clear those workspaces and then branch through the register scrub at `0x112854`. The S-boxes and emitted forward MixColumns variants preserve their wipe and scrub sequences. ML-DSA-65 and ML-DSA-87 pass the borrowed seed to the constructor and clear their helper-owned signing keys on return and unwind. Normal drops are at `0x950e4` and `0x952fc` and the signing call unwind edges reach `0x95124` and `0x9533c`, respectively.

The ARM64 SLH-DSA path writes a separate raw private-key copy at `sp+0x15e00..0x15e3f` from `0x96ff4..0x97000`. The owner at `sp+64..127` is wiped, including after the exception edge to `0x97360`. The separate copy survives both exits. ARM64 ML-DSA-87 `from_seed` moves a `0x19880`-byte aggregate containing secret state from `sp+0x1a7c0` into the caller-owned result at `0x86518`. Cleanup after this copy clears other scratch and leaves the original source. The prior ELF has analogous copies in both paths.
On x86-64 the reviewer matched 52,880 disassembled bytes to executable segments. The CTR unwind edges from `0xd60e3`, `0xd61b0` and `0xd621f` wipe the original batch, scalar and partial owners before the scrub. The final normal scrub call is at `0xd632a`. Both S-boxes and all eight forward MixColumns variants preserve the guarded wipes and transfer to the scrub leaf at `0x1902a0`, which the loader resolves eagerly. The ML-DSA signing helpers drop the prepared key through `0xe7ed8` and `0xe81f8` on return and through landing pads `0xe7f0c` and `0xe822d` on unwind. SLH-DSA still retains raw private bytes at `rsp+0xe0..0x11f`, written by `0xe9428..0xe944a`. The owner at `rsp+0x50..0x8f` wipes on return and on unwind through `0xe9b34`. The ML-DSA-87 constructor leaves the aggregate source at `rsp+0x21a0` after the transfer at `0xcd395`.

On ARM64, the ML-DSA-87 constructor exception edge from `0x86438` to `0x86660` drops its SHAKE owner while copies of secret-derived polynomials from `0x863ec` and `0x86404` remain in the frame.

| Finding | Independent disposition and acceptance |
| --- | --- |
| E1b-CTR-KEYSTREAM and E1b-SOFTAES-REGISTERS · High | PASS for the reviewed paths in both exact Linux binaries. The original workspaces wipe before the register scrub on normal and applicable unwind exits. The provider owner should retain both native linked checks and exact machine-code correlation when the compiler or build profile changes. |
| E1b-MLDSA · High | FAIL for the inherited constructor copies. The initialized helper-owned signing keys are destroyed. The provider owner still needs guarded constructor working storage, including the copy sources and exceptional exits. Acceptance requires disappearance or erasure of those sources in a new native re-review. |
| E1b-SLH · High | FAIL for the inherited raw secret ingestion copies on both targets. The provider owner still needs direct initialization or guarded ingestion scratch with end-to-end normal and unwind wipes. Acceptance requires machine-code tracing of all original secret slots on both Linux builds. |

The scoped re-review confirms AES/CTR cleanup on the rebuilt artifacts and records the surviving provider signing findings. Selected SP 800-53 Rev. 5 evidence covers SC-12 for key destruction, SC-13 for tested primitive correctness, SA-11 for independent verification and SR-4 for artifact identity. Warnings-denied builds, bounded work and explicit secret ownership support scoped Power of Ten checks. Formal system control sign-off remains outside the evidence. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212) · [Provider findings](e1b-provider-wide.md)
