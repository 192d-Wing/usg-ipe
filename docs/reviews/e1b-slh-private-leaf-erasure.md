# E1b SLH-DSA private leaf handoffs

**Release decision remains HOLD.** This review covers the SHA2-256s `PRF_sk` handoffs into FORS and WOTS+. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory)

## Scope and snapshot

Assessment date 2026-12-29 UTC. Codex implemented the changes against baseline `64245ba8cbfb673ea365514f1c265928ffe6b90d` in an isolated checkout, then submitted signed candidate `8840b17ff7fdec007732398d304d2a921da8548c` (tree `e69f5a3459b01a8b07851f790185f19d22f09271`). Production verification uses Rust 1.100.0 and the locked dependency graph. The separate automated reviewer is `slh_review`. [Baseline run](https://github.com/1456055067/usg-ipe/actions/runs/52428067287) · [Candidate run](https://github.com/1456055067/usg-ipe/actions/runs/52436000352)

## Findings and corrections

| Finding | Native baseline evidence | Correction and acceptance |
|---|---|---|
| E1b-SLH-PRF-DIGEST, high | The final digest copy left the full 32-byte private value in `q0/q1` on ARM64 at `0x59b58` and `xmm0/xmm1` on x86-64 at `0xa39ea`. The ARM64 unwind landing for the earlier endian conversion call also left a SIMD copy live. | Stage the address and seed in the guarded FIPS 205 SHA-256 block. Keep the digest and compression state guarded. Emit the digest with a stackless fixed-count word loop that erases its scratch register. Use the existing scrubbed byte copy at the caller boundary. Inspect ownership and exception landings in both production ELFs. |
| E1b-SLH-WOTS-COPY, high | The WOTS+ private chain left another full-width SIMD copy at ARM64 `0x5c994` and x86-64 `0xa8509`. A zero-step chain can publish its raw PRF result, leaving the SIMD copy after the owner's wipe. | Copy from the guarded chain value with the scrubbed byte primitive. Inspect zero-step delivery, each chain iteration, FORS leaf consumption and the normal and unwind owner drops. |

The fixed block carries the compressed address and the borrowed private input. SHA2-256s uses 22 and 32 bytes respectively. The encoded SHA-256 message length includes the preceding 64-byte public seed block. The prior compression evidence covers the SHA-256 arithmetic. This review also traces the call boundaries around the compression and the digest and byte transfers. Erasure maps to SC-12, primitive correctness to SC-13, independent verification to SA-11 and artifact identity to SR-4. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

The byte and word copy loops depend on public lengths. WOTS+ chain lengths and FORS indices depend on the public signature randomizer, public key and message. Native tests exercise the signer and SHA-256 backends. The exact unwind evidence comes from the linked exception tables and their landing pads, supplemented by the typed signing-key unwind fixture. Asynchronous OS context snapshots are outside this assessment.

## Verification

| Gate | Status | Evidence |
|---|---|---|
| Local format, locked Clippy and locked release suite | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite passed 60 tests, including the full ACVP signature comparison and typed signing unwind fixture. The one ignored test is the separately measured stack fixture. |
| ARM64 macOS regression check | PASS | Three guarded-stack runs each passed at 556 KiB for negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Native ARM64 verification | PASS | Neoverse-N2 ran the linked provider signature checks and both the portable and ARM SHA2 compression probes. The manifest, ELF and debug build ID `3b9238141a8920f3c3f4d28455f3c734`, and debug-link CRC `381c3ab5` verified. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52436000352/job/162207131159) |
| Native AVX-512 x86-64 verification | PASS | Xeon Platinum 8573C verified AVX-512F and OS vector state, then loaded the exact packaged ELF. The linked signature checks and SHA-256 portable, SHA-NI SSE, SHA-NI AVX and full-ZMM probes passed. The package manifest, matching build ID `d5f16829fd3e37ea66c1f9da81286356` and debug-link CRC `9885c6a3` verified. [x86-64 package job](https://github.com/1456055067/usg-ipe/actions/runs/52436000352/job/162207130794) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52436000352/job/162209445079) |
| Independent re-review | PASS within scope | The reviewer approved both findings after tracing normal and applicable synchronous unwind erasure in the exact native ELFs. |
| Provider-wide E1b | BLOCKED | See remaining deployment and signing scope in the provider inventory and rekey review. [Rekey review](e1b-prf-rekey-owners.md#verification) |

## Independent artifact review

The reviewer verified the package manifest, matching GNU build ID and debug-link CRC before tracing the production instructions and exception tables.

**ARM64.** ELF and debug SHA-256 digests are `f58a61aff3753232ffecc5db6050a4f7db7720ae0a4d97dda15c037f38224f21` and `b3d7408d4ab734f9d909b8c7d39c2d21887dbe7b7b6d8121a9d65ce1f5bf15f6`. The digest writer at `0x97cd8` clears its scalar word register and the byte-copy leaf at `0xcc6c8` clears its scratch register and flags. The finalizer at `0x8edfc` wipes the owned digest and core on return. Its landings at `0x8ef18` and `0x8ef20` wipe the owners live at each call site. The FORS PRF writes into the guarded leaf at `0x5bdb4`, and the following leaf hash reads it through the scrubbed copy at `0x5be28`. Cleanup covers the raw leaf and staging block. WOTS+ copies its result at `0x5c210`, then wipes the chain value. Its unwind landings at `0x5c2a8` and `0x5c2bc` drop the relevant owners. The reviewer passed the native ARM64 scope.

**AVX-512 x86-64.** ELF and debug SHA-256 digests are `0b925ca084fea72d31777f1d285f31d84a113a2d1b03da8e4058a978e15c1487` and `dfc509470ed4f1770f9db007c0b112726fb60bce0ec6dcd1f99697dab3ba3819`. The digest writer at `0xeb2a0` and byte-copy leaf at `0x127500` clear the data-bearing register. The finalizer at `0xe1dc0` clears the digest and core on return. The exception table routes unwind to the appropriate owner drops at `0xe1f00` and `0xe1f05`. FORS writes into the guarded raw leaf at `0xa71e3` and copies it into the hash block at `0xa726e`. The reviewer verified block and raw leaf cleanup in both landing paths. WOTS+ copies the chain result at `0xa7705` before wiping the original owner, and its applicable unwind landings wipe the owners live at each call site. The reviewer passed the native AVX-512 x86-64 scope.
