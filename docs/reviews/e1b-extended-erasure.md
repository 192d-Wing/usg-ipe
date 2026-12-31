# E1b digest finalizer unwind, vector state, and spills

**Release decision · HOLD**

The Linux x86-64 digest wrapper now uses an exit guard on normal return and during Rust unwinding. The guard is created before the digest scratch so the scratch is wiped first. Output truncation is copied directly between bounded nonoverlapping slices using `rep movsb`, without a compiler-managed intermediate output value in the wrapper. The cleanup uses CPU and OS feature detection to select SSE2, AVX, or AVX-512 register clearing. On the AVX-512 path it clears ZMM16–31 and K0–K7 in addition to the vector state cleared by `vzeroall`. [Digest wrapper](../../vendor/digest-0.11.3/src/block_api/ct_variable.rs) · [Linux x86-64 cleanup](../../vendor/digest-0.11.3/src/block_api/ct_variable/linux_x86_64.rs) · [Intel instruction reference](https://cdrdv2-public.intel.com/671110/325383-sdm-vol-2abcd.pdf#page=2199)

## Snapshot and verification

Corrected private CI commit `ef0c1cc13935743666713f0606fc0f0e03c3fa11`, tree `096e0f6305278c994daf942138390a0742aa003c`. Rust 1.100.0, LLVM 23.1.5, target `x86_64-unknown-linux-gnu`. The target-scoped detection dependency uses the already pinned cpufeatures 0.3.2. Cargo.lock and the checked-in SBOM record the dependency edge. [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52222021075)

| Local cross-build | Identity |
| --- | --- |
| ELF SHA-256 | `cb9681283ee5eaa4b2d4d6e982d33e7db0e61c930cc120896c9b642574ededfc` |
| Debug SHA-256 | `5993ea1ec04b186c847707e66d35f4d2007ba01c138be91a1e8df8522c30939b` |
| Paired build ID | `c27f820e5171fef2c8ea0a1c39c92e8e` |

| Native CI build | Identity |
| --- | --- |
| ELF SHA-256 | `d2b2f9c74929fb3bbd413bd2d02d65aadb9b0b4d68b66efbe5a1e5a0c51b284f` |
| Debug SHA-256 | `8261c3a363153a28a81a785fc86b01f4e9d5ce5c7367f8301493fa9954a67e17` |
| Paired build ID | `098f6b7fd835169a9d59bca1229c005b` |

The native `verify` job passed formatting, locked Clippy, 48 release tests including the unwind regression, dependency advisories, and the packaged ELF consumer check. All downloaded package hashes and both build-ID notes matched. The Ubuntu x86-64 runner used an AMD EPYC 7763 host profile with AVX2, without AVX-512F. The loader resolved the packaged `libusg_ipe.so` and matching `libstd`. GitHub rejected the separate provenance attestation for the private personal repository. [GitHub attestation eligibility](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

The independent reviewer confirmed the native debug-link checksum and inspected the SHA-512 and SHA-384 finalizers at `0xd5900` and `0xd5de0`. Both use a single stack digest slot. Direct copies at `0xd5a8b` and `0xd5f6b` are followed by that slot's wipe and register cleanup. The scratch-active unwind exits at `0xd5ccb` and `0xd61ab` wipe the same slot, clear the applicable registers, and restore the exception pointer for `_Unwind_Resume`.

The package command checked original and packaged code equality, matched build IDs, and verified the dynamic consumer. Local formatting and locked Clippy passed, as did all 47 macOS release tests. Each emulated x86-64 CPU profile, `max` and `qemu64`, passed the packaged HMAC/ML-KEM consumer and all 12 provider tests. A separate public CPU-feature query reported AVX and AVX2 under `max` and neither under `qemu64`. Neither profile enabled AVX-512F. The new regression test covers right truncation and a panic after the mock digest writes scratch. It checks that the caller's output is untouched during that unwind. The test exercises the cleanup edge. Linked instruction review establishes the emitted erasure operations.

## Gate matrix

| Finding | Result | Evidence or acceptance |
| --- | --- | --- |
| E1b finalizer unwind erasure · High | PASS for inspected wrappers | The same original scratch passes to zeroization on normal and unwind exits after scratch initialization. The register guard runs immediately after the memory wipe. On unwind, the wrapper then passes the exception pointer to the unwinder. |
| E1b upper vector lane erasure · High | PASS for SSE2/AVX evidence; AVX-512 execution BLOCKED | SSE2 clears the baseline register file. AVX adds `vzeroall`. The linked AVX-512 path also clears ZMM16–31 and K0–K7 behind CPU and OS checks. The native and emulated CPU profiles did not enable AVX-512F. |
| E1b finalizer output-copy spills · High | PASS for inspected wrappers | The 64-byte digest has one guarded output slot in each inspected wrapper. The outgoing copy is `rep movsb`. The original scratch slot reaches the wipe without a compiler-managed duplicate for the output copy. |
| E1b native ELF and matching symbols | PASS | Native CI tested and packaged the linked ELF and matching debug file for the exact commit above. |
| Hosted provenance attestation | FAIL | GitHub denied persistence in the private personal repository. The repository remains private and the provenance gate remains open. |
| Complete spill coverage across the provider · High | BLOCKED | The evidence covers the inspected finalizer and its output copy. Transitive hash compression frames, other provider routines, and unwinder state need their own spill inventory and bounded erasure evidence from the crypto owner. |

The implementing agent authored the patch. Independent read-only automated reviewer `e1b_extended_review` inspected the source, ABI assumptions, and linked cleanup. The provider code and tests remain within the clean-room primitive boundary. FIPS 203 §3.3 applies to ML-KEM intermediate destruction, and the broader erasure claim remains subject to the documented Zeroize limitations. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize guarantees](https://docs.rs/zeroize/1.9.2/zeroize/)
