# E1b Keccak backend erasure

**Keccak backend finding · CLOSED**

**Provider-wide release decision · HOLD**

## Scope and snapshot

Assessment date 2026-12-28 UTC. Codex authored the Linux Keccak change and CI probe. The native builds use commit `b6c60b35676363fe7ee6f7d2b7f49d97a5610f57` and tree `4321b534102d83594fe754b2b0ab1c74c7d53d93` on the authorized private repository. The baseline is `c269edb31c90e0566f11f990722bf144d4664d1b`. [Native workflow](https://github.com/1456055067/usg-ipe/actions/runs/52365646806) · [Baseline SHAKE owner review](e1b-shake-reader-erasure.md)

**E1b-KECCAK-BACKENDS · High.** On the baseline, ARM64 accelerated rounds spilled vector lanes into stack slots outside the packed-state wipe. The scalar ARM64 fallback and x86-64 BMI and scalar fallbacks also had compiler-generated state spills outside their explicit wipes. The x86-64 AVX-512 single-state return left volatile vector lanes live. ML-KEM's batched paths used the affected implementations too. These intermediates can contain derived secret state. The responsible component is the vendored Keccak provider.

The Linux zeroizing build now routes the scalar and batched Keccak-p[1600] interfaces through a fixed-frame leaf on each architecture. It implements the five transformations in FIPS 202 §3.2 and mutates the borrowed sponge state in place. It carries one five-lane scratch row in a 48-byte frame. Each leaf explicitly clears every slot and register used for secret intermediates. The Rust wrappers forward state pointers and public round parameters. Memory addresses and branches depend only on the public backend mode, coordinates, and round count. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)

The Linux batched interface retains its width and processes its states sequentially. AVX-512VL and SHA3 instructions still handle the accelerated single-state chi operation. Prior SIMD batching throughput was not measured in this review. The native scope is the pinned production configuration on x86-64 and AArch64 Linux with the `zeroize` feature and default CPU dispatch.

## Evidence and gates

The workflow runs `cargo fmt --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, `cargo test --locked --offline --release`, and the dependency advisory check. Both production packages use Rust 1.100.0, LLVM 23.1.5, the locked dependency graph, software AES, and the production profile. Packaging checks byte equality of the linked and stripped executable code. Each native job checks manifest hashes and the dynamic load path. The separate AVX-512 job runs the exact x86-64 artifact from the build job.

The native probe loads the stripped artifact and resolves the private Keccak leaf using its packaged symbol offset. It observes the five retired scratch slots and the touched general-purpose and SIMD registers directly after the leaf returns. The probe seeds the scratch, general-purpose registers and applicable full-width vector registers with nonzero values. Each mode checks zero rounds, all 25 lanes of a known Keccak-f[1600] output, and 1–24 rounds on nonzero states. The accelerated jobs require CPU and OS support for AVX2/AVX-512F/AVX-512VL or FEAT_SHA3, respectively. The application-level linked checks cover ML-KEM and ML-DSA, including paths that use the batched interface.

| Gate | Evidence |
| --- | --- |
| Local release checks | PASS. Formatting, whitespace checks, and locked Clippy with warnings denied passed locally. 54 tests passed on ARM64 macOS, including the SHAKE owner-unwind fixture and ACVP provider vectors. The test suite skips the guarded-stack test by default. |
| Native ARM64 Linux | PASS. Neoverse-N2 with FEAT_SHA3 passed exact-ELF probes for modes 0 and 1. All 54 release tests passed, including both SHAKE owner phases on unwind. ELF SHA-256 `685691f76270509aecbcb38fbcdfb9dd7fbf831ffee552e85cf5f54e4f7eee9f`, debug SHA-256 `dcb6e40fc8ce7f134f7a0148844b0173f0443ecdc00c6c32f4a2d2aa335b218a`, shared build ID `6e383574f5022ba50d114e4748f72c66` and debug-link CRC `3df8a966`. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52365646806/job/161968510428) |
| Native x86-64 Linux with AVX-512 | PASS. The AMD EPYC 7763 build host passed modes 0 and 1. The Intel Xeon Platinum 8370C ran that same ELF and passed all three modes, including AVX-512VL. All 55 native release tests passed, including the SHAKE owner unwind fixture. ELF SHA-256 `c4867148dd2ad9bd9ffad7fd004260f53024cd5126db6cfe9e715f7f5b9927ef`, debug SHA-256 `0d6841eb66c8efbb8ca0ca4658aa9d0c084fe0ac9c6c515d4586095ef62d111f`, shared build ID `afa6d7f03f6676afade23f8fcece897b` and debug-link CRC `c8bf1f1e`. [x86-64 build job](https://github.com/1456055067/usg-ipe/actions/runs/52365646806/job/161968510952) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52365646806/job/161971799232) |
| Independent E1b re-review | PASS for the scoped Keccak-p[1600] finding on both exact native ELFs. |

## Unwind model and independent review

The permutation leaf makes no calls, allocates no Rust objects, and has no Rust panic edge after its scratch frame is established. A synchronous Rust unwind can occur before entry or after the leaf has already wiped its scratch. The existing native Rust fixture injects an unwind after SHAKE absorption and after squeezing through the normal owner path. The machine-code review checks the leaf separately from caller cleanup. Asynchronous stack traversal or forced unwinding through a stopped assembly leaf is outside this guarantee.

The independent read-only automated reviewer `e1b_soft_aes_review` reproduced the baseline issues and audited the first matched preview artifacts. The previews showed a single guarded leaf per target and confirmed that the ML-KEM batched adapters used it. The reviewer checked all five transformations, both exits, the scratch-frame ranges, full vector-register writes and preserved ABI state. The reviewer authenticated both final ELF and symbol pairs and compared the decoded instruction bytes to the executable segments.

On native ARM64 the reviewer matched 3,968 instruction bytes across 13 regions. The leaf at `0x10970c` confines every state-derived temporary store to bytes 0–39 of the 48-byte frame and clears them at `0x109950`–`0x109958`. The epilogue clears x7, x8 and x11. The SHA3 branch also clears the full width of v0–v2. The portable branch uses no vector registers. Production SHAKE wrappers reach the same leaf and the ML-KEM CBD adapter calls it twice per batch. The reviewer reported the scoped ARM64 gate as PASS.

On native x86-64 the reviewer matched 8,248 instruction bytes across 10 regions. The leaf at `0x183ea8` uses one 48-byte frame. Mode 2 clears the full width of ZMM0–2 at `0x184147`–`0x18414f`. It is the only mode that writes those registers. The common epilogue at `0x184153`–`0x184170` clears RAX, R9, R11 and the five scratch lanes before return. No path writes the red zone, callee-saved registers, or vector masks. Production SHAKE wrappers reach the same leaf. The ML-KEM adapters at `0xce920` and `0xce9c0` invoke it across the four borrowed states. The reviewer reported the scoped x86-64 gate as PASS.

Both bundles matched all six file hashes and their respective debug-link CRCs. The manual workflow did not run the push-only attestation job. The independent reviewer closed E1b-KECCAK-BACKENDS for the production permutation frames and touched registers. Other signing and higher-layer owner residues remain in the provider-wide scope.

## Control traceability and limitations

The scoped SP 800-53 Rev. 5 mapping covers SC-12 for keying-state erasure, SC-13 for the FIPS reference and functional evidence, SA-11 for independent verification, and SR-4 for linked artifact identity. Power of Ten evidence covers statically bounded rounds and scratch, no heap allocation in the leaf, and warnings-denied builds. The leaf uses audited assembly for explicit register and frame control. The provider-wide release decision stays on hold pending coverage of remaining provider erasure findings. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212) · [Provider-wide inventory](e1b-provider-wide.md)
