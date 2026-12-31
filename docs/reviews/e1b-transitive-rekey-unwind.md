# E1b transitive rekey unwind erasure

**Decision: scoped PASS; release HOLD.** This review covers the linked Rust reference host and its production-profile provider on native Linux CI. It does not close provider-wide E1b or certify a deployed service.

## Scope and snapshot

Codex implemented the change in isolated revision `a2693f86c5969933e2b0045170b7302d762e73d8`, tree `f2a55f8a3554dc41f05ada0a0d6b1882edfc033f`. Rust 1.100.0, production profile, and `RUSTFLAGS=-Dwarnings` built the matching-symbol ELF packages. The work was copied into the dirty user workspace without replacing unrelated files. The isolated branch enabled manual native jobs for that branch; the workspace retains its default-branch dispatch guards. All other affected source files match the CI snapshot byte for byte. [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52851468631)

The test interrupts real HMAC-SHA-384/512 PRF+ after absorption, AES-256-GCM with live GHASH and tag-mask owners, and ChaCha20-Poly1305 after packet authentication updates. Twelve caught unwinds cover initiator Child and IKE finalization, responder Child and IKE finalization, and initiator DELETE sealing with both AEADs. The existing fixture checks old-SA ESP traffic, no stale retransmits, local teardown, key rollback, and zero allocations on successful negotiation and rekey. The test uses P-384, X25519 and ML-KEM-768; it does not exercise every offered KEX parameter set.

## Findings and correction

| ID | Severity | Observed behavior and impact | Owner, correction and acceptance |
|---|---|---|---|
| E1b-TRANSITIVE-HMAC | High, resolved | Native x86-64 CI found four sampled copies of a 32-byte ML-KEM shared input in abandoned stack between `_Unwind_RaiseException` entry and its first `_Unwind_Resume`. They survived to `catch_unwind` after the HMAC owner was cleared. The compiled short-input path called libc `memcpy`, which could leave keyed bytes in volatile registers for the unwinder to save. | Crypto maintainer. The Linux zeroize build now uses a frameless byte-copy leaf for the three block-buffer transfers. Its x86 path uses `rep movsb`; its ARM64 path clears the one byte work register. Both are limited to 64-bit ABIs. Acceptance: the same sampled KEM input is absent before, during and after unwind, including the catch stack window, in matching-symbol native CI. Independently re-reviewed: PASS. [Primitive copy](../../vendor/block-buffer-0.12.3/src/lib.rs) · [HMAC call](../../vendor/hmac-0.13.0/src/lib.rs) |
| E1b-TRANSITIVE-PROBE | Low, resolved | The initial ChaCha owner scan included the fixed public `expand 32-byte k` state prefix and could report a false secret-copy finding. | CI maintainer. The verifier checks that full public prefix, then excludes only the three wholly public eight-byte windows. Poly1305, mixed key windows and the rest of ChaCha remain sampled. Acceptance: the exact native 12-case run passes with these checks active. Independently re-reviewed: PASS. [Debugger check](../../ci/transitive-unwind-check.py) |

The original E1 destruction/ownership and T1 allocation findings in the [initial review](secure-engineering-v3.md) gain evidence for these tested paths. The correction does not imply that every provider temporary or runtime frame is erased.

## Verification and reviewer attribution

| Gate | Result | Evidence |
|---|---|---|
| Local source gates | PASS | `cargo fmt --all --check`; `cargo clippy --locked --offline --all-targets -- -D warnings`; `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 87 passed, one opt-in guarded stack test ignored in the general suite. Separate 556/172/108 KiB hybrid/Child/IKE stack runs passed; allocation assertions passed. The independent reviewer reproduced local build gates. |
| Native ARM64 Linux | PASS | Neoverse-N2. All 33 package hashes verified; host GNU ID/debuglink CRC `450de23688edb0e0622db32be6c53b0d/9d6554de`, provider `14527d7af7129d29ef7de9b66e869e75/80d9b094`. The original 16-fault boundary check and new 12-fault transitive check passed. The reviewer checked the copied bytes, disassembly and runtime identities. |
| Native x86-64 Linux | PASS | AMD EPYC 9V74 built the exact package. All 33 hashes verified; host ID/CRC `a58781b4629345b348afd61cd39e85fb/ab581461`, provider `101e253349eae92758722c0ef648b130/6c55d9bc`. Both 16-fault and 12-fault checks passed. The reviewer traced both HMAC widths to the `rep movsb` leaf and confirmed the KEM sample was absent through catch. |
| Qualified AVX-512 Linux | PASS | Intel Xeon 6975P-C consumed the same x86 package after manifest verification. CPU/OS qualification, full ZMM/opmask boundary checks, and all 12 transitive cases passed. The separate execution log SHA-256 is `1f20ac718bdbef308f931c5aed06cdfa5d46f8f22f97da9239abae6c910930f2`. |
| Independent E1b re-review | PASS, scoped | Separate read-only automated reviewer `/root/transitive_review` reviewed source, exact matched-symbol artifacts, hash manifests, loaded runtime checks, ABI behavior, and the AVX-512 log. This is an automated review, not human approval. No blocking finding remains in this requested gate. |

The debugger observes `_Unwind_RaiseException`, `_Unwind_Resume` and the host's typed `catch_unwind`. It checks original owner storage after retirement, selected distinctive eight-byte windows in a bounded abandoned-stack interval, and ABI-saved GPRs at retirement and catch. On ARM64 it also checks the preserved SIMD low lanes. The previous 16-fault qualified AVX-512 check covers volatile GPRs, all ZMM lanes and opmasks at its boundary. The test outputs offsets and case numbers, never secret bytes. [Fixture](../../tests/support/followup_rollback.rs) · [Packaging](../../ci/package-linux-x86_64.sh)

## Loaded runtime identities

| Target | Runtime | Checked identity |
|---|---|---|
| ARM64 | `libgcc_s.so.1` / `libc.so.6` / `ld-linux-aarch64.so.1` | `aea58f1f96d6a24f091d7963d7ba9b7baf9194cf` / `bdc1d7ba27eca48615c2a0dd25de151c9cdd1ef0` / `dba7d671e84002b8ef5842c07c45192b78336a61` GNU build IDs |
| ARM64 | `libstd-2fc6c8dbabe022e9.so` | `sha256:cbb193a8f4ca8a90d41c3d40ea0d619115687e0e15d7161a110f5af8deb99c5e` |
| x86-64/AVX-512 | `libgcc_s.so.1` / `libc.so.6` / `ld-linux-x86-64.so.2` | `58736497cba1173fec6ad05c75e996dacefd1def` / `8cebda42d140fc2b09639f8b13a5d5f2e617ef09` / `231ab65dd867a89dce29cb958fd5ca50abb1aa34` GNU build IDs |
| x86-64/AVX-512 | `libstd-7d3c8b3343c9c95a.so` | `sha256:fa8ef7bcc98aee686829a0fcbb7a99c37063269642ffb9ff49c1bc28cb596afe` |

Rust's shipped `libstd` has no GNU build ID on these toolchains, so the verifier pins the entire loaded file by SHA-256. The first ARM packaging attempt stopped on the missing ID and produced no erasure measurement. Earlier x86 runs exposed the HMAC residue and then the public-constant false positive; neither is counted as final evidence. The final artifacts correspond to the single revision above.

## Traceability and limits

[RFC 9370 §2.2.4](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4) supplies the existing multi-KE derivation requirement. RFC 7296 rekey and SA retirement behavior remains covered by the [preceding boundary review](e1b-final-rekey-registers.md). This delta maps to selected [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) **SC-12** (key material retirement), **SA-11** (negative tests), **CM-2** (exact build baseline), and **SR-4** (artifact provenance), by examination and native test. The repository has no organization-specific baseline or external assessor, so this is an engineering crosswalk, not a formal control assessment. The [Power of Ten](https://doi.org/10.1109/MC.2006.212) Rust adaptation rechecks bounded test loops, zero allocations after setup, explicit unwind handling, unsafe assembly and target cfg, and warning-free static checks; other rules retain the prior review's scope.

The result is limited to these synthetic fault sites, sampled eight-byte fragments, inspected stack interval and registers, and pinned CI runtimes. It does not establish absence of shorter or transformed fragments, unseen unwinder frames, different runtime builds, or all provider operations. **Release remains on hold pending provider-wide E1b closure and the project's remaining assurance gates.**
