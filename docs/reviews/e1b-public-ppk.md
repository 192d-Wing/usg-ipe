# E1b erasure at the public PPK boundary

**Provider-wide release decision remains HOLD.** This review covers the public `Schedule::mix_ppk` call from the independently linked Rust CI host on ARM64 and AVX-512 Linux. The remaining supported external API surface requires its own evidence reconciliation.

## Finding and remediation

**E1b-PPK-OWNERSHIP · High.** At `5566b2a`, the independently reviewed provider copied the entire 720-byte `Keys` value into the success return slot without wiping the source. The copy occurs at `0x68f70` in the ARM64 artifact and `0x96498` in the x86-64 artifact from attempt 4. Error and unwind dropped the ABI input slot. A by-value interface also permits additional caller copies that the callee cannot erase. The impact is residual inline keying material outside the live result owner. The provider owner must ensure a single mutable owner across the boundary and erase partially updated keys on failure. [Baseline CI audit](e1b-ci-service-audit.md)

The approved API changes from taking and returning `Keys` by value to `mix_ppk(&mut Keys, &Secret) -> Result<()>`. On success the updated keys stay in the caller's zeroizing slots. On error or synchronous unwind the guard empties all five slots. The FSM retains its internal call path. An external caller must pass a mutable reference and keep ownership of the same value. The PPK derivation and direction-specific encryption keys are unchanged. [Public API](../../src/schedule.rs#L138) · [RFC 8784 §3](https://datatracker.ietf.org/doc/html/rfc8784#section-3)

## Verification

Codex implemented commit `0140adff7712166d0fb15d508a29489467a73c38`, tree `91732774cc9db100f8c1090832213477009ca026`. The local staged tree matched the remote CI tree. Reviewers `ppk_baseline` and `ppk_final` are independent read-only automated reviewers. The original native dispatch remained queued without jobs, and the retry used the same commit. Both jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. [Native Linux CI](https://github.com/1456055067/usg-ipe/actions/runs/52477807358)

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-V3 | `a556ea8acf367ae77f9b04a1018d8bfe` · `754715ea` | `9a990809db381df3e624ac2c5b129687` · `70b7c716` |
| x86-64 EPYC 9V74, AVX-512F and OS vector state verified | `a04ec61b13f558d2153395f90b5864ce` · `a871bf25` | `a5475c92225dd9150969ae53a55f4197` · `71469522` |

The SHA-256 digests from the native artifact bundles are recorded below.

| Target | Artifact | SHA-256 |
|---|---|---|
| ARM64 | `host-keymat-check` | `75be8bd4c2353740c697644b374a01f322211352e6a0b033d0a4f0177d6ce399` |
| ARM64 | `host-keymat-check.debug` | `b2dc3d170da01ef11419521ea052670029a1f46725096f6a805f6eaaf1ab2427` |
| ARM64 | `libusg_ipe.so` | `9260069a54cc8912da9096499914cc32c669ac35e3a8df9e5ff3ae070d693565` |
| ARM64 | `libusg_ipe.so.debug` | `27d3aecf56e969d05a697cf7abd6df716d9417464f0d33ef2646087c47e31d75` |
| AVX-512 | `host-keymat-check` | `63ffc2e4ad3639302610e53aca8490845746de144b6df4e8d714cb5799f317f6` |
| AVX-512 | `host-keymat-check.debug` | `2f341d87fefa7f7f300ffc7e623f3083c621683af7dd5d270c3eb113984ee648` |
| AVX-512 | `libusg_ipe.so` | `cf266a053918503223749359906cf4216ea5b95e9d99b28466b3febb6d959d4a` |
| AVX-512 | `libusg_ipe.so.debug` | `9aa4eae29eb7b32b8e2135f180564b4d7b0fb6cb2a29adb0f2a6e09183284f6f` |

| Gate | Result | Evidence |
|---|---|---|
| Local checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed on the isolated tree. The release suite reported 64 passes and one ignored stack fixture. The separate stack fixture passed at effective budgets of 556, 172 and 108 KiB for negotiation, Child SA rekey and IKE SA rekey respectively with software AES forced. `rustfmt --edition 2024 --check ci/ppk.rs` and `bash -n ci/check-reference-elf.sh` passed. An independently compiled Rust smoke executable passed the PPK fixtures locally. |
| External PPK behavior | PASS | The host seeds all five inline fields through the shipped API. Both PRFs compare all three mixed keys against independently generated HMAC expected values and check the encryption keys. Both native jobs passed an empty PPK, a wrong-width result after the first key update, and an unwind after the second real HMAC produced an output. Error and unwind check all five owner slots. The existing host lifecycle, rollback, unwind and OS-context probes also passed. [Rust fixture](../../ci/ppk.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52477807358/job/162344729821) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52477807358/job/162344729644) |
| Matching ELF and erasure | PASS | `ppk_final` independently matched all four ELF/symbol pairs by GNU build ID, debug-link filename and CRC, and all eight SHA-256 digests. The reviewer traced the fixture calls, provider guard, staged output, and PRF+ scratch on all scoped exits. The finding is resolved for the reviewed host and provider. |
| GitHub provenance publication | BLOCKED | The separate push workflow's verification job passed, and its attestation job reported that GitHub could not persist attestations for the user-owned private repository. The native artifact review uses the build IDs, debug CRCs and SHA-256 digests from the native jobs. [Push assurance run](https://github.com/1456055067/usg-ipe/actions/runs/52477045396) |

## Independent machine-code review

**ARM64.** The four external ABI calls pass the original `Keys` owner at `sp+0x10`. The success path has no aggregate transfer. On error the wrapper drops all five slots and fills the same 720 bytes with zeros at `0x68fa4` and `0x68fb4`. The exception table routes the inner call to a landing pad at `0x68fe4` that drops and resets the same owner before unwind resumes. The per-field stage clears at `0x6866c`, `0x686e4`, and `0x68768`, and at `0x687bc` on unwind. PRF+ drops its two scratch owners at `sp+0x50` and `sp+0xe8` on all scoped exits. The staged-byte transfer clears its work register `x3`.

**AVX-512 x86-64.** The four ABI calls pass the same original `Keys` owner at `rsp+0x1b8`, with no aggregate transfer on success. The wrapper drops and zeros the borrowed owner at `0xa4d95` and `0xa4da4` on error. The exception table links the call at `0xa4d87` to the drop and reset landing pad at `0xa4db6`. The per-field stage clears at `0xa3609`, `0xa3817`, and `0xa3896`, and at `0xa3a47` on unwind. PRF+ drops its two scratch owners at `rsp+0x40` and `rsp+0xd0` on all scoped exits. The staged-byte transfer clears its work register `eax`.

The reviewer traced the PRF's register-clear paths on return and unwind from `0x5f900` and `0x5f90c` on ARM64 and `0x93fd0` and `0x93fdc` on x86-64. The register evidence comes from the matching binary instructions. The native fixture checks call outcomes and observable key-slot state without sampling live register contents.

The scope covers synchronous normal and exceptional paths of the linked host and provider. Arbitrary moves by downstream callers, unrelated exports, separate deployments and asynchronous OS capture require their own evidence when in scope. SC-12 maps to key ownership and destruction, SA-11 to independent verification and SR-4 to pairing evidence with shipped artifacts. Relevant Power of Ten checks cover narrow secret lifetimes, explicit error handling and locked warning-free builds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
