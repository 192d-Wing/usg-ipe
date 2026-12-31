# Provider-wide E1b after the public PPK review

**Release decision remains HOLD.** The next blocker is successful return from the exported `Secret::new` and `Secret::random` constructors when they produce inline secrets. Both native production providers leave the initialized source bytes in a retired stack frame. On ARM64, the return sequence also leaves secret data in vector registers. [Constructor source](../../src/crypto.rs#L98)

## Snapshot and method

This read-only prioritization reviewed commit `0140adff7712166d0fb15d508a29489467a73c38`, tree `91732774cc9db100f8c1090832213477009ca026`, and the matching-symbol production artifacts from native run `52477807358`. The reviewed release boundary is native ARM64 Neoverse-V3 and x86-64 EPYC 9V74 with AVX-512F, Rust 1.100.0 and Linux `7.0.0-1020-azure`. Codex inspected the exported symbols and normal return instructions with `llvm-nm` and `llvm-objdump`. Read-only automated reviewer `post_ppk_priority` independently verified the finding. No production source changed. [Native artifact identities](e1b-public-ppk.md#verification)

On the isolated staged tree matching the CI tree, `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --release --locked --offline` passed. The release suite reported 64 passes and one ignored stack fixture. This assessment did not run new native constructor fixtures.

## Finding and acceptance

**E1b-SECRET-CONSTRUCTORS · High.** For lengths 1 through 128, these exports fill a provider-local inline owner, move its contents into the ABI return slot and retire the source frame without erasing it. This can leave imported keying material and newly generated secrets outside the live return value's zeroizing owner. The provider owner must remove the transfer of populated inline owners across the return boundary.

| Target | `Secret::new` | `Secret::random` |
|---|---|---|
| ARM64 | Copies input into bytes at `sp+0x10` at `0x5f1f0`, copies the owner out through vector registers at `0x5f1f4`–`0x5f218` and returns at `0x5f22c` without cleanup. | Fills bytes at `sp+0x10`, copies the owner out through vector registers at `0x5f30c`–`0x5f330` and returns at `0x5f348` without cleanup. |
| AVX-512 | Copies input into bytes at `rsp+0x10` at `0x93957`, copies the owner out at `0x93965` and returns at `0x93977` without frame cleanup. | Fills bytes at `rsp+0x10`. The success copy at `0x93c0b` jumps past the inline wipe and returns at `0x93c70`. |

Exercise both APIs from an external Rust host at lengths 0, 1, 128, 129 and a representative larger input. Verify the caller and provider binaries with matching symbols, including cleanup on successful return, supported errors, partial entropy failure and synchronous unwind. Preserve an allocation-free path using caller-owned storage and recheck the IKE allocation budget if secret ingress changes. Include the public `IntAuth::signed` wrapper, which calls `Secret::new`, in the external caller audit. The independent native re-review is pending remediation. [Public transcript wrapper](../../src/schedule.rs#L330)

| Gate | Result | Evidence |
|---|---|---|
| Public PPK boundary | PASS | The existing independent sign-off applies to its borrowed API and exercised native host. [PPK review](e1b-public-ppk.md) |
| Public `Secret` constructors | FAIL | Confirmed residual inline bytes in both production providers. |
| Remaining supported exports | BLOCKED | Map the remaining secret-handling exports and host-instantiated paths to matching-build evidence. |
| Provenance publication | BLOCKED | The separate attestation job remains blocked for the current private repository. [Push assurance run](https://github.com/1456055067/usg-ipe/actions/runs/52477045396) |

SC-12 maps to key custody, SA-11 to verifying cleanup and SR-4 to artifact identity. The applicable Power of Ten checks cover the scope of secret storage and checking outcomes at public API boundaries. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
