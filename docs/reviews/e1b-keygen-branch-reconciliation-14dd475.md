# E1b key generation branch reconciliation

Scope is ordinary seeded-input synchronous Rust panic inside ML-DSA-65/87 and SLH-DSA-SHA2-256s expansion on the Linux CI reference host. The clean checkout is `14dd47579e22329342bbbe9fde80f8607c954b0b`, tree `b9f91e8f600375b7498d3257fa957d29ec8a75fe`. The product source and build inputs match `1ba44be`. Both artifact manifests verify 37/37 SHA-256 entries. The [prior report](e1b-keygen-transitive-evidence-14dd475.md) records provider hashes, Rust 1.100.0, LLVM 23.1.5, matching symbols and [CI run 52907006852](https://github.com/1456055067/usg-ipe/actions/runs/52907006852), attempt 2.

## ARM64 independent review

Read-only automated reviewer `arm_closure` matched all 195,513 printed instruction words against ELF bytes, checked complete coverage of the provider's `.plt` and `.text`, and traversed direct branches, cross-symbol conditional branches, and PLT relocations. The closures rooted at `0x7be04`, `0x7c7d8`, and `0x6af38` contained 50, 51 and 48 entries including PLT stubs, with no unresolved register branch inside the provider. Portable and hardware Keccak and SHA-2 targets were included.

| Panic sites | Source invariant |
| --- | --- |
| ML-DSA `0x3bd18/0x3bd3c`, `0x3b6b4/0x3b6d8` | Vector encoding iterates exactly K elements, 6 or 8. |
| ML-DSA `0x8bc2c/0xd620c` | SHAKE absorbs into a fresh state before squeezing. |
| ML-DSA `0xcfc60/0xcfc78`, `0xd20cc` | Pointwise input lengths are equal and 5 or 7. Sampling stops when the accepted coefficient count reaches 256. |
| SLH `0x6ac14/0x6ac28`, `0x9a550`, `0xd8d40` | Private loading splits 64 bytes into two 32-byte slices. SHA-256 leaf lengths and source/destination copy lengths match. |

The reviewer accepts an ARM64-only exclusion for ABI-valid calls with the packaged runtime and ordinary seeded input. Wiping drops precede unwind resumption. Forced faults, corruption and substituted libraries are outside that reachability claim.

## x86-64 corrections and additional evidence

| Machine evidence | Predicate or target |
| --- | --- |
| `0x13347a` | ML-DSA `rej_ntt_poly` coefficient index check. The index starts at zero and the accepted-sample loop exits when the increment reaches 256. The prior report labeled this as SHAKE bounds handling. |
| `0x133032/0x13304b` | ML-DSA `pointwise_into` checks equal row and vector lengths and a term count at most 256. The types give equal L of 5 or 7. The prior report labeled these as SHAKE update. |
| `0x12b375/0x12c645` | Forward and inverse NTT compare the modulus with `0x7fe001`, the constant for the instantiated field. |
| `0x68b58/0x68b81`, `0x691c8/0x691f1` | Hybrid-array iterator cardinality assertions for public-key encoding. Vector encoding iterates exactly K elements. |
| `0xb8545/0xb855d` | SLH private loading checks the split and copy lengths. Its key expansion caller passes exactly 64 bytes at `0xb8a5f`. |
| SHAKE reads at `0x12ec40/0x12ee30` | Register call candidates are AVX-512 `0x12f050`, AVX2 `0x12f030`, and portable `0x132e70`, selected by CPU dispatch. |
| Register jump `0xb3ea1` | Forwards the `rej_bounded_poly_into` pointer loaded at `0xb3de9`. Other inspected register loads resolve through relocations to sampling, NTT, WOTS private-chain, block-copy, SHA-512 and libc functions. |

A candidate scan of direct branches and register loads is supporting evidence. In particular, seeing a register assignment earlier in address order does not show that it supplies the target along every incoming control-flow path. The scan also exposed a size assertion in `secret_bytes::copy` at `0x13672a`, which requires accounting for each caller's lengths.

## Build and evidence limits

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed on ARM64 macOS with Rust 1.100.0. The release suite passed 88 tests with one separately guarded stack fixture ignored. `acvp_dsa` compares generated ML-DSA public keys byte for byte with expected FIPS 204 keygen outputs. The SLH fixture compares serialized secret and public keys to expected values. Existing native CI supplies the partial entropy erasure witness. No inner panic was exercised in this review. No product or CI file was changed.

The selected NIST SP 800-53 Rev. 5 crosswalk covers SC-12 for key lifetime, SA-11 for testing, and SR-4 for artifact identity. The Power of Ten screen covers fixed bounds and panic behavior. Algorithm trace is FIPS 204 and FIPS 205.

## Independent x86-64 follow-up

Read-only automated reviewer `x86_scope_review` extended the closure to cross-symbol conditional branches, relocated tail jumps and all three SHAKE selectors. The selectors tail into the call-free scrubbed Keccak leaf at `0x1344fc` in modes 0, 1 or 2. The SLH SHA-256 and SHA-512 wrappers dispatch to scrubbed leaves plus CPU probes. Both NTT wrappers load the table at `0x3da28`, whose word at offset `0x800` is the required modulus. The ML-DSA pointwise call sites pass equal lengths of 5 or 7. The fresh-absorber panic at `0x12e2c6` requires an already squeezing state, which the scoped caller does not pass.

For `secret_bytes::copy`, the calls at `0x9c466/0x9c50e/0x9c873/0x9c959/0x9c9a5` pass 32 bytes on each side. The call at `0xf074f` passes the same bounded length for both slices. Its key expansion callers pass 32. The reviewer accepted the x86-64 exclusion for the pinned loader and runtime, sufficient stack and ABI-valid ordinary seeded inputs.

## Gate decisions

| Check | Decision |
| --- | --- |
| Partial entropy erasure and linked owner cleanup | Scoped PASS from existing native CI and matching-symbol inspection. |
| Natural inner panic witness | N/A for the three expansion routines on the pinned ARM64 and qualified AVX-512 x86-64 reference builds. Both independent automated reviewers accepted the narrow scope. |
| Release | HOLD. Required-check enforcement is a separate gate. |

**E1B-ADV-KEYGEN · Medium evidence gap · provider and QA owners.** The original fixture failed before expansion and the ML-DSA callback runs after expansion. A dynamic erasure claim would require direct evidence. The reviewed exclusion covers natural synchronous Rust panics from ordinary seeded inputs. Debugger-induced faults, corrupted machine state, substituted runtimes and insufficient stack sit outside the claim. Reopen the review when expansion code, compiler, target profile, linked runtime or fault model changes. No human risk acceptance or deployment approval was sought.
