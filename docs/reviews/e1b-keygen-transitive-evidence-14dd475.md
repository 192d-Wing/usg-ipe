# E1b signing key expansion: transitive panic evidence

The [follow-up branch reconciliation](e1b-keygen-branch-reconciliation-14dd475.md) records the newer architecture-specific review and corrects the x86 panic site labels below.

**Independent gate decision: BLOCKED for the exclusion and literal dynamic inner-unwind witness; release HOLD.** This is a focused review of whether a caught Rust panic inside the unmodified production key-expansion functions is reachable and, if it is, whether secret owners erase on unwind. It does not substitute a manufactured debugger edge for a production trigger.

## Snapshot and evidence identity

The read-only product snapshot is clean isolated commit `14dd47579e22329342bbbe9fde80f8607c954b0b`, tree `b9f91e8f600375b7498d3257fa957d29ec8a75fe`. `Cargo.*`, `src`, `tests`, and `vendor` are byte-identical to reviewed source `1ba44be`. Native [ordinary CI run 52907006852](https://github.com/1456055067/usg-ipe/actions/runs/52907006852), attempt 2, produced matching-symbol ARM64 and qualified AVX-512 x86-64 production packages with 37/37 manifest hashes checked. Provider SHA-256 is `544f3a360b016eeacab0b0211483c7c5838452a8421ba676dff5b8df893a0395` (ARM64) and `8d99ce9d794c260438d07d2026d7d384df281838394abe65b3b1b9c0c5d2a1cf` (x86-64). Both build records pin Rust 1.100.0, LLVM 23.1.5, production profile and `RUSTFLAGS=-Dwarnings`.

## Source path and panic conditions

`RustCrypto::signing_key_into` (`src/crypto.rs:667-695`) fills the caller's `Secret` in place after entropy acquisition. `ResetOnDrop` resets it on an error or caught unwind before commit (`src/crypto.rs:24-40`), and `Secret` uses `ZeroizeOnDrop` (`src/crypto.rs:15`). The native partial-read/EIO fixture observes the original slot erased, but does not enter expansion. The existing `with_seed` callback panic occurs after ML-DSA `populate` returns.

| Expansion path | Transitive source conditions | Wiping owner |
| --- | --- | --- |
| ML-DSA-65 and -87 (`vendor/ml-dsa-0.1.3/src/signing/scoped.rs:18-83`) | Fixed K/L/Eta are 6/5/4 and 8/7/2 (`lib.rs:230-256`). SHAKE absorber is requested on a fresh H state before squeezing (`crypto.rs:9-22`). Rejection sampling bounds `j` to 256 (`sampling.rs:27-47,149-225`). The NTT row is selected by a K-length zip and L is below the 256-term arithmetic bound (`algebra.rs:33-40`, `module-lattice-0.2.7/src/montgomery/ml_dsa.rs:16-76`). Fixed typenum output widths govern t1 encoding (`module-lattice-0.2.7/src/encoding.rs:97,124-128`). These checks have internal invariant assumptions; they do not take variable packet or caller lengths. | `ExpandedSigningKey` is created before `populate` and wipes secret fields on Drop (`signing.rs:675-693`). `rhop`, inverse and product temporaries have zeroizing owners (`scoped.rs:42-80`). |
| SLH-DSA-SHA2-256s (`vendor/slh-dsa-0.2.0/src/signing_key.rs:132-151`) | Length 96 is checked before splitting. Fixed N=32, WOTS length=67 and XMSS height=8 (`hashes/sha2.rs:437-448`). XMSS starts at (node=0,height=8), descends at most 8 levels and keeps node < 2^(8-height) (`xmss.rs:81-101`). WOTS conversion index <=66 fits u32 and `chain_in_place(0,15)` satisfies its `<16` assertion (`wots.rs:76-125`). SHA-256 width 32 is valid, and 22-byte compressed address plus 32-byte leaf input leaves padding inside the 64-byte block (`hashes/sha2.rs:49-67,292-304`). | The scoped `SigningKey` wipes `sk_seed` and `sk_prf` on Drop (`signing_key.rs:90-98`). The WOTS private-chain buffer is `Zeroizing` (`wots.rs:92-109`). |

Both paths include transitive SHAKE or SHA-2, digest and block-buffer code. Their source has checked state and slice invariants. The audit found no seeded-input route to a catchable panic inside expansion. It did **not** formally prove every instruction and indirect backend dispatch. Stack overflow and allocation failure terminate the process rather than crossing `catch_unwind`; those are separate host availability and capture concerns.

## Matching ELF inspection

`nm`, `objdump` symbols/disassembly and relocation records locate the exact production instantiations: ML-DSA `populate` at x86 `0xdb6f0`/`0xdc670` and ARM64 `0x7be04`/`0x7c7d8`; SLH `public_key_from_seeds` at x86 `0xb8a10` and ARM64 `0x6af38`. The disassembly contains cold cleanup and `_Unwind_Resume` paths in the ML-DSA and SLH scoped owners. In SLH the x86 public derivation calls wiping-key Drop at `0xb8f13` before `_Unwind_Resume`; ARM64 does so at `0x6b1f0` before `_Unwind_Resume` at `0x6b1f8`. The WOTS private-chain temporary has normal and cold zeroizing Drop before return/resume in both ELFs (x86 `0x9c97e`/`0x9ca5d`; ARM64 `0x60ec8`/`0x60f94`). The prior [candidate reconciliation](e1b-reconciliation-1ba44be.md) records linked caller and keygen owner cleanup; the [Keccak review](e1b-keccak-backends.md) covers its non-panicking permutation leaf.

Visible cold panic edges include bounds or encode assertions in ML-DSA and a length check in SLH seed loading. The source conditions above explain why the inspected edges are not taken for the fixed production parameters and correctly sized seeds. The disassembly also has indirect calls, notably SHAKE/Keccak dispatch; these prevent the current lightweight call-graph inventory from being an exhaustive machine-code reachability proof. A debugger-forced panic in the exact ELF would witness cleanup for an artificial edge, not show that the edge is reachable from seeded input.

The x86 inspection identified SHAKE bounds panic at `0x13347a`, SHAKE update assertion/panic at `0x133032`/`0x13304b`, ML-DSA encoding panic calls at `0x691f1` (65) and `0x68b81` (87), and SLH private-load panic at `0xb8545`. Their source conditions appear fixed and satisfied, but calls through SHAKE/Keccak and array/WOTS closures are not fully resolved in this machine-code inventory. `with_seed` cold wiping Drop followed by `_Unwind_Resume` was independently observed on x86 at `0xd144e`/`0xd1456` and ARM64 at `0x782bc`/`0x782c4` (65) and `0x7968c`/`0x79694` (87).

## Verification and gate matrix

| Check | Result | Limit |
| --- | --- | --- |
| `cargo fmt --all --check` | PASS on clean `14dd475` | Local formatting only. |
| `cargo clippy --locked --offline --all-targets -- -D warnings` | PASS on clean `14dd475` | Static lint only. |
| `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` | PASS on clean `14dd475` | 88 tests passed; separate guarded stack fixture ignored. |
| Native partial-entropy erasure, matching symbols, KATs | PASS, prior native CI | Error is before expansion. |
| Static owner cleanup in exact ELFs | PASS, scoped | Does not prove every possible inner fault or a natural trigger. |
| Dynamic caught panic *inside* unmodified expansion | BLOCKED | No reachable trigger demonstrated. |
| Exclusion of that dynamic requirement | BLOCKED after independent review | Source invariants and linked cleanup are scoped PASS; indirect calls and transitive machine paths remain unresolved. |

Engineering standards trace: FIPS 204 and 205 define the ML-DSA and SLH-DSA key-generation procedures; the selected NIST SP 800-53 Rev. 5 crosswalk is SC-12, SC-13 and SA-11. The Rust adaptation of the Power of Ten examines bounded loops, recursion, assertions and unwind behavior; it does not claim NASA approval. This report is an engineering assessment, not FIPS module validation or a formal 800-53 baseline.

**Finding E1B-ADV-KEYGEN · Medium evidence gap.** Observed: partial entropy and post-expansion callback faults are witnessed, but no catchable in-expansion panic was triggered in the exact release ELF. Impact: a literal dynamic inner-unwind erasure claim remains unsupported. Requirement: erasure claims must match the tested production path and artifact. Owner: provider/QA. Corrective action and acceptance: either obtain a real exact-ELF inner fault witness with a stated fault model, or independently accept a narrowly justified scope exclusion after completing transitive reachability and cleanup review. Re-review status: `keygen_exclusion_reviewer`, an independent read-only automated reviewer, gave scoped PASS for source invariants and static owner cleanup but BLOCKED the exclusion because indirect backend and closure calls are unresolved. The ML-DSA and SLH specialist source passes were also read-only automated reviews; no human sign-off was obtained. Overall release: **HOLD**.
