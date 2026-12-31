# E1b portable GHASH/POLYVAL erasure

**Scoped PASS on 2026-12-31 UTC. Release HOLD.** Codex implemented the repair on the 4965f66 provider candidate in an isolated CI branch. The corrected snapshot is a795e5b62ec458b12b85e3218d9428806d4a43b4, tree b2b044a10282bfcf370f8b1ee640b74392d2e3fd. [Baseline finding](e1b-candidate-reconciliation.md#confirmed-finding-e1b-ghash-portable) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52875928423)

E1b-GHASH-PORTABLE was a high-severity finding in the reachable Linux CPU-dispatch fallback. The matching baseline ARM64 and x86-64 binaries retained derived hash-key material at sp+216 and rsp−0x30, respectively, after normal return. The crypto provider owner replaced the by-value expression on the Linux LP64 little-endian backends with a borrowed assembly leaf. The fallback and explicitly portable module both use it on those architectures.

The leaf implements RFC 8452 section 3 POLYVAL dot multiplication. It XORs the block into the accumulator, scans the least-significant coefficient first, and shifts the result right with branchless reduction on each of 128 iterations. It borrows the original key and block and writes only the accumulator. The leaf has no stack operands, calls, vector arithmetic or synchronous Rust unwind points. Secret-bearing general registers are cleared before return. There is a public fixed-count loop. No performance improvement is claimed.

Independent source review rejected the first draft's most-significant-first scan. The corrected scan was checked against independently reduced field products. Both Linux assembly variants assemble, and an auxiliary 512-input local ARM run compared the leaf result with a byte-wise reference recurrence. The Mach-O preview adapted symbol directives for local execution. Native ELF evidence is the acceptance basis.

The native debugger changes the POLYVAL CPU feature cache only in a synthetic fixture process. The linked consumer asserts hardware GHASH is disabled, then runs all 16 existing NIST CAVP AES-256-GCM cases while the debugger witnesses actual portable leaf entry and return. It checks ciphertext and full tag, authenticated decryption, and unchanged input on bad-tag rejection. At each leaf return the debugger checks unchanged stack pointer and a 256-byte stack window, zero working registers, and unchanged observed vector state. Exact linked instruction review also checks the fallback dispatch and the absence of stack scratch.

| Gate | Result |
|---|---|
| Formatting, locked Clippy and locked release tests | PASS on the corrected local snapshot. cargo fmt --all --check, cargo clippy --locked --offline --all-targets -- -D warnings, and RUSTFLAGS=-Dwarnings cargo test --locked --offline --release. 88 passed and one optional stack test was ignored. |
| Matching-symbol ARM64 and qualified AVX-512 execution | PASS. ARM64, x86-64 and qualified AVX-512 each passed all 16 CAVP rows and 288 observed leaf operations. |
| Independent E1b re-review | PASS for E1b-GHASH-PORTABLE. Read-only automated reviewer portable_ghash_fix_review independently matched all 35 manifest entries per package, the verifier, both ELF/debug pairs, leaf bytes and dispatch edges. |
| Provider-wide E1b | HOLD pending remaining rows in the candidate inventory. |

The selected engineering crosswalk covers SC-12 for secret-temporary erasure, SC-13 and SI-10 for known answers and rejection, SA-11 and SR-4 for independent checks and exact artifact identity. The Power of Ten scope covers fixed bounds, checked inputs, no stack allocation in the leaf, and the explicit assembly ABI. The repair does not address asynchronous interruption, uninspected callers, or other platforms.


| Target | Provider build ID / symbol CRC | Reference host build ID / symbol CRC |
|---|---|---|
| ARM64 | 1bded206d6e929d9015b3e2339ac6171 / d04fd918 | de44d467bf7363f67bca50a137f7e830 / 5de39b67 |
| x86-64 and AVX-512 | ed69aa6164c4b986f50652652dfa88bc / 5202c470 | e8b04c5530a3fca31605503a001cd528 / 023ef5e7 |

The reviewer traced the ARM64 fallback tail branch and x86-64 GOT target as well as the batched fallback wrappers. These edges pass pointers and public dispatch data without staging key-derived operands. The Xeon Platinum 8573C rerun used the same x86-64 package with AVX-512F and OS vector state enabled. It also passed 16 prior AVX-512 boundaries and the pinned transitive rekey probes (12 earlier faults and 216 inbound opens). Its execution log SHA-256 is 83a58252f9a7df2337746fb1ab0467217c8a69d0c41353c390bbcc214bd91937. Native CI used Rust 1.100.0 and the locked production profile. Branch-specific CI guards exist on the isolated branch. The manual run skipped push-only attestation.
