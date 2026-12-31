# Provider-wide E1b after the SLH-DSA private leaf review

**Release decision remains HOLD.** The next blocker is linked erasure evidence for the ML-DSA-65 and ML-DSA-87 signing rejection loop. Start with the response arithmetic and the norm checks that can discard a signing attempt. [Signing construction review](e1b-pq-signing-construction.md) · [Hint re-review](e1b-ml-dsa-hint-registers.md)

## Snapshot and verification

Assessment date 2026-12-29 UTC. The isolated production checkout was clean at `8840b17ff7fdec007732398d304d2a921da8548c` (tree `e69f5a3459b01a8b07851f790185f19d22f09271`). The local workspace carries existing changes and review records. Codex reconciled current source and previous review evidence using Git and source searches. No production changes or new native erasure tests were performed during prioritization.

Independent read-only automated reviewer `e1b_priority_review` confirmed the priority from the construction and signing-workspace reports and the production source. Independent approval of the rejection-loop implementation remains blocked on the linked evidence.

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite passed 60 tests and skipped the separate guarded-stack fixture. `acvp_sign` compares complete deterministic ML-DSA-65 and ML-DSA-87 signatures using expanded test keys. The production signer accepts seeds. The existing native evidence for this snapshot used Rust 1.100.0 and matching-symbol Linux ELFs. [ACVP assertions](../../tests/kat.rs#L631) · [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52436000352)

| Gate | Status | Evidence |
|---|---|---|
| SLH-DSA-SHA2-256s `PRF_sk` to FORS and WOTS+ | PASS within scope | Independent native review traced normal return and applicable Rust unwind erasure on ARM64 and AVX-512 x86-64. [Review](e1b-slh-private-leaf-erasure.md) |
| E1b-SIGNER-TRANSITIVE, ML-DSA-65/87 rejection loop | BLOCKED on evidence | Previous passes cover key construction, named workspace owners and hint cleanup. Stack and register erasure across the linked arithmetic and rejection paths still needs independent evidence. No new spill was established in this assessment. |
| Provider-wide E1b | BLOCKED | Remaining signer coverage, deployment-specific generic callers and asynchronous OS context evidence still need dispositions. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory) · [Rekey scope limits](e1b-prf-rekey-owners.md#verification) |

## Acceptance evidence

The provider owner should trace `ml_dsa_sign` into `Attempt::response`, including the products with `s1_hat` and `s2_hat`, the pointwise multiply and inverse NTT, and the `z` and `r0` norm reductions. Follow the original workspace, compiler temporaries and registers through the early rejections, normal return and applicable Rust unwind. Extend the trace to mask expansion and commitment arithmetic to close the rejection-loop scope. [Provider entry point](../../src/crypto.rs#L652) · [Attempt and rejection branches](../../vendor/ml-dsa-0.1.3/src/signing/attempt.rs#L90) · [Response and products](../../vendor/ml-dsa-0.1.3/src/signing/attempt.rs#L151)

Acceptance requires an independent linked-code and unwind-table review of both parameter sets on matching-symbol native ARM64 and AVX-512 Linux builds. Retain the full FIPS 204 signature comparisons and add coverage that demonstrably reaches rejection cleanup. The selected control evidence maps erasure to SC-12, known answers to SC-13, independent verification to SA-11 and artifact identity to SR-4. The Power of Ten checks for this boundary cover bounded attempts, narrow secret lifetimes and warnings-denied builds. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
