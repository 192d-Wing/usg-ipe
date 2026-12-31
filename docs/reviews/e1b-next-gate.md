# Next E1b gate after the Linux curve fixes

**Release decision: HOLD.** Start with an independent, read-only review of the ML-KEM arithmetic outside the previously approved private forward and inverse transforms.

## Snapshot and gate status

This prioritization uses the clean native build revision `701114b2e54452d7c2a3071d60239a05c15b46f2`, its matching-symbol ARM64 and AVX-512 x86-64 Linux ELFs, and the existing independent reviews. The working directory includes accumulated changes from earlier work. No source changes, tests, or new independent machine-code review were performed for this planning record.

| Gate | Result | Evidence |
|---|---|---|
| Linux P-384 and X25519 erasure | PASS within scope | Independent reviewer confirmed normal return and applicable synchronous Rust unwind cleanup. [Curve review](e1b-linux-curve-workspaces.md) |
| ML-KEM private forward and inverse transforms | Prior scoped PASS | Independent reviewer verified the private transform leaves and their original owners in the earlier approved native artifacts. [Transform review](e1b-curve-and-transform-erasure.md#findings-and-acceptance-criteria) |
| Remaining ML-KEM arithmetic | BLOCKED | The final native workspace lacks independent destruction evidence for the prepared-polynomial storage, the pointwise multiply-accumulate and matrix operations, and their caller-side transfers. These are review targets. The current evidence does not establish a surviving spill in those paths. |
| Provider-wide E1b and release | BLOCKED | Reconcile the remaining reachable crypto paths and supported backend configurations with the scoped evidence. Keep statistical timing as a separate evidence item. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory) |

## Next review

The crypto provider owner should route E1b-MLKEM-ARITHMETIC to a separate read-only reviewer. Inspect `prepare`, `multiply_accumulate`, `matrix_multiply`, and `matrix_transpose_multiply` from the ML-KEM-768 and ML-KEM-1024 key-generation, encapsulation, and decapsulation entry points. Follow original owners, compiler-generated return slots, stack spills, and registers on both linked normal and applicable synchronous Rust unwind paths. Classify retained secret-derived state as a high-severity finding if observed. Record missing evidence separately.

Acceptance is exact artifact identity and independent sign-off for the reached paths on both deployments. If a confirmed issue is remediated, rebuild with matching symbols and rerun locked formatting, Clippy, release tests, and native ML-KEM known answers for both parameter sets, including decapsulation rejection. Carry forward the existing no-allocation and stack-budget tests. Then reconcile the complete E1b matrix before assessing the remaining interoperability, host and provenance release gates. The work addresses SC-12 destruction, SC-13 approved primitive behavior, SA-11 testing, and SR-4 artifact identity.
