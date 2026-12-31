# Provider-wide E1b after ML-KEM arithmetic

**Release decision: HOLD.** E1b-TRANSITIVE-COVERAGE is blocked on an independent, artifact-matched inventory of remaining secret-bearing provider paths. Start with ML-KEM's SHA3-512 `G` callers and the digest-to-output handoff.

## Scope and snapshot

This is a read-only reconciliation of source and prior reports for native revision `91be4562d4461a839f8f06d27d6293d5feb4ceaa` and its ARM64 and AVX-512 x86-64 Linux production ELFs. It uses the independent sign-offs already recorded for those artifacts and for earlier scoped revisions. The working tree contains prior edits. No new build, disassembly audit, or independent approval was performed for this prioritization.

| Gate | Status | Basis |
|---|---|---|
| ML-KEM arithmetic and implicit-rejection candidate | PASS within scope | Exact final ELF evidence for original arithmetic owners, row and candidate assembly, and applicable normal and unwind cleanup. [Arithmetic review](e1b-ml-kem-arithmetic.md) |
| Secret digest handoffs | BLOCKED | `G` in `vendor/ml-kem-0.3.8/src/crypto.rs` finalizes into a guarded 64-byte buffer and copies its two halves into output borrows. The arithmetic approval excludes hashing. Prior Keccak and SHAKE evidence covers specific leaves and owners. The final linked SHA3-512 finalization, split copies and caller cleanup still require review at this boundary. No new spill is asserted. |
| Provider-wide E1b | BLOCKED | A reachability and evidence matrix must identify each deployment backend, purpose, secret owner and applicable normal and unwind exit, and link the independent evidence to the current artifact. [Prior inventory](e1b-provider-erasure-followup.md#open-findings) |

The crypto provider owner should route the `G` boundary to an independent read-only reviewer. Trace key generation's `d` to `sigma`, encapsulation's sampled message to the shared key and encryption randomness, and decapsulation's recovered message to its candidate key and randomness. Inspect finalization, copying, registers, stack and cleanup on both exact native builds. Record an erasure finding only if linked evidence shows a residue. Carry forward the existing `J`, PRF, SHAKE and Keccak evidence for the scopes actually verified. Include expanded private-key serialization only if the release profile reaches it.

Acceptance is an artifact-matched reviewer disposition for the named handoffs, with existing NIST ACVP vectors retained if remediation changes the build. Then reconcile the remaining AEAD, HMAC and signing paths in the provider matrix. Statistical timing stays a separate evidence item. This is destruction and independent verification evidence for SC-12, SA-11, and SR-4. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
