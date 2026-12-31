# Provider-wide E1b after PRF+ and rekey

**Release decision remains HOLD.** The next priority is independent erasure evidence across the private-leaf computation in SLH-DSA-SHA2-256s signing. Start with the handoff from `PRF_sk` to FORS leaf hashing and the WOTS+ chain.

## Scope and snapshot

This prioritization reconciles prior reviews and source at `64245ba8cbfb673ea365514f1c265928ffe6b90d`. The isolated CI checkout was clean. `git log`, `git status --short`, `rg` and `sed` identified the revision, prior dispositions and reachable source paths. No new build, linked-code review or independent disposition was performed.

| Gate | Status | Evidence |
|---|---|---|
| HMAC-SHA-384/512 PRF+ and concrete rekey callers | PASS within reviewed scope | Independent matching-symbol inspection and native ARM64 and AVX-512 x86-64 execution cover normal and applicable synchronous Rust unwind. [PRF+ and rekey review](e1b-prf-rekey-owners.md) |
| E1b-SIGNER-TRANSITIVE, SLH-DSA private-leaf computation | BLOCKED on evidence | Prior independent reviews cover seed ingestion, named signing workspace and private-buffer fixes, and the SHA-256 compression leaves. The remaining gap is the linked handoff of unpublished per-leaf values through the hash adapter and its callers, including compiler temporaries and volatile registers. This assessment identified an evidence gap. No new spill has been confirmed. [Key construction](e1b-pq-signing-construction.md) · [Signing workspaces](e1b-signing-workspaces.md) · [SHA-256 backends](e1b-sha256-backends.md) |
| Provider-wide E1b | BLOCKED | Remaining signing coverage, deployment-specific generic callers and asynchronous OS context evidence still need dispositions. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory) · [Rekey scope limits](e1b-prf-rekey-owners.md#verification) |

## Next review and acceptance

The provider owner should start at [`slh_dsa_sign`](../../src/crypto.rs#L670), follow the borrowed `SK.seed` into SHA-256-based `prf_sk_into`, and trace the result through [`fors_node`](../../vendor/slh-dsa-0.2.0/src/fors.rs#L152) and [`private_chain_into`](../../vendor/slh-dsa-0.2.0/src/wots.rs#L93). Inspect the original private-leaf buffers, hash buffering and finalization, and the first hash or chain step. FORS values selected for the signature are intentionally published. Track any abandoned copies separately from the authorized output.

Acceptance requires independent inspection of stack and register cleanup after normal return and applicable synchronous Rust unwind in the exact matching-symbol ARM64 and AVX-512 x86-64 Linux production ELFs. Identify which SHA-256 paths the deployment uses, carry forward the scoped compression evidence and trace the caller instructions around those leaves. Retain the SLH-DSA-SHA2-256s FIPS 205 ACVP full-signature comparison and the typed signing unwind fixture. Record the disposition under SC-12, SA-11 and SR-4. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
