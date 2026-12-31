# Next provider-wide E1b gate

**Release HOLD.** The fragmented inbound follow-up gate passed independently at 4965f661c96b3f98141f93a3ea395b8d15f56089 on native ARM64 and qualified AVX-512 Linux. This planning record uses that snapshot and the historical provider inventory. The workspace HEAD is 7fb3bf1 with accumulated changes. No new build or review verdict is attached to this planning record. [Follow-up audit](e1b-fragmented-followup-open.md)

| Gate | Status |
|---|---|
| Fragmented inbound IKE_FOLLOWUP_KE | Scoped PASS for the first and final fragments in the tested requests and replies |
| E1b-TRANSITIVE-COVERAGE | BLOCKED pending reconciliation on one candidate |
| Release | HOLD |

Use 4965f66 as the evidence baseline. Select one production candidate, record its source tree, locked inputs, build flags and reachable CPU backends, and package its ARM64 and x86-64 ELFs with matching symbols. The provider and CI owners should map each reachable secret-working path to the existing independent evidence and record whether it applies to the candidate. Record operation, backend, secret owner or compiler temporary, exit path, artifact identity, evidence and reviewer for each row.

| Start with | Evidence to reconcile |
|---|---|
| PRF and key schedules | Both HMAC widths, primitive internals, IKE and Child callers, and rekey rollback |
| AEAD | Both ciphers, hardware and software AES where reachable, IKE and ESP, seal/open and tag rejection |
| Key exchange | P-384, X25519 and both ML-KEM parameter sets, including intermediate arithmetic and handoffs |
| Signing and lifecycle | Both ML-DSA sets, SLH-DSA, key construction and retirement, and host and runtime boundaries |

Read older findings alongside later remediations before carrying any verdict forward. Identify candidate paths that still lack ordinary return, applicable rejection or synchronous unwind evidence. Review asynchronous OS context controls separately against the agreed CI reference scope. The sampled debugger checks establish bounded evidence for their named locations. Resolve or justify uncovered rows and obtain independent review of the candidate inventory and its evidence. This is an evidence gap under the existing SC-12, SA-11 and SR-4 crosswalk. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory)
