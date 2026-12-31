# Next E1b gate after portable GHASH

**Release HOLD.** Planning basis a795e5b62ec458b12b85e3218d9428806d4a43b4, the corrected Linux candidate built with Rust 1.100.0 for ARM64 and x86-64. This note reconciles existing evidence. It records no new native test or independent verdict. [Portable GHASH review](e1b-portable-ghash-erasure.md)

| Gate | Status |
|---|---|
| E1b-GHASH-PORTABLE | Scoped PASS on the corrected candidate. Supersedes the linked fallback finding at 4965f66. |
| E1b-TRANSITIVE-COVERAGE | BLOCKED. Historical leaf and owner approvals still require mapping to reachable parent functions and exits in the current native artifacts. [Candidate inventory](e1b-candidate-reconciliation.md#reachable-paths-and-evidence) |

Prioritize the signing caller workspaces as the next concrete check. These paths reconstruct long-term credentials and handle secret-derived signing state. Current native evidence includes signature known answers, ML-DSA attempt and hint probes, and digest leaf checks. Prior approvals for the SampleInBall owner and SLH-DSA private-leaf handoffs were scoped to earlier artifacts. The candidate still needs linked evidence for the higher-level signing callers. This is an evidence gap, with no new spill established by this note.

The provider and CI owners should start at RustCrypto::sign_into, follow ML-DSA-65/87 through seed expansion and the attempt accept/reject boundaries, and follow SLH-DSA-SHA2-256s through seed reconstruction and the PRF_sk/FORS/WOTS+ callers. Compare linked code and unwind tables to prior approvals before adding tests. Where comparison cannot carry the evidence forward, verify original owners, compiler copies, spills and registers on return, rejection and applicable caught unwind. Require matching-symbol ARM64 and qualified AVX-512 CI, signature known answers and independent review. This applies SC-12, SA-11 and SR-4 engineering evidence to the remaining signing scope.
