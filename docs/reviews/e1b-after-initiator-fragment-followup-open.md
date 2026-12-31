# Next E1b gate after initiator fragments and follow-up opens

**Release HOLD.** This prioritization uses the independent evidence at b04a2eab1d5a3718b596ee84093a0bcce19c11e1 from matching-symbol ARM64 and AVX-512 Linux. The workspace is a development checkout at 7fb3bf1 with accumulated updates. This planning note reviews existing evidence without a new build or independent verdict. [Latest audit](e1b-initiator-fragment-followup-open.md)

| Gate | Status |
|---|---|
| First and final fragmented CREATE_CHILD_SA replies and first and final unfragmented IKE_FOLLOWUP_KE in both directions | Scoped PASS |
| Inbound SKF carrying IKE_FOLLOWUP_KE | BLOCKED for native erasure evidence in this matrix |
| Provider-wide E1b-TRANSITIVE-COVERAGE | BLOCKED pending reconciliation of reachable operations, backends and exits against one release candidate. [Provider inventory](e1b-provider-erasure-followup.md#open-findings) |

The immediate missing combination is authenticated fragment reassembly at the follow-up rekey transition. The IKE and CI owners should drive fragmented ML-KEM follow-up requests and replies through both rekeys with both AEADs. Observe first and final fragments with valid tags, bad tags and caught provider unwinds. Require no premature actions, authentic retry with valid reassembly and continued old-SA ESP. Check sampled owners, stack and saved registers through the pinned unwinder on matching-symbol ARM64 and AVX-512 builds, then obtain separate review. This is a missing-evidence item under the existing SC-12, SA-11 and SR-4 crosswalk. The prior review did not establish a defect there.
