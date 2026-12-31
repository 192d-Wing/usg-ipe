# Next E1b gate after responder fragment authentication

**Release HOLD.** This prioritization uses the independent native evidence for revision 960f64088d36a9ab2cdcf3869d3c00831c1be431. It is a review of existing evidence. No new build, native execution or independent verdict was obtained for this note. [Responder review](e1b-responder-fragment-open.md)

| Gate | Status | Evidence |
|---|---|---|
| Initiator unfragmented CREATE_CHILD_SA responses | Scoped PASS | [Initiator review](e1b-inbound-rekey-aead-open.md) |
| Responder CREATE_CHILD_SA requests, including first and final fragments | Scoped PASS | [Responder review](e1b-responder-fragment-open.md) |
| Provider-wide E1b-TRANSITIVE-COVERAGE | BLOCKED | Scoped reviews need reconciliation against reachable production code and backend configurations in one release candidate. [Provider inventory](e1b-provider-erasure-followup.md#open-findings) |

The provider and CI owners should reconcile the inventory against one matching-symbol ARM64 and AVX-512 candidate. For each reachable secret-bearing operation, identify the role, backend, exit, owner, exact artifact and independent evidence. Carry earlier results forward where the reviewed compiled path and runtime assumptions still apply. Mark missing coverage explicitly. The acceptance gate is an independent review of the coverage and artifact traceability.

The immediate inbound checks to reconcile are fragmented initiator CREATE_CHILD_SA responses and inbound IKE_FOLLOWUP_KE. The two inbound AEAD reports do not include those combinations in their tag and erasure matrices. Check existing evidence before extending fixtures. Where evidence is missing, exercise both AEADs and both rekey types with valid tags, bad tags and caught unwind, including first and final fragments for the fragmented path. Verify authenticated retry, no premature actions and continued old-SA ESP. Treat this as an evidence gap until a specific defect is observed. The work supports the existing SC-12, SA-11 and SR-4 engineering crosswalk.
