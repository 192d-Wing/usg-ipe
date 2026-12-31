# Provider-wide E1b after ML-KEM SHA3-512 G

**Release decision remains HOLD.** E1b-TRANSITIVE-COVERAGE still requires independent erasure evidence for the secret-bearing paths reachable in the deployment builds. The next review should cover hardware-dispatched AES-256-GCM and GHASH if the deployment profile enables them.

## Evidence and scope

This prioritization reconciles the recorded independent evidence for candidate `e38012fc72e2329fca2f0d763dd0e2ea3de57fd7` with the earlier AEAD reviews and the native workflow configuration. Local checks used `git status --short` and targeted `rg` and `sed` reads. The working tree contains prior changes. This assessment ran no new builds or native tests and carries forward the independent verdicts only within their recorded scope.

| Gate | Status | Evidence |
|---|---|---|
| ML-KEM SHA3-512 G | PASS within reviewed scope | Independent automated reviewers matched the ELF and debug symbols for ARM64 and x86-64 Linux and checked normal return and applicable Rust unwind. The native run forced software AES. [G finalization review](e1b-ml-kem-g-finalization.md) |
| E1b-TRANSITIVE-COVERAGE, hardware AES-GCM packet processing | BLOCKED on evidence if reachable | Earlier independent reviews covered selected hardware constructors and scoped software AES and CTR paths. Evidence is still needed across the full hardware packet path on the exact release ELFs. This is an evidence gap with no new spill confirmed. [Constructor review](e1b-aead-constructors.md) · [CTR review](e1b-ctr-register-erasure.md) · [Native workflow](../../.github/workflows/assurance.yml) |
| Provider-wide E1b | BLOCKED | The release decision needs an inventory that maps each reachable secret-bearing path and backend to independent evidence, including the remaining AEAD, HMAC and signing coverage. [Provider follow-up](e1b-provider-erasure-followup.md#open-findings) |

## Acceptance for the next review

The provider and CI owners should record the deployment build profile and backend selection. If hardware AES-GCM is reachable, build the profile for native ARM64 and AVX-512 x86-64 Linux and pair each ELF with verified split symbols. Confirm which AES and GHASH backends execute on each runner. Use the existing AES-GCM CAVP vectors for functional verification and exercise sealing, successful opening and rejected tags against the packaged code.

An independent reviewer should trace expanded AES keys, keyed GHASH state, tag masks and CTR keystream through the caller and backend, including stack spills and live registers. Record cleanup on normal return, authentication failure and applicable synchronous Rust unwind. If the approved deployment profile excludes hardware paths, record the exclusion with linked build and dispatch evidence and continue with the reachable AEAD paths. These checks support SC-12, SA-11 and SR-4. Statistical timing and asynchronous OS context erasure remain separate evidence items. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
