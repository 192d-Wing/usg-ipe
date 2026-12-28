# Remediation and independent re-review

**Release decision · HOLD · 2026-12-28 UTC**

The high-severity rekey sequencing defect is closed for the synchronous host contract. Strict no-allocation operation, independent interoperability, provider assurance, deployment controls and hosted build evidence remain open. This record supersedes the findings status in the [initial assessment](secure-engineering-v3.md). The original remains a record of the baseline.

## Snapshot and checks

The local directory has no Git metadata. Rust 1.100.0 on aarch64-apple-darwin was used. The source, tests and vectors changed from fingerprint `3a6ea4a6902a074b14604e72e354ae818d7f7323e74358cffd57250023ae7793` to `6c478cab72fbec5efe30bbc951327bd9169cff87f01819901b738d49e69b4704` using the original command. The [expanded checksum manifest](evidence/SHA256SUMS) also covers the workflow, SBOM, generator and host instructions. It is unsigned. The local release library SHA-256 was `ddc0de3090c14bd889d647bcf23172267762968ce87d076bc1dc0fd8292833d0`.

The implementing Codex agent changed the Rust library and tests. Three separate read-only Codex agents checked the protocol, controls and QA. The protocol reviewer returned two additional findings after the first pass and verified the fixes on f61d7483e9cc. The controls and QA reviewers checked the monotonic activation expiry test on c3d96b29b062, then rechecked the final fragment buffer change on 6c478cab72fb. Independent QA reproduced 38 passing tests. No human, external peer or deployment was assessed.

Run from the project root with cached dependencies for the offline checks.

```sh
shasum -a 256 -c docs/reviews/evidence/SHA256SUMS
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --release --lib
cargo test --offline --locked --release
cargo deny check advisories
```

Formatting, Clippy and release build passed. The release tests comprised four unit, five codec and schedule, eleven primitive and eighteen tunnel tests. Cargo-deny 0.20.2 reported advisories OK with default policy and RustSec snapshot `a2b2d223778c83426a56eee2f20ae3eb3127c50e`. The normal dependency tree excludes the test-only ML-KEM hazmat feature.

## Host boundary and findings

The host owns admission, time, SPI routing and the result of each plane operation. The [host contract](../../README.md#host-transaction-contract) now requires synchronous, ordered acknowledgement of both staging and activation. Host operations must be bounded. While waiting for either result the peer suppresses packet and retransmission processing. The host must return failure on timeout or tear down and clean up. A caller that ignores the new events cannot complete a tunnel.

| ID and original severity | Evidence and impact | Correction, owner and acceptance |
| --- | --- | --- |
| R1 high and R1b medium | Premature Child retirement could interrupt traffic. The former test bypassed the actions. Activation could fail after installation. [FSM](../../src/ike_fsm.rs#L1493), [plane](../../src/esp_dataplane.rs#L220) | **Closed for this profile.** IKE and host owners stage inbound traffic, acknowledge both operations, and retain the old path through protected retirement. Protocol and QA reviewers verified real ordered actions, traffic during each switch, failed installs on either peer, rollback, retry and cached old IKE Delete replies. The [expiry test](../../tests/tunnel.rs#L668) advances monotonic time through a one-second staged lifetime. |
| P1 medium | Invalid KEM input could leave pending state. [Role checks](../../src/wire.rs#L442), [protected handling](../../src/ike_fsm.rs#L638) | **Closed for tested failure paths.** PQC implementer checks key and ciphertext sizes before consuming private state. The protocol reviewer confirmed failed INIT and INTERMEDIATE terminate without installation and invalid rekey ciphertext causes a protected Delete with sanitized indication. |
| R2 and R2b medium | Expired follow-up state previously produced no useful reply. Unlimited retries could persist. [Dispatch](../../src/ike_fsm.rs#L1212) | **Closed.** IKE owner sends authenticated notification 47 and cancels the series. The protocol reviewer verified a fresh retry, reset on success and a protected Delete after three consecutive misses. Two retries are the local policy. |
| S1 medium | A busy initiator lost a one-shot lifetime event. [Queue](../../src/ike_fsm.rs#L486) | **Closed for the initiator-driven profile.** The controls reviewer verified SPI coalescing, a single rekey on returning to Ready and hard-expiry cancellation. Host must poll and dispatch lifetime events. |
| T1 medium | [Retry sampling](../../src/crypto.rs#L280), [assembly](../../src/ike_fsm.rs#L286) and handler size affected predictability. | **Partial.** Rust owner bounded P-384 sampling at eight attempts, split handlers and preallocated fragment slots, storage and output scratch. The controls reviewer verified reuse and all 157 screened functions at or below 60 physical lines. Strict Rule 3 still fails. Crypto plaintext, outbound packets, parsed views and actions allocate. Closing it requires fixed-capacity caller-owned buffers across the provider, FSM and data plane, plus a measured allocation-free run. No deviation was approved. |

Rekey behavior was checked against [RFC 7296 §2.8](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8), late exchanges against [RFC 9370 §2.2.4](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4), and KEM error transitions against [draft 09 §2.2](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09#section-2.2). These are targeted regression checks. Simultaneous rekeys, general negotiation, full certificate processing and complete RFC coverage remain outside the verified profile.

## Gate matrix and evidence owners

| Gate | Result | Evidence and next decision |
| --- | --- | --- |
| Build and local QA | PASS | Both local and independent release runs passed. The [host harness](../../tests/tunnel.rs#L259) now applies actual install, activation and deletion actions. |
| PQC failure handling | PASS | P1 and negative tests. The software uses draft wire identifiers and the configured pinned profile. |
| Cryptographic engineering E1 | BLOCKED | New [ACVP tests](../../tests/kat.rs#L148) compare independent bytes for decapsulation, deterministic signing and SLH-DSA. Drop marker checks cover application secrets and key types. Crypto owner still needs platform-specific side-channel and destruction evidence, including temporary copies. |
| RFC and interoperability E2 | BLOCKED | Targeted R1 and R2 checks passed. QA owner needs independent peer traces and full requirements coverage. |
| Security and defensive regression | PASS within local scope | Duplicate and expired fragments, maximum fragment count, assembly byte limit, authenticated tamper rejection, replay, credential errors, failed host transactions and expiry transitions tested. No live target or offensive activity. |
| NIST Rev. 5 E4 | BLOCKED | Selected-control evidence below. System owner must approve baseline and supply inherited evidence. |
| Power of Ten | FAIL | T1. Rules 2 and 4 improved. Rules 1, 5–9 still require broader call graph, invariant, scope, error, macro and dependency evidence. Rule 10 needs recurring enforcement. |
| DevSecOps E3 | BLOCKED | [Workflow](../../.github/workflows/assurance.yml) has commit pins, read-only checks and isolated default-branch attestation. YAML and pins checked locally. [CycloneDX inventory](evidence/cargo.cdx.json) regenerated byte-for-byte and validated against schema 1.6. It lists 82 registry packages plus the root, including test and target dependencies. Release engineering must enable required checks, verify a hosted run and validate artifact attestations. No upload, signed build or CI run was performed here. |

### Vector provenance

Selected [NIST ACVP internalProjection cases](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) preserve test IDs. These public keys and private test fixtures must never be deployed. Only tests import expanded ML-KEM and ML-DSA keys.

| Fixture | Source and cases | Assertions |
| --- | --- | --- |
| decap.json | ML-KEM-encapDecap-FIPS203, 86, 87, 96, 97 | Both parameter sets, expected shared bytes on valid and implicit-rejection cases |
| sigGen.json | ML-DSA-sigGen-FIPS204, 45 and 66 | Pure deterministic signatures with empty context, both parameter sets |
| slh.json | SLH-DSA-keyGen-FIPS205 81, sigGen 196, sigVer 316 | SHA2-256s private and public key bytes, expected signature, positive and negative verification |

### Selected NIST control evidence

The [baseline crosswalk](secure-engineering-v3.md#selected-nist-sp-800-53-rev-5-evidence) still applies. Assessment used examination and testing only. The following changes update the evidence for the [Rev. 5 catalog](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) and [assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final).

- **AC-3, AC-4, IA-3, SC-8, SC-12, SC-13** have staged policy activation, pinned authentication, fail-closed rollback and additional expected-answer evidence. Host identity provisioning, revocation, approved cryptographic policy and provider assurance remain unverified.
- **AU-2, AU-3, AU-12** now have payload-free event categories for KEM, authentication, missing state, lifetime, install, activation and rotation outcomes. Host owners must supply event selection, UTC timestamps, correlation, attribution, protected retention and sample records.
- **SI-10 and SA-11** have additional role, resource and lifecycle tests. Independent interoperability and target coverage are missing.
- **CM-2, RA-5 and SR-4** have checksums, dated advisory results, a complete resolution inventory and proposed CI enforcement. The organization must provide a controlled baseline, ongoing monitoring and verified provenance.

Reopen affected gates on a new snapshot. No architecture sign-off is issued while the release hold remains.
