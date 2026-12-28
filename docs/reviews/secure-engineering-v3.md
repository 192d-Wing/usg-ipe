# IKEv2 and ESP release assessment

**HOLD · 2026-12-28 UTC · Rust 1.100.0 · aarch64-apple-darwin**

The peers can exchange traffic locally. The host can lose its working Child SA if a replacement fails to install. Resolve R1 first. No release, certification, safety accreditation or independent human approval is recorded.

## Scope and evidence

Three separate Codex agents reviewed the implementation read-only. The protocol agent covered PQC, crypto and RFCs. The controls agent examined security, NIST, Power of Ten and defensive tests. The QA agent independently ran the installed v3 workflow for testing and DevSecOps. The original implementation agent coordinated and checked their evidence. Approval stopped at the high finding. Later evidence is diagnostic only. This review changed no Rust files.

The input was a local directory without Git metadata. The fingerprint covers the manifest, lockfile, Rust files and JSON fixtures. Run from the project root using the recorded file ordering.

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/vectors/*.json | shasum -a 256
# 3a6ea4a6902a074b14604e72e354ae818d7f7323e74358cffd57250023ae7793
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --release
```

Formatting and Clippy passed. Both runs passed 22 tests comprising 1 replay unit test, 4 codec and schedule tests, 7 primitive tests and 10 tunnel and transport tests. No coverage percentage, other target, independent peer or production environment was measured.

### Architecture and authority

Untrusted frames pass through transport and wire parsing into Peer. The host supplies source addresses, peer selection, admission counts and time. Config pins identities, public keys, algorithms and selectors. Peer owns the IKE keys, delegates primitives to Provider and emits ordered actions. Plane owns installed directional ESP keys. The host must apply actions and return expiry events. The host cannot currently acknowledge installation to Peer. See the [architecture and profile](../../README.md).

| Gate | Result | Decisive evidence |
| --- | --- | --- |
| Build | PASS | Local checks above |
| PQC | FAIL | P1. Standalone ML-KEM and hybrid suites have loopback coverage. Mandatory PPK mismatch is rejected. |
| Cryptographic engineering | BLOCKED | E1. Provider destruction and independent expected outputs remain incomplete. |
| RFC conformance | FAIL | R1 and R2. See the selected requirements below. |
| Security | FAIL | S1. A one-shot expiry can be discarded. |
| NIST Rev. 5 | BLOCKED | Selected library evidence only. System boundary, baseline and inherited evidence incomplete. |
| Power of Ten | FAIL | T1. Rules 2, 3 and 4 have observed deviations. |
| Defensive adversarial assessment | BLOCKED | Negative tests cover replay, tampering and credentials. E2 lists unverified host and resource transitions. |
| Independent QA | FAIL | R1. The harness substitutes host actions. |
| DevSecOps | BLOCKED | E3. Local dependency checks alone cannot support a release. |

## Findings routed for remediation

All findings are open and awaiting independent re-review. Owners below are proposed roles. No tickets were sent externally.

### R1 · High · Rekey sequencing · IKE and host integration

[Peer::follow and complete](../../src/ike_fsm.rs#L1102) enqueue the responder's final packet before installation. Lines 1158–1163 remove the old Child before installing its replacement. Lines 1145–1153 overwrite the old IKE session without an authenticated final Delete. The [test driver](../../tests/tunnel.rs#L54) collects Child installs and [manually removes old SAs](../../tests/tunnel.rs#L227). The test cannot show that applying the actual actions preserves service. An installation failure could interrupt traffic.

Follow [RFC 7296 §2.8](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8). Stage the replacement, confirm installation and switch traffic before retiring the old SA. Retain the old IKE context through its final Delete exchange, then erase retired keys. Acceptance requires real ordered actions with interleaved ESP, failed installation recovery, authenticated old-SA deletion, duplicate handling and evidence of key retirement. Protocol and QA reviewers must both reproduce it.

### P1 · Medium · KEM failure handling · PQC implementer

[KE framing](../../src/wire.rs#L286) accepts both ML-KEM-768 sizes without role context. [Exchange](../../src/ike_fsm.rs#L941) propagates provider errors after taking private state. The provider rejects invalid lengths, but the caller lacks the complete exchange-specific failure transition. Apply [ML-KEM draft 09 §2.2](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09#section-2.2). Check role-specific types before consuming state. Test a sanitized failure indication, cleanup, no subsequent AUTH or install, and the required protected Delete for an invalid rekey ciphertext.

### R2 · Medium · Expired follow-up · IKE implementer

[Timeout handling](../../src/ike_fsm.rs#L400) drops pending state and returns to Ready. [Dispatch](../../src/ike_fsm.rs#L1007) has no late FOLLOWUP_KE response in that state. The other peer can continue waiting. Implement [RFC 9370 §2.2.4](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4) notification 47. Test an authenticated late request, cancellation of the failed series and a fresh exchange on the preserved parent.

### S1 · Medium · Soft lifetime event loss · ESP and IKE implementers

[Plane::poll](../../src/esp_dataplane.rs#L270) marks a soft event delivered once. [Peer::handle](../../src/ike_fsm.rs#L379) ignores it when busy. The SA can reach its hard limit without another rekey signal. Coalesce pending requests by SPI and drain on Ready. Test soft expiry during Ping, exactly one later rekey, and cancellation on hard expiry or deletion.

### T1 · Medium · Predictable resource use · Rust implementer

The strict safety profile is unmet. The P-384 retry loop has no fixed attempt count, fragment processing allocates at runtime, and several handlers exceed the agreed screening threshold. Bound retries with an explicit failure result. Establish fixed storage or obtain a documented profile deviation for heap use. Split oversized handlers along state transitions. Verify maximum resource use, retry exhaustion and equivalent transition tests before re-review.

## Required evidence

| ID | Owner | Evidence needed before sign-off |
| --- | --- | --- |
| E1 | Crypto and QA | [KATs](../../tests/kat.rs#L28) compare key generation, encapsulation, verification and truncated HMAC outputs. Decapsulation and signature generation also need independent expected values per supported parameter set. Document provider zeroization, comparison behavior and secret ownership on failure. No module validation claim. |
| E2 | QA and host | Add duplicate and incomplete fragment timeout, resource ceiling, failed install and independent interoperability evidence. Preserve [tamper and reorder](../../tests/tunnel.rs#L65), [replay](../../tests/tunnel.rs#L195), [credential](../../tests/tunnel.rs#L273) and [timer](../../tests/tunnel.rs#L119) checks. Only local defensive evidence was assessed. |
| E3 | Release engineering | [Cargo.lock](../../Cargo.lock) has 82 registry checksums. ML-KEM hazmat is a test feature. Supply reviewed CI with minimal permissions, dated dependency advisory results, protected build inputs and verifiable release provenance. No CI configuration, advisory result or artifact attestation was present. |
| E4 | System owner | Supply the tailored control baseline, deployment boundary, host event policy and redacted audit records. Repeat the assessment with control owners and evidence from the target environment. |

## Selected standards traceability

| Requirement | Evidence | Limit |
| --- | --- | --- |
| [RFC 9242 §3](https://www.rfc-editor.org/rfc/rfc9242.html#section-3) and [RFC 9370 §2.2.2](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.2) | [Schedule](../../src/schedule.rs), [transcript expectations](../../tests/codec.rs) | Local expected values and shared implementation |
| [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383), [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329) and [RFC 7296 §2.23](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23) | [Transport](../../src/transport.rs), tests encapsulation, nat and fragmented_tunnel | Host controls sockets and TCP fallback. SHA-1 confined to approved NAT fingerprint. |
| [RFC 8784](https://www.rfc-editor.org/rfc/rfc8784) and [PQC authentication draft 12](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-pqc-auth-12) | [Pinned verification](../../src/ike_fsm.rs#L781), optional and mandatory PPK tests | No certificate-chain validation |
| [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303) and [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750) | [ESP](../../src/esp_dataplane.rs), rollover and tunnel tests | Tunnel profile only. R1 and S1 remain open. |
| AEAD known answers | [CAVP GCM and RFC 8439 cases](../../tests/kat.rs#L105) | User-approved substitutes apply only to these AEAD cases. |

This sample does not cover every normative obligation. Missing requirements traceability remains a release limitation.

## Selected NIST SP 800-53 Rev. 5 evidence

The [catalog](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) and [assessment procedures](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) guide this crosswalk. Methods were examination and local testing. No interviews, selected system baseline, tailoring, enhancements, organization-defined parameters or formal assessment were supplied. All system-level determinations remain blocked.

| Control | Local evidence | Gap and owner |
| --- | --- | --- |
| AC-3, AC-4 | ESP selectors and policy_specificity_and_bytes | Host must demonstrate authorization and policy enforcement across interfaces. |
| AU-2, AU-3, AU-12 | Unit error type and [action interface](../../src/ike_fsm.rs#L175) | Host needs a sanitized event contract, selected events and sample records. |
| CM-2 | Local source fingerprint and lockfile | Configuration manager must approve a versioned baseline. |
| IA-3 | Pinned peer ID and signature checks | Identity owner must demonstrate provisioning, rotation and revocation. |
| RA-5 | No dated scan supplied | Release engineering must document monitoring and disposition. |
| SC-8, SC-13 | AEAD tests, ESP replay checks and configured algorithms | System owner must define protection requirements and provide applicable validation evidence. |
| SC-12 | [Secret wrapper](../../src/crypto.rs#L10) and schedule | Crypto owner must close R1 and E1 and document key lifecycle. |
| SI-10 | [Length and body tests](../../tests/codec.rs) | Protocol owner must close P1 and document validation at host boundaries. |
| SA-11 | 22 passing tests | QA must close R1 and E2 and establish repeatable coverage. |
| SR-4 | Registry checksums | Supply-chain owner must establish signed source-to-artifact provenance. |

## Power of Ten Rust adaptation

This is a local interpretation of [Holzmann's rules](https://doi.org/10.1109/MC.2006.212). It confers no NASA endorsement. Assessment covers application code in src, with test-only assertions excluded.

| Rule | Result | Evidence or required check |
| --- | --- | --- |
| 1 Control flow | BLOCKED | Review indirect calls and the HMAC key-length assumption at crypto.rs:97. No complete call graph was established. |
| 2 Bounded loops | FAIL | crypto.rs:148 retries P-384 generation without a fixed bound. |
| 3 Allocation | FAIL | ike_fsm.rs:914–937 allocates during reassembly. A size limit still permits runtime allocation. |
| 4 Function size | FAIL | Peer::handle spans lines 375–457 including whitespace, above the 60-line screen. |
| 5 Invariants | BLOCKED | No verified average of two meaningful invariants per function. Count recoverable guards separately. |
| 6 Scope | BLOCKED | Review public key-bearing fields, visibility and lifetime across exported types. |
| 7 Inputs and returns | BLOCKED | Result propagation exists. P1 and S1 need explicit handling and boundary checks. |
| 8 Macros | BLOCKED | crypto.rs contains local dispatch macros. Expansion across supported configurations remains unreviewed. |
| 9 Indirection | BLOCKED | lib.rs forbids local unsafe code. Trait dispatch and dependency internals need separate evidence. |
| 10 Diagnostics | BLOCKED | Local formatting and Clippy passed. Recurring automated analysis remains unverified. |

Re-run on a fresh fingerprint after repairs. Independent reviewers must check the changed behavior and unresolved evidence before any architecture sign-off.
