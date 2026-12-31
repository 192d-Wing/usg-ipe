# E2 search for an independent Implicit IV peer

**Decision, 2026-12-31 UTC:** BLOCKED. No released, independently implemented IKEv2/ESP peer was verified to support both RFC 8750 AES-GCM Implicit IV transform 30 and this candidate's ECP-384 + ML-KEM-1024, ML-DSA-87 negotiation and rekeys. The Explicit IV initiator release scope is unchanged.

## Scope and snapshot

This is a read-only capability search for candidate `6a82a785be6c0929c16f9045e1e7d2bc70e21802`. The current workspace is dirty at HEAD `7fb3bf13e9c86d58fff3e48295762c1e804e34fc`; no protocol implementation or test was changed. Codex researched official vendor and standards material. Read-only automated reviewer `implicit_peer_market_review` performed a separate official-document search and checked the candidate classification. No human reviewer or live peer participated. No other implementation's source was consulted.

## Capability gate

| Candidate or source | Observed evidence | Result |
| --- | --- | --- |
| [strongSwan current standards matrix](https://docs.strongswan.org/docs/latest/features/ietf.html) | Its status key says `x` means not supported and marks RFC 8750 `x`. Its [proposal documentation](https://docs.strongswan.org/docs/latest/config/proposals.html) covers PQ algorithms. The earlier black-box peer rejected transform 30. | FAIL as an Implicit IV peer for this test; PQ support alone does not qualify. |
| [Cisco IOS XE 26 ML-DSA IKEv2 guide](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/mldsa-pqc-authentication-book.html) | Documents ML-DSA certificate authentication and separately configurable ML-KEM on supported Cisco 8000 Series Secure Routers. Official-site searches found no RFC 8750 or transform-30 capability statement. | PARTIAL candidate only; Implicit IV and the exact combined profile are unverified. |
| [ETSI TS 33.210 v19.2.0](https://www.etsi.org/deliver/etsi_TS/133200_133299/133210/19.02.00_60/ts_133210v190200p.pdf) | Permits an initiator to propose an RFC 8750 Implicit IV variant. | A profile allowance, not evidence of a released peer. |
| [IANA IKEv2 transform registry](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml) and [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html) | Identify `ENCR_AES_GCM_16_IIV` as transform 30 for ESP. | Define the capability to verify; do not establish product support. |
| [Prior two-VM test](e2-implicit-two-vm-6a82a78.md) | Bidirectional Linux routed Implicit IV ESP and both rekeys passed. | Same implementation at both ends; does not meet independent-peer E2. |

The search covered official Cisco, Nokia, Juniper, Fortinet, Palo Alto, strongSwan and Libreswan documentation and exact transform/RFC terms. A missing search result is not proof a vendor lacks a private or undocumented feature. No product image or appliance was acquired for a live capability probe.

## Verification and standards

The current workspace passed `cargo fmt --all -- --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`; one separately guarded stack test was ignored. These checks show the workspace still builds, not peer compatibility. The required transform and ESP IV behavior come from [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html), [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html), and [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html). Hybrid and additional key exchange requirements come from [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) and the project's documented PQ IKE profile.

This evidence is a selected SP 800-53 Rev. 5 SA-11 test-planning input; it is not a control assessment. No baseline, assessor, organization parameters or NASA Power of Ten assessment is asserted for a market search.

## Finding and acceptance

**IIV-E2-PEER-1 · Evidence gap · Medium · Interoperability QA.** No documented released peer was found with the full Implicit IV and PQ profile. Impact: independent Implicit IV interoperability cannot be claimed or added to the release profile. Requirement: authenticated independent IKEv2 negotiation, transform-30 Child installation, bidirectional ESP and both rekeys. Owner: interoperability QA. Corrective action: obtain written version-specific vendor capability confirmation or access to a separately implemented test peer; inspect its public configuration and binaries as a black box. Acceptance: pinned peer version, authenticated IKE and Child traces, transform-30 selection, bidirectional Implicit IV ESP before and after both rekeys, and independent trace review. Re-review status: BLOCKED pending a qualifying peer and live test.

The next practical lead is a version-specific Cisco capability inquiry for RFC 8750 transform 30 and the exact ML-KEM-1024/ML-DSA-87 profile. Cisco is not a qualifying peer on the evidence found. A separate packet decoder could provide an independent ESP oracle but would not close this negotiation gate.
