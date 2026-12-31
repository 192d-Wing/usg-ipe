# Next release gate after Implicit IV peer deferral

**Decision, 2026-12-31 UTC: HOLD** pending a final release-scope and E4 disposition for the documented Explicit IV initiator library and CI reference host. The user's deferral places independent Implicit IV peer interoperability outside this release claim; it does not convert that E2 evidence gap into a pass.

## Scope and snapshot

This is a read-only prioritization of the signed candidate `6a82a785be6c0929c16f9045e1e7d2bc70e21802` and its documented CI reference environment, with no separate deployed service. The current dirty development workspace is at HEAD `7fb3bf13e9c86d58fff3e48295762c1e804e34fc`; it is not the release snapshot. Codex assembled this assessment. Read-only automated reviewer `after_iiv_defer_priority` independently checked the evidence chain and release boundary. No human system or control owner approved a release.

## Gate matrix

| Gate | Current disposition | Next action |
| --- | --- | --- |
| E1b provider and reference-host erasure | Scoped PASS on native CI reference paths. [Reconciliation](e1b-reconciliation-1ba44be.md) | Carry forward only the signed candidate's matching inputs and reference-host scope. |
| E2 Explicit IV initiator | Scoped PASS against pinned black-box responder on candidate `6a82a78`. [E2 review](e2-explicit-initiator-6a82a78.md) | State the exact role, peer, algorithms, key exchange, authentication, Child mode and rekey limits. Do not claim a live Linux-release-ELF peer run. |
| E3 provenance | PASS for the exact ARM64 and x86-64 distribution bundle. [E3 review](e3-release-provenance-6a82a78.md) | Verify the bytes and signature again at publication. |
| Release-tag CI enforcement | PASS for the reviewed GitHub tag rule and required checks. [Enforcement review](release-enforcement-6a82a78.md) | Confirm the rule still applies when creating the release tag. |
| Independent Implicit IV peer | DEFERRED outside the Explicit IV release claim; E2 remains BLOCKED for Implicit IV. [Search](e2-implicit-independent-peer-search-2026-12-31.md) | Resume only before expanding the release profile to Implicit IV. |
| E4 system boundary and inherited controls | BLOCKED for a formal system assessment. The original [E4 requirement](secure-engineering-v3.md#required-evidence) asks for a tailored baseline, boundary, host event policy and redacted audit records. | Document that the distribution is a library plus CI reference host, identify consumer-owned host controls and tested reference controls, and exclude any deployed-service claim with an explicit rationale. A later deployment needs its own target evidence and control-owner review. |
| Final release decision | BLOCKED | Independently reconcile all scoped passes and exclusions against the exact signed bundle, then have the release owner make a separate publication decision. |

## Immediate check

The [README](../../README.md#bounded-ike-and-esp-lifecycle) and [E2 profile](e2-explicit-initiator-6a82a78.md#tested-profile) require `Peer::set_esp_iv_policy(EspIvPolicy::PreferImplicit)` before negotiation to offer Explicit IV alongside Implicit IV. The library default is `ImplicitOnly`. This is a documented host integration contract, not a demonstrated implementation failure. Final release review must verify that shipped instructions and the reference example make this pre-negotiation call and do not imply default interoperability with the tested external peer.

The current workspace passed `cargo fmt --all -- --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. One separately guarded stack test remained ignored. These local checks do not replace the pinned native CI or signed-artifact evidence. No protocol code was changed in this assessment.

## Standards and control boundary

The selected profile relies on [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html), [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242.html), [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html), [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html) and [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html). RFC 8750 Implicit IV remains implemented and locally tested but externally unverified. The E4 handoff concerns selected SP 800-53 Rev. 5 AC-3, AU-2/AU-3, CM-2, IA-3, SC-8/SC-12/SC-13, SA-11 and SR-4 evidence owners. No tailored baseline, assessment procedures, interviews or formal control verdict are asserted. The existing Power of Ten screening is scoped to the reviewed Rust and CI paths and does not establish NASA approval or consumer-host conformance.

**E4-BOUNDARY-1 · Evidence gap · Medium · System owner.** The exact release boundary, inherited host obligations and control-owner acceptance have no final disposition. Impact: a library reference-host result could be mistaken for approval of a deployed VPN service. Requirement: the original E4 control boundary and release decision. Corrective action: issue a versioned scope statement, document host controls and exclusions, reconcile the signed artifacts and obtain independent final review. Acceptance: an explicit go/no-go record for the signed bundle with its supported profile and no unsupported deployment claim. Re-review status: BLOCKED.
