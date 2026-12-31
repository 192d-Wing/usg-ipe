# E1b after AES-GCM counter-state sign-off

**Release decision · HOLD.** The next blocker is retirement of the IKE authentication keys `SK_pi` and `SK_pr`.

Codex and independent read-only automated reviewer `post_kex_priority` examined clean commit `b0475ff7f1bef27d6b4ebc9a156a78b1263440bd`, tree `9010a109f115b9ad400ce3e9e2ba93bb3acafb13`. The matching native ARM64 and AVX-512 Linux builds used Rust 1.100.0. The development workspace contains earlier changes. [Artifact identities](e1b-gcm-counter-state.md#artifact-identities)

**E1b-AUTH-KEY-RETIREMENT · Medium.** `finish_auth` clears IntAuth and advances the peer, leaving both authentication keys in the active SA. `finish_ike` copies a fresh pair into the active successor, which enters Ready without another IKE_AUTH. The supported FSM reads these keys for IntAuth, AUTH and pre-authentication PPK handling. This is excess lifetime in zeroizing owners. The review identified no stale compiler copy for these keys. [Terminal AUTH](../../src/ike_fsm.rs#L2124) · [Successor promotion](../../src/ike_fsm.rs#L2346) · [Key copy](../../src/schedule.rs#L60)

The independent reviewer traced IntAuth-only cleanup at ARM64 `0x52184` and AVX-512 `0x83c32`. Promotion calls the full key copy at ARM64 `0x54170` and AVX-512 `0x86821`. That copy populates the successor active key slots at offsets `0x1b0` and `0x240` in `Keys`. The successor source then drops. RFC 7296 assigns these keys to AUTH generation. Early retirement is a project custody requirement for this FSM. [RFC 7296 §2.14](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.14)

The FSM and schedule owners should wipe the original slots after the final IKE_AUTH outcome, including after the responder seals and caches a signed Child rejection. IKE rekey promotion should leave both authentication slots empty. Preserve the public schedule derivation contract. Verify normal AUTH, Child rejection, PPK acceptance and fallback, cached AUTH retransmission, both rekeys, rollback and close. Acceptance requires matching-symbol ARM64 and AVX-512 Linux evidence, allocation-free negotiation and rekeys, and independent re-review.

| Gate | Result | Evidence |
|---|---|---|
| AES-GCM counter erasure | PASS within scope | [Prior native review](e1b-gcm-counter-state.md) |
| Locked local checks | PASS | Cargo formatting, Rustfmt for edited vendor files and linked consumer, locked offline Clippy with warnings denied, and locked offline release tests with warnings denied. 67 passed and one guarded fixture was ignored by default. |
| Terminal authentication key retirement | FAIL for the proposed custody boundary | Excess lifetime confirmed in both linked artifacts. Remediation and independent re-review are pending. |
| Provider-wide E1b | BLOCKED | Reconcile remaining owners and confidential scratch against prior scoped evidence. |

The engineering crosswalk covers SC-12 for key lifetime, SA-11 for lifecycle and failure tests, and SR-4 for artifact identity. Power of Ten checks cover key scope and allocation limits. Confidential packet scratch remains a separate review item.
