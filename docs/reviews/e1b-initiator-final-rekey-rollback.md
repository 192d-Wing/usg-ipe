# E1b initiator final-rekey rollback

**Decision: PASS for this finding; release HOLD.** Independent automated re-review closed `E1b-INITIATOR-FINAL-REKEY-COMPLETION` on clean commit `200a29eb192207601537bff9e41f187f4e98bde3` (tree `ca008bf5eab84e874814b01918e2f0be103897de`). [Corrected native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52682952356). This scoped result is not provider-wide assurance, human certification or deployment approval.

## Scope and change

Codex implemented the change from baseline `763305fdfbc17ccdac9db85a54a4ecbd21f24cb7`; independent read-only automated reviewer `initiator_final_review` inspected the final source, fixture, CI wiring and artifacts. The development checkout retains earlier dirty work; evidence comes from the isolated clean CI commit. Rust 1.100.0 built both production targets.

In [`rekey_round`](../../src/ike_fsm.rs), the initiator now retains `InitiatorRekeyRollback` through final `complete`, including Child KEYMAT PRF derivation, IKE successor derivation and old-IKE-SA DELETE sealing. On error or unwind, zeroizing owners discard pending secrets, partial output and successor keys; rollback clears cached/staged flights, invalidates the timer and advances the consumed Message ID. The old SA and ESP remain usable until local Delete.

## Gate matrix

| Gate | Result | Evidence and limit |
|---|---|---|
| Local build | PASS | `cargo fmt --all --check`; `cargo clippy --locked --offline --all-targets -- -D warnings`; `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. Full release suite passed; one guarded stack test remained ignored by its existing design. |
| Final PRF error and unwind | PASS | Linked host tests both Child and IKE rekeys after one successful expansion block. Final private and all three shared KEX buffers are directly witnessed erased before peer drop. No failed transition publishes an install, packet or timer. |
| DELETE seal error and unwind | PASS | IKE rekey fixture faults sealing after successor derivation. Checks no stale final request retransmit or accepted replay, old bidirectional ESP and local Delete without a retirement packet. |
| Allocation behavior | PASS within scope | Negotiation, rekey, ESP and returned-error recovery assert zero allocations. Teardown after a caught provider unwind can allocate once because `deliver` loses its reusable action buffer; no allocation-free claim is made for that later host action. |
| ARM64 matched symbols | PASS | Native Neoverse N2 Linux; exact source SHA, 25 checksums, linked provider and new fixture PASS. Host build ID `1aa8b0570f9e387cf739327523a67212`; provider `647188e17de92d32af1d845baca2c525`. Debug IDs and GNU debug-link CRCs match. |
| AVX-512 matched symbols | PASS | Native x86-64 Linux reports AVX-512F and OS vector state enabled; qualified job executed the x86 package and fixture. Exact SHA, 25 checksums, linked provider; host build ID `5087b715f61425e205090e2d17025a54`; provider `cb847b08f41611944006ec43948451fc`. Debug IDs and links match. |
| Independent re-review | PASS | Automated reviewer found and required correction of missing CI fixture invocation, then re-reviewed final commit and native artifacts. No human review is claimed. |

The fixture is in [`followup_rollback.rs`](../../tests/support/followup_rollback.rs), invoked through [`reference-host.rs`](../../ci/reference-host.rs) and all three native execution blocks in [`assurance.yml`](../../.github/workflows/assurance.yml). First CI commit `bb6b6c1` lacked the workflow invocation and was superseded. Direct memory witnesses cover KEX private and shared slots; partial PRF KEYMAT and successor erasure are supported by `ResetOnDrop`, `RekeyTransition`, `Secret` zeroizing owners and existing unit checks, not direct pointer witnesses.

## Finding and traceability

**`E1b-INITIATOR-FINAL-REKEY-COMPLETION` · Medium · closed in scope.** Before remediation, final PRF failure could leave a stale request/timer after consuming its response; DELETE seal failure could leave retirement state without a successor. Owner: IKE FSM maintainer. Correction: extend initiator rollback through final derivation and DELETE sealing. Acceptance: both rekeys on error/unwind with erasure, no stale retransmits, old ESP and local teardown on matched native artifacts. Independent re-review: PASS. [Prior finding](e1b-after-final-rekey-rollback.md).

[RFC 7296 §2.18](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.18) governs IKE rekey; [RFC 9370 §2.2.4](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4) covers multiple key exchanges. The scoped SP 800-53 Rev. 5 engineering crosswalk is SC-12 for transient key custody, SA-11 for fault-path tests and SR-4 for matched source, ELF and symbols; no formal baseline assessment is claimed. The scoped Power of Ten check covers bounded rekey rounds, explicit state transitions, error handling and allocation-free returned-error behavior. A full rule-by-rule audit remains separate.

Provider-wide E1b and release remain **HOLD** pending other required gates. CI artifact retention is 14 days; source and build identities are recorded here for later traceability.
