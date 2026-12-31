# Provider-wide E1b after ESP plaintext unwind cleanup

**Release decision · HOLD.** The next blocker is failure rollback for pending IKE multi-KE rekey secrets, starting with the responder's IKE_FOLLOWUP_KE reply.

Codex and independent read-only automated reviewer `post_kex_priority` assessed clean CI commit `2c2b0faf055c47c9cef844b6197e285ae35108a2`, tree `8965ca91d198cd800bd6a1b1ccb4a9889380aea8`, and its matching Rust 1.100.0 native ARM64 and AVX-512 Linux artifacts. The development workspace retains earlier changes. No production code or CI workflow changed in this assessment. [Native artifact identities](e1b-esp-plaintext-unwind.md)

**E1b-FOLLOWUP-KEY-ROLLBACK · Medium.** The responder appends a new shared secret to `Pending.secrets` and commits the slot before sealing its follow-up reply. If the AEAD provider returns an error or unwinds before the reply is committed, the FSM exits before the normal pending cleanup. The just-generated secret remains in the live peer even though its matching reply was never sent. On a final round, retrying after an ordinary error can append another secret for the same round. For an earlier round, the link token can also have changed before the failed seal. The finding concerns actual shared-secret lifetime in a live zeroizing owner. No compiler spill is claimed. [Slot commit](../../src/ike_fsm.rs#L107) · [Follow-up dispatch](../../src/ike_fsm.rs#L2007) · [Reply seal and completion](../../src/ike_fsm.rs#L2259)

The IKE FSM owner should commit a follow-up slot and any updated token only when the associated response or state transition succeeds. Roll back and erase the attempted round on failure, or explicitly abandon and erase the failed exchange if continuation is unavailable. Keep already valid rounds only when retry requires them. Preserve nonce consumption, message IDs, encrypted retransmission, and zero allocations on supported success and returned-error paths.

The independent linked review confirmed the sequence on both native builds. ARM64 increments the pending secret count at `0x4d574–0x4d578`. A returned seal error branches at `0x4fa34` before advancement or completion, and the follow-up unwind landing at `0x45754` drops the payload builder without resetting the pending slot. AVX-512 increments at `0x7ddc0`, branches on seal error at `0x81821`, and has equivalent payload-builder-only unwind cleanup at `0x72a63`.

Acceptance requires synthetic faults after a real KEX output and before reply publication on both IKE SA and Child SA rekey. Check final and nonfinal rounds, returned errors and caught unwind, erasure of the original slot while the peer is still live, and the defined retry or abort outcome. Verify source and matching-symbol ARM64 and AVX-512 Linux artifacts with independent re-review.

| Gate | Result | Evidence |
|---|---|---|
| ESP packet ownership and erasure | PASS within scope | [Prior independent native re-review](e1b-esp-plaintext-unwind.md) |
| Local pinned build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 68 tests passed and the guarded stack fixture was ignored by default. |
| Pending follow-up key rollback | FAIL | Independent matching-symbol inspection confirms the slot is committed before a fallible seal and the error and unwind edges omit rollback. The native runtime fault fixture is pending. |
| Provider-wide E1b | BLOCKED | Resolve this key lifetime finding and obtain scoped independent re-review. |

The finding concerns the implementation's failure boundary around RFC 9370 multiple key exchanges. The engineering crosswalk covers SC-12 for key lifetime, SA-11 for fault and lifecycle testing, and SR-4 for artifact identity. Relevant Power of Ten checks cover bounded slots and explicit error handling.
