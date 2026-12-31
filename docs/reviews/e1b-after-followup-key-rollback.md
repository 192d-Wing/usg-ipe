# Provider-wide E1b after responder IKE_FOLLOWUP_KE rollback

**Release decision · HOLD.** The next blocker is first-round shared-secret cleanup when the responder fails to seal a CREATE_CHILD_SA reply.

Codex and independent read-only automated reviewer `post_kex_priority` assessed clean CI commit `44ae4c0e5465ec05cbe6130031f27952a9d16b2b`, tree `598d7f722ddf8b7af0f7541f7e6104b8c1cb7b2f`. The production artifacts came from native ARM64 and qualified AVX-512 Linux jobs with Rust 1.100.0. The development workspace retains earlier changes. This assessment changed no production source or workflow. [Native artifact identities](e1b-followup-key-rollback.md)

**E1b-CREATE-REPLY-KEY-ROLLBACK · Medium.** The responder handles an initial CREATE_CHILD_SA request from Ready. It initializes a new pending exchange, writes the first shared secret into a pending slot, and commits that slot before sealing the reply. A provider error or unwind during sealing bypasses exchange completion and leaves the shared secret in a live peer. The Ready timer path performs no retirement of this unpublished exchange. A later same-request retry replaces the pending owner and can proceed with a fresh secret. Without a retry, close, or owner destruction, the secret survives. This is excess lifetime in zeroizing storage. [Initial responder exchange](../../src/ike_fsm.rs#L2193) · [Slot commit](../../src/ike_fsm.rs#L107) · [Reply seal](../../src/ike_fsm.rs#L2294) · [Ready timer handling](../../src/ike_fsm.rs#L1098)

The independent reviewer traced first-round commit and reply sealing on the exact production provider ELFs. ARM64 calls the exchange at `0x44e04`, updates the shared-secret count at `0x4d980`, and calls the reply seal at `0x501a8`. AVX-512 calls the exchange at `0x7195c`, updates the count at `0x7e440`, and calls the reply seal at `0x822a1`.

Sealing errors return before the state advances at `0x501c8` on ARM64 and `0x822b9` on AVX-512. The corresponding unwind landing pads at `0x455a0` and `0x72973` drop the message bodies and resume unwinding without clearing `Pending`.

The FSM owner should guard the first-round pending state through reply sealing and wipe the original slots on returned error or unwind. Validate IKE SA and Child SA rekeys with synthetic provider faults after real KEX output. Verify that the original slot is zero before peer teardown, failed replies publish no actions, normal retries use a fresh nonce, prior SAs remain usable and success and returned-error processing stay allocation-free. Obtain independent review of the matching-symbol ARM64 and AVX-512 builds. Initiator failures remain a separate review boundary.

| Gate | Result | Evidence |
|---|---|---|
| Responder IKE_FOLLOWUP_KE rollback | PASS within scope | [Prior independent native re-review](e1b-followup-key-rollback.md) |
| Local pinned build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 69 tests passed and the guarded stack fixture was ignored by default. |
| Responder initial CREATE_CHILD_SA rollback | FAIL | Source and matched instructions confirm early secret commit and missing failure cleanup. Native fault injection and remediation re-review are pending. |
| Provider-wide E1b | BLOCKED | First-round responder rollback remains open. |

The engineering crosswalk maps SC-12 to pending key custody, SA-11 to lifecycle and fault tests, and SR-4 to paired artifact identity. Power of Ten considerations cover bounded scratch, limited secret scope and explicit failure handling in the RFC 9370 exchange.
