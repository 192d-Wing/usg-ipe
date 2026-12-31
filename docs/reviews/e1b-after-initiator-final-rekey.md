# Next E1b finding after initiator final rekey

**Release decision · HOLD.** Prioritize Child SA teardown when the host's action callback unwinds and the host keeps the ESP data plane alive. The previous sign-off still covers initiator PRF and DELETE seal rollback. [Initiator sign-off](e1b-initiator-final-rekey-rollback.md)

Codex and independent read-only automated reviewer `next_e1b` inspected clean commit `200a29eb192207601537bff9e41f187f4e98bde3`, tree `ca008bf5eab84e874814b01918e2f0be103897de`. The development checkout retains unrelated changes. This assessment used the pinned source and existing Rust 1.100.0 native CI evidence. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52682952356)

## Finding

**`E1b-CHILD-DELETE-DELIVERY-UNWIND` · Medium · FAIL for recoverable teardown.** `PeerState::close` clears the IKE session before dispatching Child SA deletes. `PeerState::deliver` calls the host inside `self.children.drain(..)`. If a callback unwinds, the drain drops the remaining SPI records, including any deletes the host has yet to apply. The closed peer cannot replay them. The separate `Plane` can retain installed ESP keys until the host cleans them up or expiry removes the SAs. The documented fallback already requires hosts that cannot deliver acknowledgements to terminate the peer and remove its SAs. The latest fixture ignores the delete actions and checks `Closed`. The earlier install callback unwind fixture drops the endpoint and plane. Neither exercises retry or reconciliation with the plane still live. [Close](../../src/ike_fsm.rs#L1020) · [Delivery](../../src/ike_fsm.rs#L1088) · [SAD delete](../../src/esp_dataplane.rs#L350) · [Host contract](../../README.md#L70) · [Fixture](../../tests/support/followup_rollback.rs#L1084)

**Owner.** IKE FSM and host integration maintainers. Preserve enough deletion state for idempotent retry, or define and verify an explicit host reconciliation contract. The acceptance test keeps both the peer and plane alive with at least two Child SAs. Inject a synchronous callback unwind before and after applying one deletion. Reconcile every SPI, verify original SAD key and salt erasure before plane drop, and check that the retired SAs can no longer carry ESP. Verify ordinary teardown still allocates nothing. Repeat against matching-symbol ARM64 and AVX-512 Linux ELFs and obtain independent remediation re-review.

| Gate | Result | Evidence |
|---|---|---|
| Local pinned build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. 79 passed and one guarded stack fixture was ignored. |
| Delete delivery on callback unwind | FAIL | Independent source review confirms pending deletions are lost if the host catches unwind and retains its plane. A linked live-plane fixture and remediation re-review are pending. |
| Direct rollback erasure witnesses | BLOCKED | The previous linked fixture directly witnesses KEX private and shared buffers. Partial Child KEYMAT and IKE successor erasure rely on reviewed owners and compiled cleanup evidence. Direct runtime witnesses on the latest path remain outstanding. |

The reviewer also found that `Schedule::rekey_into` forwards SKEYSEED to PRF+ without checking the old PRF's output width. Initial derivation and intermediate stirring have the same missing check. A short seed followed by correctly sized PRF+ outputs can pass the existing expansion checks. Track this separately as provider output validation. [Derivation](../../src/schedule.rs#L236) · [RFC 7296 §2.18](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.18)

Selected SP 800-53 Rev. 5 mappings are SC-12 for Child SA key destruction and SA-11 for host fault testing. The scoped Power of Ten check concerns the bounded delete loop and its exceptional exit through the callback. Provider-wide E1b remains on hold.
