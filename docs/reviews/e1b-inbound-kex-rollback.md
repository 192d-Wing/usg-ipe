# E1b inbound KEX provider failure rollback

**Release decision · HOLD.** The provider-wide E1b gate remains open.

Codex implemented the fix on private CI commit `acda3f7c404082ef4d1bf6e01271c93f58f3265b`, tree `82affa8c44d2f48770fbef17648c221ee4a4b1cd`, based on `86a3c59`. The development checkout retains prior work. [Prior finding](e1b-after-rekey-message-id-exhaustion.md) · [Qualifying native CI](https://github.com/1456055067/usg-ipe/actions/runs/52673946529)

**E1b-REKEY-INBOUND-KEX-FAILURE · Medium.** After link and peer share validation, the initiator now guards provider completion. On provider error or unwind it erases the original current private slot, the partial output and the earlier shared slots. It drops both flights, invalidates the old timer and advances past the accepted response's Message ID. A nonfinal failure permits a new exchange after the responder's pending state expires. A final failure pauses IKE while old-SA ESP remains usable because the peer may have staged a successor. The host can use local `Delete` to tear down the paused SA. The implementation does not emit a wire retirement request during local teardown. The IKE FSM maintainer owns the fix. [Rollback guard](../../src/ike_fsm.rs#L550) · [Inbound completion](../../src/ike_fsm.rs#L2331)

The linked fixture drives P-384, X25519 and ML-KEM-768 hybrid rekeys with ML-DSA-87 authentication and AES-256-GCM. It injects returned error or typed unwind after the real provider writes the shared secret, on all three response rounds for both IKE SA and Child SA rekeys. The native host reads the original private slot, partial output and each earlier committed slot before peer disposal. The fixture requires no action on failure or stale timer and verifies bidirectional ESP using the old SA. It counts allocations on ordinary failure handling, stale timer processing and ESP. After ordinary nonfinal failure, it expires responder state and checks that the first fresh request uses the next Message ID without allocations. The final ordinary failure fixture checks local teardown. After caught unwind it checks erasure, inert timers and ESP before discarding the peer. [Fixture](../../tests/support/followup_rollback.rs#L659) · [Linked ELF checks](../../ci/check-reference-elf.sh)

| Gate | Result | Evidence |
|---|---|---|
| Pinned local build | PASS | Rust 1.100.0 on ARM64 macOS. `cargo fmt --all --check`, explicit Rustfmt for the linked host, `bash -n ci/check-reference-elf.sh`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. 77 tests passed and one guarded stack fixture was ignored by default. |
| Forced software AES stack checks | PASS | Guarded ARM64 macOS runs passed effective budgets of 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Native ARM64 | PASS | Neoverse-N2. The linked host passed the inbound KEX fixture. ELF/debug build IDs, debug-link CRCs and SHA-256 matched the CI evidence. |
| Native AVX-512 | PASS | A fresh dispatch ran on Xeon Platinum 8573C and confirmed AVX-512F and OS vector state. The setup passed the linked fixture and the downloaded ELF/debug build IDs, checksums and CRCs matched. The first three hosted attempts had passed the linked suite on x86-64 but lacked AVX-512F. [Initial run](https://github.com/1456055067/usg-ipe/actions/runs/52673263019) |
| Independent re-review | PASS within inbound initiator scope | Read-only reviewer `message_id_review` traced both native provider binaries and independently verified the matched host and provider ELF/debug pairs and qualifying native fixture logs. |

The fixture checks emission of the first fresh request following ordinary nonfinal failure. Completion of that fresh rekey and continued IKE negotiation after caught unwind are outside its coverage. RFC 9370 §2.2.4 describes expiry of an abandoned rekey at the responder. RFC 7296 §2.2 governs Message ID sequencing. Selected SP 800-53 Rev. 5 mappings are SC-12 for key custody, SA-11 for fault testing and SR-4 for matched ELF evidence. Relevant Power of Ten checks cover narrow key scope and checked failure paths. [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4) · [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.2)

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52673263019/job/163009400091) | `d1210a4f86ed133699d0a195c2c53e62` · `f7249977` | `0380f75a3a7c564dfa5d93428ef29cd6` · `588ab5c8` |
| [ARM64 Neoverse-N2, fresh dispatch](https://github.com/1456055067/usg-ipe/actions/runs/52673946529/job/163011613590) | `938fa00b79a4e55c048f31caa9793edb` · `eae7f68f` | `ad5aefe64fa70906da9ee34e314973ff` · `37426c58` |
| [AVX-512 Xeon Platinum 8573C](https://github.com/1456055067/usg-ipe/actions/runs/52673946529/job/163011613233) | `88e089df07fee1694c462c1e099f8725` · `e2395972` | `cbc5761e67e321ff3b0126efa638eb03` · `8979571a` |

The independent reviewer traced the ARM64 provider call at `0x4d09c`, private drop at `0x4d0b4` and ordinary error output cleanup at `0x4d0c8`. The flight, timer and Message ID stores are at `0x4d2c0–0x4d2dc`. The unwind path calls the rollback drop at `0x4d68c` after clearing the current output.

In the qualified AVX-512 build, the reviewer traced the provider call at `0x7e304`, ordinary private and output cleanup at `0x7e312` and `0x7e32d`, and the flight, timer and Message ID rollback at `0x7ec83–0x7ecb6`. The unwind path invokes the private, output and transaction guards at `0x7f111`, `0x7f13b` and `0x7f145`.
