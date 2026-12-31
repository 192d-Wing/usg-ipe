# Next E1b gate after inbound KEX rollback

**Release decision · HOLD.** The next blocker is responder final-rekey reply publication when key derivation fails.

Codex and independent read-only reviewer `message_id_review` examined clean snapshot `acda3f7c404082ef4d1bf6e01271c93f58f3265b`, tree `82affa8c44d2f48770fbef17648c221ee4a4b1cd`. This review changes no production code. Native ARM64 and qualified AVX-512 Linux packages were built with Rust 1.100.0 and match the previous ELF identity evidence. [Inbound rollback sign-off](e1b-inbound-kex-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52673946529)

**E1b-REKEY-FINAL-REPLY-COMMIT · Medium.** After the last KEX round, the responder seals the final reply and swaps it into the retransmit cache before deriving Child SA KEYMAT or the IKE successor keys. Derivation can fail if a provider returns a PRF output of the wrong length, or unwind if the provider panics. Pending and partial key cleanup can run while the new reply remains cached. Because request identity is updated only after successful dispatch, it still refers to the preceding accepted request. The responder’s duplicate shortcut can then return the cached final reply for that earlier request, even though the local successor or Child SA was never completed. Both rekey types use this ordering. The IKE FSM maintainer owns the issue. [Cache swap](../../src/ike_fsm.rs#L997) · [Duplicate handling and identity update](../../src/ike_fsm.rs#L1169) · [Final rekey completion](../../src/ike_fsm.rs#L2319) · [PRF output check](../../src/schedule.rs#L92)

The reviewer confirmed the ordering in both matching provider ELFs. ARM64 calls final reply sealing at `0x4cf44` and `complete` at `0x4d528`. AVX-512 calls them at `0x7e0c9` and `0x7eff4`. The seal path calls `send_staged`, which swaps the cached flight, at `0x4e0dc` on ARM64 and `0x7fb2c` on AVX-512.

Keep the final reply and its request identity consistent through successful local derivation and response commit. Verify returned errors and typed unwind for both rekey types, including key erasure before disposal, absence of an uncommitted reply when the preceding request is duplicated, old-SA ESP, and allocation-free ordinary error handling. Test subsequent valid response publication on matching-symbol ARM64 and AVX-512 Linux and seek independent re-review. RFC 7296 §2.2 requires a response to carry its request’s Message ID. RFC 9370 §2.2.4 covers rekey sequencing. [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.2) · [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4)

The initiator has related final-completion boundaries. Failed key derivation may leave the old timer active after pending cleanup, and a failed old-SA retirement seal can leave `RetireIke` without a successor after the successor guard drops it. The existing successor destruction unit test does not verify recovery of the state and timer. These are separate from the responder cache mismatch. [IKE successor completion](../../src/ike_fsm.rs#L2459)

| Gate | Result | Evidence |
|---|---|---|
| Inbound initiator KEX rollback | PASS within scope | Independent sign-off and qualifying native CI on the exact snapshot. |
| Local pinned checks | PASS | ARM64 macOS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 77 tests passed and the guarded stack fixture was ignored by default. |
| Responder final reply and key derivation commit | FAIL | Independent source and matched-binary review confirmed the ordering and duplicate cache path. A dedicated final-derivation fault fixture and remediation re-review are pending. |

Selected SP 800-53 Rev. 5 mappings are SC-12 for pending key custody, SA-11 for fault tests and SR-4 for matched artifact evidence. Relevant Power of Ten checks cover bounded state and checked failure paths.
