# E1b responder final-rekey derivation rollback

**Release decision · HOLD.** The provider-wide E1b gate remains open.

Codex implemented the fix on private CI commit `763305fdfbc17ccdac9db85a54a4ecbd21f24cb7`, tree `0a814646d76cf51d5b42baeb61cc98e9daa2e142`, based on `acda3f7`. The development checkout retains prior work. [Prior finding](e1b-after-inbound-kex-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52677740248)

**E1b-REKEY-FINAL-REPLY-COMMIT · Medium.** The responder now seals the final reply into staging and commits it to the cache after local Child KEYMAT or IKE successor derivation succeeds. On error or unwind, the pending and partial-output guards erase key material and the responder clears the staged reply and invalidates the abandoned timer. The previous request and cached reply remain paired. A repeated uncompleted final request can receive STATE_NOT_FOUND, allowing another rekey after an ordinary error. The failed seal and derivation paths retain IV advances already made during encryption. The IKE FSM maintainer owns this transition. [Reply guard and publication](../../src/ike_fsm.rs) · [Schedule guards](../../src/schedule.rs)

The linked fixture uses P-384, X25519 and ML-KEM-768 with ML-DSA-87 authentication and AES-256-GCM. In the final IKE_FOLLOWUP_KE response for both rekey types, it injects a short PRF output or typed unwind after final reply sealing and one successful expansion block. It verifies erasure at each original shared-key slot, no published reply, install or timer on failure, a silent old timer, continued bidirectional ESP on the old SA, and byte-for-byte retransmission of the previous cached reply. On ordinary error it verifies STATE_NOT_FOUND for the abandoned request and completes a new rekey. Allocation counting covers ordinary failure, cached retransmission, ESP and recovery. The caught-unwind fixture checks the old cached response before discarding the peer. [Fixture](../../tests/support/followup_rollback.rs) · [Linked checks](../../ci/check-reference-elf.sh)

| Gate | Result | Evidence |
|---|---|---|
| Local checks | PASS | Rust 1.100.0 on ARM64 macOS. Formatting, linked-host Rustfmt, shell syntax, locked Clippy with warnings denied, and locked release tests passed. 78 passed and one guarded stack fixture was ignored by default. |
| Regression sensitivity | PASS | The cache comparison failed in a disposable baseline `acda3f7` checkout using the new fixture with its earlier state and timer assertions bypassed. The unchanged fixture passed on the fixed snapshot. |
| Forced software AES stack check | PASS | Separate ARM64 macOS guarded runs passed effective budgets of 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Native ARM64 | PASS | Neoverse-N2 passed the linked fault fixture and the ELF/debug identity checks. |
| Native AVX-512 | PASS | The qualifying Xeon Platinum 8370C runner verified AVX-512F and OS vector state, then passed the linked fixture. Earlier EPYC 7763 jobs passed the linked fixture on x86-64 and failed hardware qualification. |
| Independent re-review | PASS within scope | Read-only reviewer `message_id_review` confirmed the source ordering, both native fixture results and the matching ELF/debug IDs, CRCs and SHA-256 evidence. |

The native runtime erasure witness reads the original shared-key slots. Partial Child KEYMAT and IKE successor cleanup are evaluated through their guards and matched code inspection. This fault matrix exercises final IKE_FOLLOWUP_KE and leaves a dedicated single-group final CREATE_CHILD_SA fault case outside coverage. It does not certify reuse for a new exchange after caught unwind. RFC 7296 §2.2 requires responses to carry the associated request’s Message ID. RFC 9370 §2.2.4 describes rekey sequencing and STATE_NOT_FOUND. Selected SP 800-53 Rev. 5 mappings are SC-12 for pending key custody, SA-11 for the fault tests and SR-4 for artifact matching. Relevant Power of Ten checks cover bounded storage and explicit cleanup. [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.2) · [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4)

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52677740248/job/163024087864) | `3e6c6ef99d21d4402b30a3f687cad942` · `7656364f` | `8698ecd3d9c8921365cf54c12df2ec09` · `15ae2d8a` |
| [AVX-512 Xeon Platinum 8370C](https://github.com/1456055067/usg-ipe/actions/runs/52677740248/job/163025720660) | `86dbb136254a89d51553669b3fdb7434` · `d45ccb84` | `8839d3a9289b11f4c3b266b771aad7c7` · `0f2f845d` |

The independent reviewer traced the ARM64 staging call at `0x4d29c` and final completion at `0x4d3a0`. A completion error at `0x4d3a4` reaches the rollback guard at `0x4dde0`, bypassing the success-only cache swap beginning at `0x4d3a8`. The reviewer also identified the guarded Child output cleanup on error and unwind and the IKE successor drop.

On qualified AVX-512 the completion call at `0x7e8d0` and error branch at `0x7e8da` precede the success-only cache swap starting at `0x7e8e0`. The guard clears staging and restores timer and stage state at `0x8c97f–0x8c99c`. The successor's keys and owner are dropped at `0x8bd0d–0x8bd12`.
