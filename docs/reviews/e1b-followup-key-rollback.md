# E1b IKE_FOLLOWUP_KE responder rollback

**Release decision · HOLD**

Codex implemented the fix at isolated private CI commit `44ae4c0e5465ec05cbe6130031f27952a9d16b2b`, tree `598d7f722ddf8b7af0f7541f7e6104b8c1cb7b2f`, based on `2c2b0fa`. [Baseline finding](e1b-after-esp-plaintext-unwind.md) · [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52647266319)

**E1b-FOLLOWUP-KEY-ROLLBACK · Medium.** The responder previously appended a fresh pending shared secret before sealing its follow-up reply. If sealing failed, the secret survived and an earlier round could also replace the existing link before a response was available. The new responder guard wipes and truncates only the unpublished suffix on error or unwind. It leaves the prior round count, link, and message ID available for retry. The responder publishes any new link only after the reply seals successfully. The consumed IV is not rolled back. [Follow-up transaction](../../src/ike_fsm.rs)

The fixture uses real hybrid KEX and injects a failure before the responder encrypts its IKE_FOLLOWUP_KE reply. It covers IKE and Child SA rekeys, a nonfinal and final follow-up round, returned errors and typed panic. On returned error it retries the identical request, checks that the reply uses the next IV and completes the rekey with bidirectional ESP. On unwind the host inspects the original slot before dropping the interrupted peer. The test does not continue IKE processing on a peer after a provider panic. Allocation counting covers normal and returned-error processing and retry. [Fixture](../../tests/support/followup_rollback.rs)

| Gate | Result | Evidence |
|---|---|---|
| Locked local build | PASS | Formatting, explicit Rustfmt for the linked fixture, shell syntax, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 69 passed and the guarded stack fixture was ignored by default. |
| Forced software macOS stack checks | PASS | Effective budgets remained 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Native linked fixture | PASS | Both native targets passed original-slot erasure and host abort on unwind. Returned errors preserved allocation-free retry of the same request with a fresh nonce, successful IKE or Child SA rekey, and bidirectional ESP. |
| Independent linked erasure review | PASS within scope | Read-only automated reviewer `post_kex_priority` verified the accepted artifact pairs and traced the error and unwind paths to the in-place slot wipe, with the link and nonce ordering intact. |
| Provider-wide release | HOLD | The responder follow-up reply failure finding is closed. |

The ARM64 Neoverse-N2 job passed the linked follow-up fixture and zero-allocation lifecycle. The first x86 runner was an EPYC 7763. Its linked fixture passed and the runner stopped at the AVX-512 capability check. The AVX-512 disposition uses the retry on a capable runner. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52647266319/job/162923551716) · [First x86 attempt](https://github.com/1456055067/usg-ipe/actions/runs/52647266319/job/162923551073)

Both accepted jobs ran Linux `7.0.0-1020-azure` and Rust 1.100.0. The x86 retry confirmed AVX-512F and OS vector state. All four ELF/debug pairs matched by build ID and debug-link CRC, and all eight SHA-256 digests matched the native logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52647266319/job/162923551716) | `dfe6a96be50f3b2734678841430fc03c` · `0fa8740b` | `bf1baedb9853ee8a29822f9d43ff707e` · `cc890125` |
| [AVX-512 EPYC 9V74](https://github.com/1456055067/usg-ipe/actions/runs/52647266319/job/162924743298) | `bb70713f94c2f875ae9c65ec942f4765` · `da66ce77` | `fc867dac256f29fee120ea49c6893dfa` · `4ed7c812` |

ARM64 matching-symbol inspection traced the ordinary error to the rollback drop call at `0x4db98` and the seal unwind landing to the same rollback at `0x4dcb0`. The drop calls the original slot destructor and replaces the 144-byte owner in place. The link copy follows successful seal. The IV increment precedes packet processing.

On AVX-512, seal error calls the rollback drop at `0x7e6cf`. The seal unwind lands at `0x7e8b9` and invokes the same rollback at `0x7e8c4` before resuming unwind. The drop wipes the original inline bytes at `0x8a800–0x8a832`, resets the slot and restores the preceding length. The link store at `0x7ea51` follows successful sealing, and the IV increment at `0x7d79e` precedes packet crypto.

This sign-off covers responder IKE_FOLLOWUP_KE reply failures. Initial CREATE_CHILD_SA processing, initiator failures, errors after successful seal and reuse of a peer after a caught provider panic remain outside the reviewed boundary.

The control crosswalk covers SC-12 for pending key custody, SA-11 for lifecycle and failure testing, and SR-4 for matched artifact identity. Relevant Power of Ten checks cover bounded storage and failure paths. This scope covers the responder reply failure boundary of the RFC 9370 rekey workflow.
