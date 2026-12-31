# E1b initiator CREATE_CHILD_SA request rollback

**Release decision · HOLD.** The initiator’s initial request finding is closed after independent native re-review. The provider-wide E1b gate remains open.

Codex implemented the fix on private CI commit `fd1396ee5200f00c503cf35e9e19c12ba4152260`, tree `977c73ec4f2cc1c447dd32ce3b65046e83e83865`, based on `8587d55`. The development checkout retains earlier changes. The existing workflow was enabled for this isolated CI branch. [Baseline finding](e1b-after-create-reply-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52657904966)

**E1b-CREATE-REQUEST-KEY-ROLLBACK · Medium.** The initiator previously stored the generated private KEX key and entered `Create` before sealing. A provider error or unwind could leave that key resident and prevent a normal retry. The IKE FSM now guards the private key and pending exchange while building and sealing the initial request. Failure wipes the private slot in place, clears the pending exchange and leaves the prior Ready state in place. Successful sealing publishes the flight and timer, then commits the stage. The IV counter still advances before provider sealing. The IKE FSM maintainer owns this change. [Guard](../../src/ike_fsm.rs#L549) · [Request creation](../../src/ike_fsm.rs#L1305)

The linked fixture drives P-384, X25519 and ML-KEM-768 with ML-DSA-87 and AES-256-GCM. A faulting provider records the address and length of an actual nonzero P-384 private key and injects a returned error or typed unwind when sealing the initial request. The reference host reads the original slot before peer teardown. For both IKE SA and Child SA rekeys the fixture checks that no packet or timer action was published, the old IKE SPIs are unchanged, and bidirectional ESP still works on the old SA. Ordinary errors allow the same control command to retry with the next nonce, zero allocations and successful rekey. After caught unwind the fixture checks cleanup and discards the interrupted peer. [Fixture](../../tests/support/followup_rollback.rs#L228) · [ELF verification](../../ci/check-reference-elf.sh)

| Gate | Result | Evidence |
|---|---|---|
| Pinned local build | PASS | Rust 1.100.0 on ARM64 macOS. `cargo fmt --all --check`, explicit Rustfmt for the reference host, shell syntax and `cargo clippy --locked --offline --all-targets -- -D warnings`. `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed 71 tests. The guarded stack fixture is ignored by that default invocation. |
| Regression sensitivity | PASS | The new `failed_initial_rekey_request_rolls_back_for_retry_or_host_abort` test failed at the Ready-state assertion against `8587d55` with the new fixture in a disposable checkout. It passed on the fixed snapshot. |
| Forced software AES stack check | PASS | Separate guarded runs with `RUSTFLAGS='-Dwarnings --cfg aes_backend="soft"'` passed effective budgets of 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Independent source and fixture review | PASS within scope | Read-only automated reviewer `post_kex_priority` checked key custody, stage, message ID, cache, timer and IV ordering, and the fault and retry assertions. |
| Matching-symbol native ARM64 and AVX-512 | PASS | Both rekeys passed original-slot erasure, old SA traffic, and allocation-free fresh-nonce retry after returned error. The host observed erasure before discarding the interrupted peer after unwind. The linked responder rollback regressions also passed. |
| Independent matched-ELF re-review | PASS within scope | Read-only automated reviewer `post_kex_priority` independently matched artifacts and traced normal error, unwind erasure and success publication on both targets. |

Both jobs ran Rust 1.100.0 and Linux `7.0.0-1020-azure`. The x86 job verified AVX-512F and the required OS vector state. All four ELF/debug pairs matched by build ID and debug-link CRC, and all eight SHA-256 digests matched the native logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52657904966/job/162958721763) | `b234cbf076c0df74140bc3c7cf4ba72d` · `6ca9910e` | `a24f24a0b49d146d5950689442f1d162` · `4fecf8a7` |
| [AVX-512 EPYC 9V45](https://github.com/1456055067/usg-ipe/actions/runs/52657904966/job/162958721471) | `1f68298e506f611c967f2a0c8d36df5d` · `a2dd1f70` | `3809442f46f746fec9ebd490e0263e47` · `b662c208` |

On ARM64 the seal error reaches the private-slot drop at `0x5123c`. The unwind landing at `0x514b8` calls the guard at `0x514c0` and reaches the same 128-byte in-place wipe. The IV advances at `0x4d834`, before provider sealing. Successful staging reaches `send_staged` at `0x4da78` and the `Create` state write at `0x51328`.

On AVX-512 the ordinary seal error calls the private-slot wipe at `0x83efc`. The unwind landing at `0x841a0` calls the guard at `0x841a6`, which wipes the same original slot. The IV advances at `0x7e92e`, before provider sealing. Successful staging reaches `send_staged` at `0x7ec2c` and the `Create` state write at `0x840a9`.

The acceptance scope is the initiator's initial request before successful seal, using the exercised hybrid profile. The follow-up initiator request, post-seal callback failure and reuse after a caught provider panic need separate evidence. Selected NIST SP 800-53 Rev. 5 controls map SC-12 to private key custody, SA-11 to lifecycle and fault testing, and SR-4 to matched artifact identity. Relevant Power of Ten checks cover bounded key storage, narrow custody scope and checked failure paths. RFC 7296 §2.1 governs request and retransmission behavior. RFC 9370 §2.2 governs the hybrid rekey rounds. [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.1) · [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2)
