# E1b IKE authentication key retirement

**Release decision · HOLD**

Codex implemented the change in isolated private CI commit `475072767d77d78ae40c0a76db82cca57418f24f`, tree `c7eda1d329c92ed6acbcc2391c0f7f811d29f716`, based on `b0475ff`. The development checkout retains earlier work. [Prior finding](e1b-after-gcm-counter-state.md) · [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52638411723)

**E1b-AUTH-KEY-RETIREMENT · Medium.** The FSM formerly retained AUTH keys after terminal IKE_AUTH and installed a fresh pair during IKE SA rekey. The implementation now wipes `SK_pi` and `SK_pr` in place at `finish_auth`. The responder keeps both slots through any pending Child install or activation decision and through signing, sealing and caching a Child rejection. The initiator wipes on authenticated rejection, activation success, or local install and activation failure before deletion. Close continues to destroy the session. [Terminal path](../../src/ike_fsm.rs#L2124)

The FSM rekey requests only the `SK_d | SK_ei | SK_er` prefix and promotes only those fields from the guarded successor. Both successor and promoted AUTH slots stay empty. Full PRF digest blocks are still computed. Any bytes past the requested prefix remain in the existing wiping PRF scratch. Public `Schedule::rekey` continues to derive the complete key set. [Key schedule](../../src/schedule.rs)

| Gate | Result | Evidence |
|---|---|---|
| Local locked build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. On ARM64 macOS with Rust 1.100.0, 68 passed and one guarded stack fixture was ignored by default. |
| Both PRF widths and public schedule | PASS locally | The new unit test checks the full inline AUTH buffers for zero bytes and empty lengths after terminal IKE_AUTH, in the pending successor and after promotion. The other promoted keys equal the full public schedule outputs, and the public outputs still contain both AUTH keys. |
| Forced software macOS stack checks | PASS | Effective budgets remained 556 KiB for hybrid negotiation, 172 KiB for Child rekey and 108 KiB for IKE rekey. |
| Native linked behavior | PASS | Both targets passed the byte-level slot test. The linked reference host verified signed Child policy, install and activation rejection and exercised allocation-free negotiation, ESP, both rekeys and close. The package passed its linked public rekey known answers. |
| Independent linked erasure review | PASS within scope | Read-only automated reviewer `post_kex_priority` verified both final artifact pairs and traced terminal wipes, successor derivation and promotion. |
| Provider-wide release | HOLD | The reviewed finding is closed for the tested FSM and reference host. |

Both native builds used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The x86 host confirmed AVX-512F and OS vector state. All four ELF/debug pairs matched by build ID and debug-link CRC. All eight SHA-256 digests matched the native logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52638411723/job/162893819247) | `77699746d15b4d4a5c6058b3e4d4723c` · `aba67df2` | `fd805e39fd45552a6ecb3629925f5c01` · `f0e5db0f` |
| [AVX-512 EPYC 9V45](https://github.com/1456055067/usg-ipe/actions/runs/52638411723/job/162893818885) | `fb46d89aa0f71872d26cd9a1f775ae2d` · `6fe1978c` | `fd72ade6be365b077d09fff41121237a` · `fa8160f0` |

The independent reviewer confirmed on ARM64 that the rejection call at `0x4d22c` precedes retirement at `0x4d49c`. The retirement routine destroys the original slot owners and zeroes both inline buffers. On AVX-512 the equivalent calls are `0x7d69f` and `0x7e16d`, and the wipe loops begin at `0xaa5d0` and `0xaa720`. The reviewer also confirmed that the FSM requests the shorter prefix and skips both AUTH output stores. Promotion calls the traffic-only copy at ARM64 `0x5417c` and AVX-512 `0x865c1` before Ready. The byte-level unit test checks both original inline buffers and the successor and promoted buffers. The linked fixture exercises authenticated rejection and post-rejection operation. Cached retransmission ordering was reviewed in source and linked control flow.

This scope implements the project key custody policy around the distinct AUTH and traffic-key roles in RFC 7296 §§2.14 and 2.18. Relevant engineering controls map to SC-12 for timely erasure, SA-11 for lifecycle testing and SR-4 for artifact identity. Power of Ten checks concern bounded storage and allocation before negotiation.
