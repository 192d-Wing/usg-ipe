# E1b rekey Message ID exhaustion

**Release decision · HOLD.** The provider-wide gate remains open.

The fix is on private CI commit `86a3c597732e27177198ad9de49a0317bbc0354d`, tree `ed9b3d6be2aea43498e99b581cf06019126d29e3`. The implementation is by Codex. The development checkout retains earlier work. [Prior finding](e1b-after-followup-request-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52669682648)

**E1b-REKEY-MESSAGE-ID-EXHAUSTION · Medium.** An authenticated nonfinal rekey response previously could commit a shared secret before the counter increment failed. At the maximum ID the FSM now closes the exhausted IKE SA before response processing or KEX, clears pending private and shared keys and removes cached and staged packets. The host receives closure and Child SA deletion actions through the existing interface. A local control request at the maximum ID also closes the SA. Cached duplicates and timer callbacks cannot send after exhaustion. An IKE retirement exchange can still use the last ID to finish moving to a different IKE SA, whose counter starts at zero. The IKE FSM maintainer owns the transition. [FSM](../../src/ike_fsm.rs)

The fixtures process an authenticated follow-up on both initiator and responder in pending IKE and Child SA rekeys. They check closure, preserved maximum counter, no send on delayed timer, duplicate or new rekey command, and Linux reads of the original resident inline private and shared key bytes. A separate fixture verifies the last-ID retirement response and zero under new SPIs. The native boundary tests run as a production-profile test executable with its own matching symbols. Native CI also runs the standard linked provider and reference-host suite. [CI workflow](../../.github/workflows/e1b-os-context.yml)

| Gate | Status | Evidence |
|---|---|---|
| Local formatting, Clippy, release suite | PASS | On ARM64 macOS with Rust 1.100.0, `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` succeeded. 76 passed and the stack budget test was ignored by default. |
| Native ARM64 and AVX-512 with matched ELF symbols | PASS | Both fixtures passed on both runners. Test, host and provider ELF/debug pairs matched GNU build IDs, debug-link CRCs and SHA-256 evidence. The linked suite and AUTH key retirement check also passed. |
| Independent re-review | PASS within exhaustion scope | Read-only reviewer `message_id_review` reviewed the final source and independently verified ELF build IDs, debug-link CRCs, SHA-256 and native results on both architectures. The same reviewer subsequently passed link validation on its original snapshot. Provider-wide E1b remains open. [Link-validation sign-off](e1b-link-validation.md) |

RFC 7296 §2.2 requires closure or rekey at exhaustion and defines the counter for a new SA. Selected SP 800-53 Rev. 5 mappings are SC-12 for key custody, SA-11 for boundary testing and SR-4 for build evidence. Relevant Power of Ten checks cover bounded counters and checked state transitions. [RFC 7296 §2.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.2)

| Runner | Test ELF build ID and debug CRC | Provider ELF build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52669682648/job/162997649702) | `099cd84755f0a1f4890f6713a0e71840` · `cea591b0` | `ba15dc383cfb89ab8e2414ae26500302` · `3e6c81de` |
| [AVX-512 Xeon 6975P-C](https://github.com/1456055067/usg-ipe/actions/runs/52669682648/job/162997649272) | `00a35e79b5e4d7c3ffb41687acd1e937` · `6d17ea97` | `9b91220ca0ab8ad2c86a5cb374396d71` · `51336a83` |
