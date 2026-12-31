# E1b additional key exchange link validation

**Release decision · HOLD.** Independent E1b re-review passed for the link-validation fix at `1efb3c8`. Provider-wide E1b remains open.

Codex implemented the change on private CI commit `1efb3c8bdd4f70fca9c5ff132b00f2dbd096753d`, tree `cd754842cd32575aa38023de870682dd7d7a8731`, based on `f327a5a`. The development checkout retains earlier work. [Prior finding](e1b-after-followup-request-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52667879654)

**E1b-REKEY-RESPONSE-VALIDATION · Medium.** The initiator now checks the presence and uniqueness of ADDITIONAL_KEY_EXCHANGE before consuming its private KEX key or committing a shared secret. It borrows the validated link for the next request. A rejected response leaves the current private key, prior completed shared slots, message ID, cached request and retry timer available. No new action is emitted. The IKE FSM maintainer owns this change. [Exchange ordering](../../src/ike_fsm.rs#L2298)

The linked fixture uses actual hybrid rekey traffic with P-384, ML-KEM-768 and X25519, ML-DSA-87 authentication and AES-256-GCM protection. It modifies authenticated decrypted response plaintext in the local provider fixture to present missing or duplicate links in CREATE_CHILD_SA and first IKE_FOLLOWUP_KE responses. The reference host checks zero KEX calls on rejection, plaintext cleanup, retransmission of the same request, bidirectional ESP on the old SA, successful processing of the valid response, completion of both IKE and Child SA rekeys and zero allocations. A separate unit fixture checks an unexpected link in the final response and retention of the private key. The latter fixture does not exercise the linked native host. [Linked fixture](../../tests/support/followup_rollback.rs) · [Final response fixture](../../src/ike_fsm.rs#L2750)

| Gate | Result | Evidence |
|---|---|---|
| Local build | PASS | Rust 1.100.0 on ARM64 macOS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 74 tests passed and one stack fixture was ignored by default. |
| Native ARM64 and AVX-512 | PASS within exercised scope | Both native linked hosts passed the link rejection fixture, old SA traffic and allocation-free recovery. Exact ELF and debug pairs matched the build logs. |
| Independent read-only review | PASS within scope | `message_id_review`, the same reviewer who passed the Message ID exhaustion fix, confirmed validation precedes KEX, checked the actual fixture assertions, and independently matched all four host and provider ELF/debug pairs against the original native logs. Earlier attempts produced no assessment. |

The test's injected plaintext is synthetic and follows a successful AEAD open inside the reference provider. It does not constitute an independent interoperability oracle. Message-ID exhaustion remains a separate finding. The selected NIST SP 800-53 Rev. 5 engineering crosswalk maps SC-12 to pending key custody, SA-11 to negative exchange tests, and SR-4 to artifact identity. Relevant Power of Ten checks cover bounded key storage and validated state transitions. RFC 9370 §2.2.4 requires the initiator to echo the responder's link when another key exchange follows. [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4)

Both native jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The AVX-512 runner confirmed AVX-512F and OS vector state. All four ELF/debug pairs matched by GNU build ID and debug-link CRC, and all eight SHA-256 digests matched native logs.

The reviewer traced the rejection branches in the matching provider ELFs. On ARM64 the duplicate and presence checks at `0x4ccf0` and `0x4cd28` bypass the KEX call at `0x4cd38`. On AVX-512 the checks at `0x7dd24` and `0x7dd7d` bypass the KEX call at `0x7de52` when validation fails.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52667879654/job/162991735927) | `5dab28d998b967235a4029ecb831427c` · `aee062a1` | `21508834667c55dbb1920d26b3593e24` · `d7a80ca3` |
| [AVX-512 EPYC 9V45](https://github.com/1456055067/usg-ipe/actions/runs/52667879654/job/162991736304) | `603a39bb883243adc448239f1d648787` · `ba8638c3` | `8aa9b56d514d594dd91fb3544b13f4c4` · `ff41bf2d` |

## Next engineering gate

The clean snapshot passed the repeat formatting, locked Clippy and locked release tests with 74 passing and one guarded stack fixture ignored. Both native packages passed a repeat identity check.

Message ID exhaustion was a separate finding on this snapshot. It was fixed and independently re-reviewed at `86a3c59`. [Message ID exhaustion sign-off](e1b-message-id-exhaustion.md)
