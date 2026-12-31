# E1b responder CREATE_CHILD_SA reply rollback

**Release decision · HOLD.** The initial responder reply finding is closed after native verification and independent re-review. The provider-wide E1b gate remains open.

Codex implemented the rollback on isolated CI commit `8587d55f16e0dbc4fc84b834389cc2351bbaa764`, tree `a9fb6272bdd47a87e465342c4324c7a0e77394e5`, based on `44ae4c0`. The development checkout retains prior work. The private CI branch permits the existing native workflow to run this snapshot without merging. [Baseline finding](e1b-after-followup-key-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52655670143)

**E1b-CREATE-REPLY-KEY-ROLLBACK · Medium.** A returned seal error or synchronous provider unwind previously left the first shared secret in the live responder while its IKE SA remained ready. The responder now guards each round before KEX. During the initial round the new pending exchange begins with zero shared secrets. Failure drops the guard, wipes the unpublished slot in place and restores the count. Follow-up rounds retain earlier slots. Sealing consumes the IV before calling the provider. After the reply seals successfully, the FSM stores any new link, commits the guarded slot and advances. The owner is the IKE FSM maintainer. [Slot erasure](../../src/ike_fsm.rs#L118) · [Reply guard](../../src/ike_fsm.rs#L549) · [Rekey round](../../src/ike_fsm.rs#L2271)

The linked Rust fixture drives hybrid P-384, X25519 and ML-KEM-768 with ML-DSA-87 and AES-256-GCM. It injects an error or typed unwind after observing the provider's actual shared-secret output and before sealing the unfragmented responder reply. The host checks the original slot while the peer remains alive, confirms that failure publishes no actions and sends bidirectional ESP with the existing SA. Returned errors retry the identical request with the next nonce and complete the selected IKE or Child SA rekey. Allocation checks wrap both processing and retry. The unwind fixture ends with host abort of the exchange. Follow-up failure fixtures also run against the linked build. [Fixture](../../tests/support/followup_rollback.rs) · [Matched ELF checks](../../ci/check-reference-elf.sh)

| Gate | Result | Evidence |
|---|---|---|
| Pinned local build | PASS | Rust 1.100.0 on ARM64 macOS. `cargo fmt --all --check`, explicit Rustfmt for `ci/reference-host.rs`, shell syntax and `cargo clippy --locked --offline --all-targets -- -D warnings`. `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed 70 tests. The guarded stack fixture is ignored by the default invocation. |
| Forced software AES stack check | PASS | The guarded fixture ran separately with `RUSTFLAGS='-Dwarnings --cfg aes_backend="soft"'`. Effective ARM64 macOS budgets were 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Independent source and fixture review | PASS within scope | Read-only automated reviewer `post_kex_priority` traced first-round and follow-up cleanup and inspected the actual test assertions. |
| Matching-symbol native ARM64 | PASS | Neoverse-N2, Linux `7.0.0-1020-azure`. Both rekeys passed the original-slot wipe, old SA traffic, nonce and allocation checks. |
| Matching-symbol native AVX-512 | PASS | Intel Xeon 6975P-C, Linux `7.0.0-1018-aws`. AVX-512F and OS vector state were enabled. Both rekeys passed the same checks. |
| Independent matched-ELF re-review | PASS within scope | Read-only automated reviewer `post_kex_priority` independently matched the executable and debug artifacts and traced the compiled error and unwind paths on both targets. |

The native jobs ran Rust 1.100.0. Each downloaded production executable and debug file matched its native SHA-256. All four pairs had matching GNU build IDs and verified debug-link CRCs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64](https://github.com/1456055067/usg-ipe/actions/runs/52655670143/job/162951394030) | `fb1bd091b86d97b93fc4b1b7dede58be` · `027d1b33` | `4a37ea40e7807c49f1a662d299c1a9c2` · `50da6826` |
| [AVX-512](https://github.com/1456055067/usg-ipe/actions/runs/52655670143/job/162951394357) | `7026b0994c8e5a50b6613c40cd007658` · `13c3b2d4` | `5ad62d87ef95e33f79c63b4ee43db0c6` · `77716668` |

The independent reviewer traced ARM64's returned-error drop call at `0x4cb1c` and the unwind landing at `0x4cd74`, which invokes the same drop at `0x4cd7c`. The drop calls the original slot destructor at `0x56e04`, whose stores clear all 128 inline bytes. It restores the prior slot count at `0x56da4`. The IV increment precedes packet processing at `0x4d460`.

On AVX-512, the reviewer traced the returned-error drop call at `0x7d370` and the unwind landing at `0x7d64f`, which calls the same drop at `0x7d657`. The original inline bytes are cleared at `0x8a230–0x8a262` and the prior slot count is restored at `0x8a0de`. The IV increment precedes packet processing at `0x7dcde`. Both binaries publish the new link only after successful sealing.

This assessment covers responder failures before publication, including ordinary retry and caught unwind followed by host abort. Initiator failure paths, post-seal failures, post-unwind IKE peer reuse and certification are outside this scope. The selected-control engineering crosswalk maps SC-12 to unpublished key custody, SA-11 to lifecycle and fault tests, and SR-4 to matching ELF evidence. The relevant Power of Ten checks cover bounded storage, narrow secret scope and checked failure paths. RFC 9370 §2.2 applies to rekey rounds. RFC 7296 §2.1 applies to request and response sequencing and retransmissions. [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2) · [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.1)
