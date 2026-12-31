# E1b retirement of the IKE_AUTH transcript

**Release decision · HOLD**

Codex implemented E1b-INTAUTH-RETIREMENT in isolated CI commit `daad40777b6c4105ed1d4c3ce63f7d8097f8c4ce`, tree `08abe034df50501eec21bbc1323ee68fdb84bd86`. The earlier independent review verified stable ownership and destruction of this allocation. This review covers when the FSM clears it. [Prior ownership review](e1b-intauth-ownership.md) · [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52634524653)

Before this change, the FSM retained the final key-derived transcript after IKE_AUTH until IKE rekey, close or drop. The IKE FSM now clears the original slots before transitioning out of a completed IKE_AUTH. A responder retains the transcript while Child installation and activation are pending. If it rejects the Child, it signs, seals and caches the protected rejection before clearing the transcript. Retransmission uses the cached response. A successful activation retires the transcript on both peers. An initiator with a local Child install or activation failure clears before the IKE deletion request. Authentication failure that closes the peer clears through the existing close path. A provider or sealing failure before a response is committed can leave the exchange pending. [FSM](../../src/ike_fsm.rs)

| Gate | Result | Evidence |
|---|---|---|
| Locked local build | PASS | `cargo fmt --all --check`, `rustfmt --edition 2024 --check ci/reference-host.rs`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. ARM64 macOS with Rust 1.100.0. 67 passed and the guarded stack fixture was ignored by default. |
| Authentication and allocation regression | PASS locally | Hybrid fragmented IKE_AUTH preserves authenticated policy, responder install and responder activation rejection. Both peers record the expected Child rejection and remain established through an encrypted ping. The fixed-buffer fixture counts allocations through all those paths. The existing success fixture covers negotiation and both rekeys without allocations. [Linked fixture](../../tests/tunnel.rs) |
| Native linked behavior | PASS on both targets | The linked host passed the counted success lifecycle and all three authenticated rejection cases. AArch64 Neoverse-N2 and x86-64 EPYC 9V74 used Linux `7.0.0-1020-azure` and Rust 1.100.0. The x86 host confirmed AVX-512F and OS vector state. |
| Independent E1b re-review | PASS for terminal IntAuth retirement | Read-only automated reviewer `post_kex_priority` independently matched artifacts and traced the ordering and physical erasure on both targets. |
| Provider-wide release | HOLD | This result closes the scoped terminal IKE_AUTH retirement finding. It supplies no provider-wide release sign-off. |

## Native artifact identity

The audit matched four host/provider ELF and debug pairs by build ID and debug-link CRC and recomputed all eight SHA-256 digests against their CI logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64](https://github.com/1456055067/usg-ipe/actions/runs/52634524653/job/162880881951) | `9d7b7a7ddc859c41efea11215e79eeec` · `8e1d0d2a` | `e2c39e6831ccf017b6c4cd2fa7aa26e2` · `1113eb1a` |
| [AVX-512](https://github.com/1456055067/usg-ipe/actions/runs/52634524653/job/162880882233) | `76d6955c22d858cd55183d09c77d9fb9` · `db0e2436` | `fbd7e3b8279117078eea034adc90185a` · `3be0f11a` |

| Linked path | ARM64 | AVX-512 |
|---|---|---|
| Authenticated Child rejection | Calls `send_auth` at `0x4d154`, seals at `0x55114`, caches through `0x4cb3c`, then drops the original transcript slots and resets 584 bytes at `0x4d3dc`. | Calls `send_auth` at `0x7d70f`, seals at `0x879a7`, caches through `0x7ced5`, then calls clear at `0x7e1d2`. |
| Successful IKE_AUTH activation | Exchange 35 reaches clear at `0x520ac` before Ready. | Exchange 35 reaches clear at `0x839e2` before Ready. |
| Initiator Child install failure | Clears at `0x529c4` before starting IKE deletion. | Clears at `0x84492` before starting IKE deletion. |

The reviewer traced the clear to original-slot destruction and a full reset of the existing transcript allocation. The fixture checks authenticated rejection, successful negotiation and continued operation. The emitted instructions establish physical erasure. Cache reuse for duplicate AUTH requests was reviewed in source. The fixture did not inject a duplicate AUTH request after the final outcome.

The responder must authenticate Child-only errors while leaving the authenticated IKE SA usable under RFC 7296 §2.21.2. The RFC 9242 transcript remains available to construct that authenticated response. The engineering crosswalk covers SC-12 for timely erasure of key-derived state, SA-11 for lifecycle tests and SR-4 for ELF and symbol identity. Power of Ten checks cover fixed transcript storage and allocation before negotiation.
