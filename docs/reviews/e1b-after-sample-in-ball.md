# Provider-wide E1b after SampleInBall

**Release decision remains HOLD.** The next blocker is erasure evidence in the deployed host binary. Start where the host receives Child SA key material through `Peer::handle_with` and passes it into its concrete `Plane::stage` call. Existing evidence covers the packaged provider and the lifecycle test host. The callback and the selected `Plane<P>` can be compiled into each deployment host. [Host integration contract](../../README.md#host-transaction-contract) · [Rekey scope](e1b-prf-rekey-owners.md#verification)

## Snapshot and evidence

The isolated production checkout was clean at `ad9e7db692aa8248ca9fd482eb8b1ed30bb2807c` (tree `f1a34a752738c99b217613b598bf5d592efdf028`). The development workspace already contains prior implementation and review files. Codex reconciled the prior sign-offs, current source and production package scope using Git and source searches. No production code changed during this assessment.

Read-only automated reviewer `coverage_priority` independently confirmed the priority by comparing the documented host contract and lifecycle tests with the linked provider probe and rekey review. Implementation approval for the host path remains blocked on deployment artifacts.

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite passed 62 tests, with one separately run stack fixture ignored by default. Native provider packages used Rust 1.100.0 and matching ARM64 and x86-64 Linux symbols. The lifecycle suite checks the test host's Child and IKE rekeys and packet traffic. [Native provider CI](https://github.com/1456055067/usg-ipe/actions/runs/52451894438) · [Lifecycle tests](../../tests/tunnel.rs)

| Gate | Status | Evidence |
|---|---|---|
| ML-DSA-65/87 SampleInBall | PASS within scope | Exact ARM64 and AVX-512 ELF re-review, native accepted and rejected draws, and linked Rust unwind cleanup. [Sampler review](e1b-ml-dsa-sample-in-ball.md) |
| E1b-HOST-KEY-HANDOFF | BLOCKED on evidence | The library evidence covers concrete packaged entry points. The test host exercises the generic delivery API. Exact production host instructions, callback, secret ownership and cleanup remain unverified. No new surviving copy was established. |
| E1b-HOST-API-SCOPE | BLOCKED on evidence | Determine whether the deployed host reaches the public by-value `Schedule::mix_ppk` convenience API with inline keys. The library's IKE FSM uses its in-place path. If the host reaches the convenience API, trace it as a separate transfer. [Schedule API](../../src/schedule.rs#L138) |
| E1b-OS-CONTEXT | BLOCKED on evidence | Obtain a deployment-specific disposition for secret data captured in asynchronous OS contexts. Synchronous Rust unwind evidence covers a different execution boundary. [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory) |

## Acceptance

The deployment owner identifies the actual IKE callback, concrete provider type and ESP installation path for each Linux target. CI retains the host and provider artifacts with matching symbols and their link and toolchain identity. An independent reviewer traces Child SA keys through installation, activation rejection or rollback, rekey and deletion, and applicable Rust unwind around the host callback. The reviewer checks the actual owners, compiler copies and registers and ties conclusions to the deployed artifacts. Classify other public API paths by deployment reachability, then define and verify the separate asynchronous OS context requirement. [IKE delivery](../../src/ike_fsm.rs#L928) · [ESP data plane](../../src/esp_dataplane.rs#L282)

The selected engineering controls are SC-12 for key destruction and ownership, SA-11 for independent verification and SR-4 for matching deployed evidence. Narrow secret lifetimes and visible ownership transfers are the relevant Power of Ten checks for this gate. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
