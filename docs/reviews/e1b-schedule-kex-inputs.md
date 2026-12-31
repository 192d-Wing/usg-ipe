# E1b public schedule KEX input ownership

**Provider-wide release decision remains HOLD.** This review covers the public `Schedule::child` and `Schedule::rekey` input handoff on native ARM64 and AVX-512 Linux CI.

## Finding and correction

**E1b-SCHEDULE-INPUT-OWNERSHIP · High.** At `6b3e55db`, an external Rust caller could write a shared secret into a stack-local inline `Secret` and move that owner through `vec![shared]` into a schedule call. Both Linux target compiler outputs retained the original stack slot. The provider wiped the received vector elements. [Baseline evidence](e1b-after-live-peer.md)

The approved public wrappers now take `KexInputs`, a fixed boxed slice with room for up to eight `Secret` slots. Callers allocate empty slots and pass a mutable borrow of each slot directly to their KEX provider. The wrappers consume only box metadata, borrow the original slot contents for derivation, and destroy the original owners on return or synchronous unwind. The FSM retains its preallocated borrowed slices and caller-owned outputs. A host that independently moves a previously populated inline `Secret` into a slot still owns that earlier transfer. [Public schedule API](../../src/schedule.rs)

## Snapshot and verification

Codex implemented `b97ecd31208c3b3b8f829b44c963cae82bea8771`, tree `a580c2b74bf64e1f3126492cf6175fdf86985c0b`, verified against the isolated staged tree. The development workspace retains earlier changes. The separate read-only automated reviewer is `kex_inputs_final`. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52625189875)

| Gate | Result | Evidence |
|---|---|---|
| Local checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 66 passes and one guarded stack fixture run separately. Negotiation and both FSM rekeys used zero allocations and passed their 556, 172 and 108 KiB stack budgets with software AES forced. |
| Native external input ownership | PASS | Both hosts filled a slot directly through P-384 KEX, covered heap-backed inputs, and verified erasure of initialized bytes at their original addresses immediately before free. Both operations exercised SHA-384 and SHA-512, success, empty-slot rejection, a short provider result and a typed caught unwind after an expansion block. Success additionally checked erasure of Child KEYMAT or `SK_d` before release. [Native fixture](../../ci/schedule_inputs.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52625189875/job/162849385784) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52625189875/job/162849386487) |
| Rekey known answers | PASS | Both jobs passed all four linked RFC-based expected outcomes, now with directly populated inline slots. The independent reviewer recomputed those outputs with local HMAC and PRF+ and matched the expected bytes. [Known-answer fixture](../../ci/linked-provider-check.rs) |
| Matching ELF and independent E1b review | PASS | The reviewer matched all four ELF/debug pairs by architecture, build ID and debug-link CRC and recomputed all eight SHA-256 digests. Both instruction traces confirmed direct writes to the original slot, metadata-only transfer and original-owner cleanup on return and unwind. |

Both native jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The native artifact logs record the SHA-256 digests for all four files per platform.

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `46c142575c8bbcd85b4305bc20bf7bb2` · `b08ff3a9` | `3c5db8b33738ee3b88cb031cbfa00f3f` · `bf680822` |
| x86-64 EPYC 9V74 with AVX-512F and OS vector state | `17a7195755410dede21a2fb8ffc4752a` · `e7cd4537` | `2c660f72c7493994b00c4a7dd70840d0` · `836aefe4` |

The host passes the original allocation as the `finish_into` destination at `0x3406c` on ARM64 and `0x4fb48` on x86-64. On ARM64, wrapper unwind reaches the original owner drop at `0x6866c` and `0x6886c`. The x86-64 equivalents are `0xaab96` and `0xaaf6b`. The runtime witness confirms original input erasure for all exercised outcomes.

SC-12 maps to KEX secret custody, SA-11 to lifecycle and fault verification, and SR-4 to artifact identity. Applicable Power of Ten checks cover the explicit slot bound and allocation before key acquisition. The watcher is isolated to synthetic CI data and logs only its verdict. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
