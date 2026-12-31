# Provider-wide E1b after the secret constructor review

**Release decision remains HOLD.** The next blocker is credential ownership in `Peer::new` and `Peer::with_child_capacity`. Both native providers leave copies of a by-value `Config` in retired stack storage after successful construction.

## Snapshot and evidence

This review inspected clean staged tree `85f18c96192d7c08fc86772bbf85d2f9fcd2c160`, matching CI commit `7db0739ad3390fc470838ca608b15d2f8e6c4fba`. The scope was the existing Rust 1.100.0 native Linux CI pairs on ARM64 Neoverse-N2 and AVX-512 EPYC 9V45. Codex traced the exports, call sites and copies using `llvm-nm`, `llvm-objdump` and `llvm-readelf`. Read-only automated reviewer `after_ctor_priority` independently confirmed the finding. No production code changed. [Matching artifacts](e1b-secret-constructors.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --release --locked --offline` passed on the isolated staged tree. Release tests reported 64 passes and one ignored stack fixture. No new native tests ran for this prioritization.

## Finding and acceptance

**E1b-PEER-CONFIG-OWNERSHIP · High.** `Peer::new` forwards `Config` to `Peer::with_child_capacity`, which takes it by value. Public fields can hold inline signing, cookie and optional PPK secrets. The reference host already generates a signing key with `RustCrypto::signing_key_into` and moves its inline owner into `Config`. A live peer can therefore have a valid wiping owner while stale copies of long-lived credentials remain in the retired constructor frame. [Peer constructors](../../src/ike_fsm.rs#L771) · [Reference fixture](../../tests/tunnel.rs#L1097)

Matching DWARF on both architectures places the signing key at configuration offset `0x0`, the cookie key at `0x90`, and the optional PPK at `0x120`, within the ranges copied below. The observed failure covers successful construction. Rejection and unwind remain verification targets.

| Target | Observed success path |
|---|---|
| ARM64 | `0x4bcc0` copies the 640-byte configuration to `sp+0x1dc8`. `0x4be8c` copies it again to `sp+0xc88`. `0x4c008` copies the assembled result buffer into the return owner. The frame retires at `0x4c09c`–`0x4c0bc` without wiping the configuration copies. |
| AVX-512 | `0x7b14e` copies the 640-byte configuration to `rsp+0x350`. `0x7b3de` copies it again to `rsp+0x1a88`. `0x7b535` copies the assembled result buffer into the return owner. The success epilogue retires the frame without wiping either copy. |

The peer API owner must eliminate moves of populated inline credentials before and during construction. Acceptance requires an external Rust fixture with inline signing, cookie and PPK material, plus matching-symbol review on both native architectures for successful construction, validation or reservation failure, synchronous unwind and peer destruction. Recheck allocation-free negotiation and rekeys. Preserve API compatibility unless a change is explicitly approved. Independent remediation re-review remains pending.

| Gate | Result | Evidence |
|---|---|---|
| Public secret constructors and signed octets | PASS | Existing independent sign-off covers the reviewed constructor and transcript paths. [Constructor audit](e1b-secret-constructors.md) |
| Peer configuration ownership | FAIL | Confirmed retained configuration copies in both native providers. |
| Remaining supported exports | BLOCKED | The owned `Peer::handle` and `Plane::apply` or `Plane::install` KEYMAT route still needs its own evidence. The previous `handle_with` and `Plane::stage` review covered borrowed delivery. [Host KEYMAT handoff](e1b-host-keymat-handoff.md) |

SC-12 maps to credential custody, SA-11 to verifying lifecycle paths and SR-4 to artifact identity. Relevant Power of Ten checks cover limiting secret scope, handling constructor outcomes and enforcing warning-free builds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
