# Provider-wide E1b after peer configuration sign-off

**Release decision remains HOLD.** The next blocker is Child SA KEYMAT in the owned action route from `Peer::handle` to `Plane::apply`. The compiled install branch leaves the original inline key bytes behind when it moves KEYMAT into a temporary owner. Direct `Plane::install` shares the source ownership path and needs its own native evidence.

## Snapshot and method

This review inspected commit `c31a6f78ccf635aba74f9ec23ab133edd000e782` and local staged tree `a094a37ec60456c207ad1aedf184fd6b8917b38c`. The native artifact pairs are ARM64 Neoverse-N2 from attempt 1 and AVX-512 Xeon Platinum 8370C from attempt 2, built with Rust 1.100.0. Codex inspected the source and host symbols and disassembly. Read-only automated reviewer `after_peer_priority` separately traced the native install branches. No production code changed, and no new owned-action native fixture ran during this assessment. [Artifact identities](e1b-peer-config.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed on the matching staged tree, with 64 passing tests and one ignored guarded stack fixture.

## Finding and acceptance

**E1b-OWNED-CHILD-KEYMAT · High.** `Peer::handle` fills the `Secret` in the owned `Action::InstallChildSa` inline. `Plane::apply` consumes the action and `insert_owned` extracts that `Secret`. In the compiled reference-host implementation, the install branch copies the inline owner to a temporary and only wipes the temporary on ordinary return, leaving KEYMAT in the moved-from action slot. Reusing or retiring the source slot can leave recoverable traffic-key material outside its wiping owner. The interoperability example uses the owned API and can also queue these actions. [Producer](../../src/ike_fsm.rs#L906) · [Consumer](../../src/esp_dataplane.rs#L318) · [Interop caller](../../examples/ike_interop.rs#L194)

| Target | Observed install path in the matching host ELF |
|---|---|
| ARM64 | Instructions at `0x149e4`–`0x14a40` stage the owner at `sp`. The temporary cleanup begins at `0x14a70`. The original inline variant skips action drop at `0x14b34`–`0x14b44`. |
| AVX-512 | The copy at `0x1ccba` moves the 144-byte owner to `rsp+0x58`. The temporary cleanup begins at `0x1cd6c`. The original inline variant skips action drop at `0x1cdee`–`0x1cdf8`. |

Debug information places the inline bytes at offset `0x10` within the action's 144-byte `Secret` owner. The reviewer also traced the generated insertion unwind landing pads. ARM64 at `0x14bd4` and x86-64 at `0x1cf0e` drop the temporary while the following branch skips the original inline variant. This evidence comes from the linked instructions. The reference lifecycle stages installs through `Plane::stage` and only drives `Plane::apply` for activation and deletion.

Audit the whole owned handoff through external action queues, `Plane::apply`, and direct `Plane::install`. The provider and host-integration owners must keep populated inline KEYMAT out of by-value moves or erase transfers in the original slots. Acceptance requires matching-symbol reviews on both native targets with synthetic KEYMAT. Exercise installation, rejection, unwind, rekey, activation rollback, deletion and drop. Retain the zero-allocation checks for `handle_with` and `Plane::stage`. Independent remediation re-review is pending.

| Gate | Result | Evidence |
|---|---|---|
| Peer credential configuration | PASS | Earlier independent review covered the boxed configuration, rejection, unwind and destruction. [Peer configuration audit](e1b-peer-config.md) |
| Borrowed KEYMAT delivery | PASS within prior scope | The `handle_with` and `Plane::stage` review traced the original owner and the SAD installation. [Borrowed handoff review](e1b-host-keymat-handoff.md) |
| Owned action KEYMAT | FAIL | Retained source bytes on ordinary return in the compiled install branch. |
| Direct installation and full owned lifecycle | BLOCKED | Requires its own external fixture and matching-symbol re-review. |

SC-12 maps to traffic key custody and destruction, SA-11 to independent lifecycle verification and SR-4 to matching evidence to binaries. Applicable Power of Ten checks cover secret scope and allocation after initialization. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
