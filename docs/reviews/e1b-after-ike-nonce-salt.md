# Provider-wide E1b after IKE nonce scratch sign-off

**Release decision remains HOLD.** The next blocker is moving a live public `Peer` after it acquires inline IKE keying material. Its boxed configuration protects credential storage. The session and in-progress exchange still keep secrets inside the movable peer value.

## Snapshot and checks

The review used commit `a1ac10dc03620f8a6f148f4e4fe53e2e649084cb`, matching isolated staged tree `71fb86f60ba965705d5f2f7bfcf5c13d1832b0c7`, and the Rust 1.100.0 native artifact pairs on ARM64 Neoverse-N2 and AVX-512 EPYC 9V45. The separate read-only automated reviewer is `post_nonce_priority`. Codex inspected source and matching DWARF, and compiled a small external relocation caller against the pinned Rust API. The development workspace retains earlier changes. No production code changed and no new native CI run was requested for this prioritization. [Native artifact identities](e1b-ike-nonce-salt.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed, with 65 passing tests and one guarded stack fixture ignored by default.

## Finding and acceptance

**E1b-LIVE-PEER-RELOCATION · High.** `Peer` is a public by-value Rust type. The active `Session` and successor use inline `Keys`. The peer also contains pending exchange secrets, a private key-exchange owner, intermediate transcript state and unmixed PPK keys. The public methods accept `&mut self`, so callers can move the peer after these fields are populated. The nonce and boxed-credential reviews exercised stationary live peers. [Peer storage](../../src/ike_fsm.rs#L748) · [Session and successor](../../src/ike_fsm.rs#L518) · [Boxed configuration review](e1b-peer-config.md)

Both exact Linux provider debug files report `Peer` size `0x3350`. The independent reviewer verified that the copy range includes active session state at `0x0c78`, pending exchange state at `0x13b8`, the successor at `0x1b38`, the private exchange owner at `0x1e18` and unmixed keys at `0x1ea8`. The production key schedule populates those owners through in-place writes. [Inline key copies](../../src/schedule.rs#L35)

A standalone external caller `fn relocate_peer(source: Peer) -> Box<Peer> { Box::new(source) }` was compiled with Rust 1.100.0, `-C opt-level=3` and `--emit=asm` for `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`. Both successful branches tail-call `memcpy` over all 13,136 bytes without clearing the source. The sampled ARM64 macOS compilation behaves the same way. The native CI artifacts establish type layout, and the local compiler output establishes a concrete copy in the sampled caller. No native fixture relocated a populated peer or sampled retired stack bytes during this assessment.

The peer API owner must keep populated live secret state in stable wiping storage across supported moves, or enforce an API boundary that prevents live moves. An initialization-time stable owner should preserve allocation-free negotiation and rekey. Acceptance requires external matching-symbol ARM64 and AVX-512 tests that move a live peer after negotiation and during key exchange and rekey. Verify original-owner erasure on rejection, unwind, close and drop, and rerun the allocation and stack budgets. The remediation re-review is pending.

| Gate | Result | Evidence |
|---|---|---|
| IKE AEAD nonce scratch | PASS | Prior independent review verified seal/open cleanup on success, error and unwind. [Nonce scratch audit](e1b-ike-nonce-salt.md) |
| Live peer ownership | FAIL for sampled caller, BLOCKED for native lifecycle evidence | The sampled caller emits a whole-object transfer. The native CI host currently moves peers before key acquisition and verifies stationary live paths. |
| Remaining schedule wrapper coverage | BLOCKED | External `Schedule::rekey` and `Schedule::child` callers that assemble inline `Vec<Secret>` inputs still need a documented ownership contract and matching-build evidence. No new callee spill was established for these wrappers. [Prior rekey scope](e1b-prf-rekey-owners.md#verification) |

SC-12 maps to session-key custody, SA-11 to lifecycle verification, and SR-4 to binding evidence to the reviewed binaries. Applicable Power of Ten checks cover limiting secret scope and allocations after initialization. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
