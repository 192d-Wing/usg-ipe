# E1b relocation of live IKE peers

**Provider-wide release decision remains HOLD.** This review covers moves of a public `Peer` with live IKE key material on the native ARM64 and AVX-512 Linux CI profiles.

## Finding and correction

**E1b-LIVE-PEER-RELOCATION · High.** At `a1ac10dc`, external Rust code could move a live 13,136-byte `Peer` and leave old inline key bytes behind. Both target compiler outputs for `Box::new(peer)` copied the entire aggregate. The native debug files placed the active session, successor, pending exchange secrets and unmixed PPK inside that range. [Baseline evidence](e1b-after-ike-nonce-salt.md)

`Peer` now owns one private `Box<PeerState>` allocated at initialization. The active session, pending exchange, successor and unmixed owners remain in that allocation. Moving the public handle transfers its pointer. Host code cannot take the private state out. Public methods retain their signatures and operate by borrowing the existing state. The preexisting boxed configuration continues to own signing, cookie and PPK credentials. [Peer ownership](../../src/ike_fsm.rs#L750)

## Snapshot and verification

Codex implemented commit `6b3e55db6edcbf7c4869dabfa64cbf471025a8ff`, tree `14f65c47f74fc849b6632fbb3f2970925936e3ec`. The isolated staged tree matched the CI tree. The development workspace retains earlier changes. The separate read-only automated reviewer is `live_peer_final`. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52617764624)

| Gate | Result | Evidence |
|---|---|---|
| Local checks and allocations | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 66 passes and one guarded fixture run separately. The new relocation test and original allocation tests passed. With software AES forced, the guarded fixture passed at effective budgets of 556 KiB for negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| Native external relocation | PASS | Both external hosts moved both handles into new slots after the initial KEX command and between packet flights, including the established transition and both rekeys. They rejected a staged Child replacement, verified the prior ESP path, then completed both rekeys and closed the peers. Moves and exchange events ran inside the allocation counter. [Host fixture](../../ci/reference-host.rs) · [Lifecycle fixture](../../tests/tunnel.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52617764624/job/162824190635) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52617764624/job/162824191117) |
| Matching ELF and independent E1b re-review | PASS | The reviewer matched all four ELF/debug pairs by architecture, build ID and debug-link CRC and recomputed all eight SHA-256 digests. Both builds describe an eight-byte public `Peer` and a private state allocation. The linked instructions establish pointer-only moves and destruction of original key owners before deallocation. |

Both native runs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The native logs record SHA-256 digests for the four files per architecture.

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-V3 | `1b2a752d9def4c68fe77dfd50508d99c` · `662bd135` | `579fbf90939524b6befd766bb7d87aac` · `1deaf095` |
| x86-64 EPYC 9V74 with AVX-512F and OS vector state | `b16cf1be273052c725939618c0b1bfd1` · `96eae72b` | `137f578034d745f04e964b45a604d662` · `e629e0e9` |

The external helper stores only the box pointer at `0x248cc` on ARM64 and `0x3cadd` on x86-64. Both linked destructors drop successor and active keys, transcript, private and pending exchange owners, and unmixed keys before freeing the original box at `0x21f94` on ARM64 and `0x39cef` on x86-64. The unwind cleanup deallocates at `0x220dc` and `0x39e50` respectively before resuming unwind. The runtime fixture exercises live relocation and normal teardown. The relocation helper's unwind edge is verified from the linked instructions.

SC-12 maps to IKE secret custody, SA-11 to lifecycle verification, and SR-4 to artifact identity. Applicable Power of Ten checks cover limiting secret scope and allocating state before the exchange. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
