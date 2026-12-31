# E1b peer configuration ownership

**Provider-wide release decision remains HOLD.** This review covers credential ownership in `Peer::new` and `Peer::with_child_capacity` and the matching independently linked Rust hosts on native ARM64 and AVX-512 Linux.

## Finding and correction

**E1b-PEER-CONFIG-OWNERSHIP · High.** At `7db0739a`, both the reference host and the provider moved populated 640-byte `Config` values through stack buffers before returning the peer. Successful constructor paths left temporary credential bytes in retired frames. The input can hold inline signing, cookie and PPK secrets. [Baseline evidence](e1b-after-secret-constructors.md)

With the approved API change, both constructors take `Box<Config>` and the peer retains that allocation. A caller creates the box with empty credential slots before populating inline material. The reference host now generates the signing key directly into the boxed field and fills the cookie and PPK fields there. Allocation occurs during initialization. Negotiation and rekey still use the existing in-place paths. Caller copies made before credentials are placed in the box are outside the revised handoff. [Peer constructors](../../src/ike_fsm.rs#L771) · [Caller setup](../../tests/tunnel.rs#L26)

## Snapshot and verification

Codex implemented commit `c31a6f78ccf635aba74f9ec23ab133edd000e782`, tree `a094a37ec60456c207ad1aedf184fd6b8917b38c`. The local staged tree matched the CI tree. The development workspace retains earlier changes. The independent read-only automated reviewer is `peer_config_final`. Both native builds used Rust 1.100.0. The first x86 runner passed the credential fixture but lacked exposed AVX-512F state. The failed job was rerun on a qualifying runner with the same source revision. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52536578037/attempts/2)

| Native runner | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `b26aaf0be9748f11cb39208c724f4952` · `e459ef0e` | `0f7c66b0d55ead4ec1a28009b1e5e36f` · `059036b4` |
| x86-64 Xeon Platinum 8370C with AVX-512F and OS vector state | `b87ab50b717432cd36d72b3c6462fa04` · `80382ca3` | `c8b1a88d91b1ce9649dd95c856096925` · `c7f9afd8` |

| Gate | Result | Evidence |
|---|---|---|
| Local checks and allocation regressions | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The 64 passes include zero allocations in hybrid negotiation and both rekeys. The separate guarded fixture with software AES forced passed at effective stack budgets of 556 KiB for negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| External peer lifecycle | PASS | The host watches the original configuration address and the three initialized inline credential ranges. Both native jobs passed success and peer drop, validation rejection, and a typed unwind from the provider destructor during rejection for each constructor. The explicit-capacity constructor also passed an overflowing reservation. The CI host's allocator hook verified zero bytes before glibc freed the original allocation. The host lifecycle, rollback, and OS-context probes passed as well. [Rust fixture](../../ci/peer_config.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52536578037/job/162543302751) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52536578037/job/162544384386) |
| Matching ELF and independent erasure review | PASS | The reviewer independently matched all four ELF/debug pairs by architecture, build ID and debug-link CRC, and recomputed all eight SHA-256 digests against the native manifests. The caller and provider transfer only the original box pointer. The matching instructions, unwind tables and zero-before-free witness establish cleanup for the scoped exits. |

## Independent instruction trace

On ARM64 the host sends the box pointer in `x0` at `0x11240` or `0x11248`. The provider saves that pointer at `0x4bb04` and stores it unmodified into the returned peer at `0x4c150`. The host lifecycle's copy of the configuration template at `0xa5dc` precedes writes to the inline credential slots. Ordinary peer destruction calls box drop from `0x9788`. The provider uses the same box drop for rejection at `0x4baf8` and in unwind paths at `0x4c3a8` and `0x4c408`. Its ordinary drop calls for all three `Secret` fields precede deallocation at `0x458e4`. The provider destructor's panic takes the cleanup that frees the box at `0x459b4` before resuming unwind.

On AVX-512, the host branches to the two constructors at `0x18cc9` and `0x18cd9` with the original pointer in `rsi`. The provider saves it at `0x7af5f` and writes it into the returned peer at `0x7b699`. The host's peer drop takes the same pointer through the configuration drop and free at `0x168f0` and `0x168f8`. Provider rejection reaches the box drop at `0x7af40`, and constructor unwind reaches it at `0x7b955` and `0x7b9c2`. The provider's ordinary drop clears signing, PPK and cookie storage before freeing the box at `0x72e55`. A panic from the provider destructor reaches the three field cleanups and frees the box at `0x72f1f` before resuming unwind.

The native verdict resolves the credential-copy finding for callers that populate credentials in the original box. It covers synchronous unwind, rejection, reservation failure and peer destruction. Process abort and caller copies made before boxing are outside this evidence.

SC-12 maps to credential ownership and destruction, SA-11 to the native verification, and SR-4 to artifact identity. The applicable Power of Ten checks cover allocation after initialization, limiting secret scope, handling errors and warning-free builds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
