# Provider-wide E1b after schedule KEX input sign-off

**Decision: HOLD.** The next review target is movement of a populated public `IntAuth` value. This is a key-derived transcript owner. Current evidence establishes a reachable ownership pattern and a native coverage gap, not a confirmed residual compiler copy.

## Scope and snapshot

Assessment date: 2026-12-29 UTC. Codex performed this read-only prioritization. The latest signed-off implementation is `b97ecd31208c3b3b8f829b44c963cae82bea8771`, tree `a580c2b74bf64e1f3126492cf6175fdf86985c0b`, built in [native CI run 52625189875](https://github.com/1456055067/usg-ipe/actions/runs/52625189875). The staged source tree and matching ELF/debug pairs were available locally. The development workspace is dirty and was not treated as a new production artifact. Native CI used Rust 1.100.0, ARM64 Neoverse-N2 and x86-64 EPYC 9V74 with AVX-512F and OS vector state. No production source or CI workflow changed in this assessment.

The existing independent `kex_inputs_final` review passed `Schedule::child` and `Schedule::rekey` on both targets, including inline KEX inputs, normal return, rejection and typed unwind. [Schedule input evidence](e1b-schedule-kex-inputs.md)

## Finding and next acceptance gate

**E1b-INTAUTH-OWNERSHIP · High potential impact, BLOCKED on native emitted-code evidence.** `IntAuth` is public and stores two generations of two `Secret` values inline. `IntAuth::record` directs PRF output into the next inline generation and then advances `current`. An external Rust host can move a populated `IntAuth` by value. This recreates the ownership boundary that previously left stale bytes when a populated `Peer` or KEX input was moved. The internal FSM's `IntAuth` is protected by its stable boxed `PeerState`; that does not establish safety for external `IntAuth` callers. [Transcript owner](../../src/schedule.rs#L249) · [Record](../../src/schedule.rs#L270) · [Live peer evidence](e1b-live-peer-relocation.md)

The native `IntAuth::signed` fixture constructs a default, unrecorded owner. The codec test records two intermediate exchanges and checks transcript behavior, but does not move the live owner or inspect its retired storage. The current native evidence therefore does not prove a surviving copy or erasure for a public host move. [Native signed-octets fixture](../../ci/ppk.rs#L165) · [Transcript test](../../tests/codec.rs#L106)

The API and host owners should construct `IntAuth` in stable storage before the first `record`, or provide an ownership design that keeps a populated owner from being relocated. Acceptance requires an external Rust fixture that records both directions under SHA-384 and SHA-512, moves the live owner through supported host patterns, and checks original memory on normal return, rejection, caught unwind and drop. Cover multiple generations and signed use after the move. Inspect matching-symbol ARM64 and AVX-512 Linux instructions, build IDs and debug CRCs. Then rerun the locked gates, transcript known answers, allocation checks and both rekeys, and obtain independent remediation re-review. No API change is authorized by this prioritization alone.

## Gates and limitations

| Gate | Result | Evidence |
|---|---|---|
| Prior public schedule KEX wrappers | PASS within scope | Independent native sign-off on the pinned CI artifacts. [Review](e1b-schedule-kex-inputs.md) |
| Local pinned-source build | PASS | `cargo fmt --all --check`; `cargo clippy --locked --offline --all-targets -- -D warnings`; `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. Release suite: 66 passed, one guarded stack fixture ignored by default. |
| Public live `IntAuth` relocation | BLOCKED | Native fixture and emitted-code review are absent. No copied residue is claimed. |
| Provider-wide E1b | BLOCKED | Reconcile this public owner and other reachable provider/host paths against the scoped native evidence. |
| Release | HOLD | Provider-wide sign-off and separate release gates remain outstanding. |

An independent read-only automated reviewer, `post_kex_priority`, examined the same ownership and fixture boundary. Its assessment supports review of the public live transcript owner and does not claim a proven native spill. No human sign-off was obtained. The local build and the prior schedule review do not close this new boundary.

This target maps to NIST SP 800-53 Rev. 5 SC-12 for key-derived state custody, SA-11 for native fault/lifecycle tests, and SR-4 for artifact identity. The Power of Ten Rust mapping applies to explicit secret scope, move boundaries and bounded transcript generations. This is a selected-control engineering crosswalk, not a formal 800-53 assessment. [NIST catalog](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)
