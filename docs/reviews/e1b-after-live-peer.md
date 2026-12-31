# Provider-wide E1b after live peer relocation sign-off

**Release decision remains HOLD.** The next blocker is external inline KEX input construction for `Schedule::child` and `Schedule::rekey`. A sampled `Schedule::child` caller leaves the original stack bytes behind while populating its input vector. The inspected provider wrappers wipe the vector elements they receive.

## Snapshot and checks

This review used commit `6b3e55db6edcbf7c4869dabfa64cbf471025a8ff`, matching isolated staged tree `14f65c47f74fc849b6632fbb3f2970925936e3ec`. The native provider pairs used Rust 1.100.0 on ARM64 Neoverse-V3 and AVX-512 EPYC 9V74 Linux. Codex inspected the source and compiled a small external caller for both Linux GNU targets. Read-only automated reviewer `after_live_priority` independently traced the caller and native wrapper cleanup. No production code changed or new native CI run was performed. [Native artifact identities](e1b-live-peer-relocation.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 66 passes and one guarded fixture ignored by default.

## Finding and acceptance

**E1b-SCHEDULE-INPUT-OWNERSHIP · High for the sampled caller.** The public wrappers take `Vec<Secret>`. The reproducer calls `Provider::finish_into` for P-384 with a stack-local `Secret`, then calls `schedule.child(old_d, vec![shared])`. `RustCrypto` writes the shared secret inline. Building the vector can leave the earlier stack bytes behind after the provider wipes its received vector elements. Existing linked known-answer fixtures use heap-backed `Secret::new` inputs. The FSM fills bounded slots in place. [Public wrappers](../../src/schedule.rs#L175) · [P-384 output](../../src/crypto.rs#L582) · [Linked known answers](../../ci/linked-provider-check.rs#L273)

With Rust 1.100.0, `-C opt-level=3`, and `--emit=asm`, the ARM64 Linux target loads the 144-byte owner at `sp+8` into vector registers and stores it into the new allocation. The x86-64 target copies 144 bytes from `rsp+32` through `memcpy`. Both retire the original frame without wiping the source after a successful KEX and the call to `Schedule::child`. The same input type is accepted by `Schedule::rekey`, whose external caller still needs direct verification.

| Gate | Result | Evidence |
|---|---|---|
| Live peer movement | PASS | Established state stays in the original allocation across supported host moves. [Relocation review](e1b-live-peer-relocation.md) |
| Owned schedule input setup | FAIL for sampled caller | Both Linux compiler outputs retain the stack source on the traced path. |
| Public schedule inline-input lifecycle | BLOCKED | Native provider instructions show element ownership cleanup. Inline caller construction and zero-before-free on return, rejection and unwind still need a native fixture for both wrappers. |

The schedule API and host integration owners should establish stable input storage before populating KEX outputs. Verify both wrappers from an external Rust host with inline and heap-backed inputs, both PRF widths, successful derivation, invalid input, and typed provider error or unwind. Check original input and output owners on matching-symbol ARM64 and AVX-512 Linux and retain allocation-free FSM rekeys. Independent remediation re-review remains pending.

SC-12 maps to KEX secret custody, SA-11 to lifecycle testing, and SR-4 to artifact identity. Relevant Power of Ten checks cover secret scope and allocation after initialization. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
