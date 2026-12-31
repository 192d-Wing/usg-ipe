# E1b erasure in owned Child SA delivery

**Provider-wide release decision remains HOLD.** This review covers the owned Child SA KEYMAT handoff on native ARM64 and AVX-512 Linux CI.

## Finding and correction

**E1b-OWNED-CHILD-KEYMAT · High.** At `c31a6f78`, the matching native host ELFs for `Plane::apply` copied inline KEYMAT from an owned installation action to a stack temporary. The provider and host integration could wipe the temporary while leaving the original action slot intact on ordinary return or from the insertion unwind landing pad. [Baseline evidence](e1b-after-peer-config.md)

The approved `Child.keymat` field type is now `ChildKeymat`. Its private owner is created only from exactly 72 bytes of KEYMAT in wiping heap storage. `Peer::handle` creates the owner before sending the action. Queue and action moves transfer metadata, and `Plane::apply` and `Plane::install` borrow the owned bytes until the input is destroyed. `Peer::handle_with` and `Plane::stage` still use the borrowed zero-allocation handoff. [Owned producer](../../src/ike_fsm.rs) · [SAD installation](../../src/esp_dataplane.rs)

## Snapshot and verification

Codex implemented `c9fdde56aaf4583b5dd510ba1482cf0ef585ed4e`, tree `5b17b81cbd0a1c8d33e06c3ccc0a7af62a94c777`. The staged tree matched CI. The development workspace retains earlier changes. `owned_keymat_final` is the separate read-only automated reviewer. The native jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52540983553)

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-V3 | `30b29786740c9a42ef921daac64a7998` · `af9ace4b` | `479defbbd0ddca156e5f8d86ad6c6a1f` · `4e5095c0` |
| x86-64 Xeon Platinum 8573C with AVX-512F and OS vector state | `3598d623d7b4111f6331310306b13c36` · `b3d3577e` | `456342fb1528bf67a8cca8a1f3daf34b` · `b323beda` |

| Gate | Result | Evidence |
|---|---|---|
| Local checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 65 passes and one separately run stack fixture. The suite covered the new owned lifecycle and allocation-free hybrid negotiation, rekeys and ESP. At forced software AES, the guarded fixture passed at 556, 172 and 108 KiB for negotiation, Child SA rekey and IKE SA rekey. |
| Native owned KEYMAT | PASS | Both external hosts drove hybrid IKE through `Peer::handle` and queued actions, including rejection, activation rollback, both rekeys, and teardown. Each watched KEYMAT allocation was zero immediately before free. Direct `Plane::install` covered success and duplicate-SPI rejection. Typed caller unwinds covered queued ownership and a staged SAD entry. [Native fixture](../../ci/owned_keymat.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52540983553/job/162558427980) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52540983553/job/162558427537) |
| Matching ELF and independent erasure review | PASS | The reviewer matched all four ELF/debug pairs by architecture, build ID and debug-link CRC, and recomputed all eight SHA-256 digests. Exact instructions confirm heap-only ownership and cleanup on both targets. No residual spill was found in the reviewed paths. |

## Independent instruction trace

- **ARM64.** `ChildKeymat::new` allocates 72 bytes at `0x4803c` and uses the scrubbed transfer at `0x48064`. `Plane::apply` borrows for insertion at `0x1c28c`, then calls `Child` cleanup at `0x1c298` on return and `0x1c448` on unwind. The direct install fixture reaches the same insertion routine for success and rejection at `0x20adc` and `0x20bb8`, with owner cleanup at `0x20d2c` and `0x20d40`. SAD deletion drops both key owners and clears both salts before invalidating the slot.
- **AVX-512.** `ChildKeymat::new` allocates at `0x75d56` and uses the scrubbed transfer at `0x75d91`. `Plane::apply` inserts at `0x2c193` and calls `Child` cleanup at `0x2c1a0` on return and `0x2c3a4` on unwind. Direct install reaches insertion at `0x32eb0` and `0x32f8e`, with cleanup at `0x33142` and `0x33157`. SAD deletion drops both key owners and clears both salts before invalidating the slot.

`Peer::handle` copies the bytes directly into the final heap owner and clears the original inline delivery slot at `0x4eb30` on ARM64 and `0x7f3b0`–`0x7f3fa` on x86-64. Producer unwind drops the in-flight heap owner. SAD insertion writes both directions into their final slots and reaches the slot reset guard on error and unwind at `0x1c824` and `0x1c88c` on ARM64, and `0x2c7fa` and `0x2c84d` on x86-64.

The watcher runs only in the synthetic CI host. It logs its verdict without logging KEYMAT. The runtime unwind fixture injects a panic in the caller before or after `Plane::apply`. Internal insertion unwind and in-place SAD cleanup were verified from the linked instructions. NIST SC-12 maps to traffic-key ownership and destruction, SA-11 to lifecycle verification, and SR-4 to artifact identity. Applicable Power of Ten checks cover limiting secret scope, checking errors and avoiding allocations after initialization on the borrowed path. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
