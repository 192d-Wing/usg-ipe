# E1b public IntAuth ownership

**Release decision · HOLD**

## Scope and implementation

Codex implemented E1b-INTAUTH-OWNERSHIP in the working tree based on `7fb3bf13e9c86d58fff3e48295762c1e804e34fc`, which also contains earlier changes. Local verification used Rust 1.100.0 and LLVM 23.1.5 on ARM64 macOS. These results apply to the tested working tree. [Prior finding](e1b-after-schedule-kex-inputs.md)

The public `IntAuth` handle owns a private box allocated before the first `record`. Moving the handle transfers one pointer. Each directional PRF writes into its original zeroizing slot. A rejected or unwound public record clears the tentative generation and preserves the committed one. The FSM preserves its existing policy of clearing the whole transcript on an unsuccessful record. The peer allocates the transcript during construction and clears it in place on close and IKE SA rotation. The public Rust signatures are unchanged. [Schedule](../../src/schedule.rs#L249) · [FSM](../../src/ike_fsm.rs)

## Verification

| Gate | Result | Evidence |
|---|---|---|
| Local build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 66 passed, one guarded stack fixture run separately. |
| Transcript and allocation regressions | PASS locally | The existing expected signed octets match after a populated move. The release suite measures zero allocations during negotiation and both rekeys. Forced software AES guarded runs passed with effective budgets of 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey. |
| External fixture behavior | PASS locally | A temporary Rust integration harness ran the shared linked-host fixture against the local release build. It moved a populated transcript, retained the committed transcript on rejection and caught unwind after the second PRF output write, then recorded again. Both PRFs ran. The Linux linked-host check now invokes the same fixture. [Fixture](../../ci/ppk.rs) · [CI entry point](../../ci/check-reference-elf.sh) |
| Independent source review | PASS within scope | Read-only automated reviewer `post_kex_priority` traced stable ownership, initialization, normal and error paths, synchronous unwind and fixture coverage. |
| Physical erasure on matching Linux ELFs | PASS within IntAuth ownership scope | Independent automated reviewer `post_kex_priority` verified pointer-only moves, rejection and unwind cleanup, clear in place, and destruction before free on both native builds. |
| Provider-wide E1b | BLOCKED | This sign-off covers IntAuth ownership and erasure at the reviewed lifecycle boundaries. The FSM still retains the final transcript after the terminal authentication decision until rekey, close or drop. |

## Native CI and independent re-review

The reviewed commit is `d02c5d9a70ea8d9e7bbf0e852e3d2ce600ea7a4e`, tree `d2acd972573be1c51dc523bed67227d9159cb6b9`, based on `b97ecd31208c3b3b8f829b44c963cae82bea8771`. Codex ran the workflow from an isolated verification branch. The reviewed snapshot passed the locked local build and release suite. Linux CI used Rust 1.100.0, LLVM 23.1.5 and the locked production profile. [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52632886306)

Both reference hosts passed the live fixture with SHA-384 and SHA-512, including successful moves, rejection, caught unwind after the second PRF write and subsequent reuse. Linked lifecycle runs covered negotiation, ESP, both rekeys and close. The first x86 host passed the fixture but failed the AVX-512 capability check on its EPYC 7763 CPU. The retry on EPYC 9V74 confirmed AVX-512F and OS vector state. Both accepted jobs ran Linux `7.0.0-1020-azure`.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52632886306/job/162875420596) | `c83d2bfce6171dcf76fededbc2848aaa` · `2f8bcb47` | `2ecb2d5bc29f2a26c3f13363041e1b47` · `37df22fe` |
| [AVX-512 EPYC 9V74](https://github.com/1456055067/usg-ipe/actions/runs/52632886306/job/162876177038) | `64f339a1d7e7124bbf66c6fea93dee8d` · `87ce78af` | `0e3a264ab753555460e2cebd8d87b5d2` · `418622b0` |

The reviewer recomputed the eight artifact SHA-256 hashes and matched the four ELF/debug pairs by architecture, GNU build ID and debug-link CRC. The runtime fixture checks transcript behavior. The original-slot erasure verdict comes from the matched instructions.

| Path | ARM64 | AVX-512 |
|---|---|---|
| Pointer-only live move | Host store at `0x1f9f0` | Host store at `0x36895` |
| Rejection and synchronous unwind | Provider drops and zeros the tentative pair at `0x6927c` through `0x692b4`. Unwind reaches the same two-slot cleanup through `0x69448`. | Provider invokes the tentative-pair cleanup at `0x97d6c` and `0x97da6`. |
| Clear in place | Provider drops all four slots and resets the original 584 bytes at `0x69048` through `0x69064`. | Provider clears the original state at `0x97560`. FSM error and unwind both reach full-state reset at `0xa3220`. |
| Drop | Host destroys both original pairs at `0x1ca20` and `0x1ca30`, then frees the same allocation at `0x1cb10`. | Host destroys both original pairs at `0x3278e` and `0x327a2`, then frees the same allocation at `0x3293b`. |

The responder can need the committed transcript to sign a Child SA rejection during IKE_AUTH. The decision about earlier retirement after the terminal outcome is a separate lifecycle review item. The selected engineering crosswalk covers SC-12 for custody of key-derived state, SA-11 for fault and lifecycle testing, and SR-4 for artifact identity. Relevant Power of Ten checks cover initialization time allocation and bounded secret state. The transcript encoding and known-answer contract are tracked in the existing RFC 9242 tests.
