# E1b keyed HMAC context cleanup

**Release decision · HOLD**

The production PRF now initializes, updates, finalizes and destroys the HMAC context in one storage location. This patch targets the 288-byte keyed-context move from the [previous review](e1b-caller-owned-outputs.md). Provider-wide erasure remains open.

## Scope and snapshot

Assessment date 2026-12-28 UTC. Codex authored the four-file patch. Private CI revision `d94eb8944f070c8821bc84c638bc00559bdd31f0`, tree `e00eaf28fc5e6ab6c407c396124041a92feefb5d`, baseline `e530e4e104a1f3ebdc333250fd391c0db457957c`. The Linux package uses locked dependencies, Rust 1.100.0, LLVM 23.1.5 and the production profile for `x86_64-unknown-linux-gnu`. [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52241579952)

The existing provider method passes an iterator over its slices to the out-of-line `RustCrypto::prf_parts_into`. Digest cores and the message buffer are constructed before keying. Initialization, updates and finalization borrow that storage. Both cores and the buffer drop in their owning scope. The caller owns the tag. The provider trait retains its signatures. Callers of the streaming method control when their iterator terminates. The unwind guarantee covers Rust unwinding. [RFC 2104 §§2 and 4](https://www.rfc-editor.org/rfc/rfc2104.html) · [RFC 7296 §2.14](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.14)

## Verification and independent review

| Native bundle | Verified identity |
| --- | --- |
| ELF SHA-256 | `9056fddc5d656071ef0394f5e4deb71e3d6ca69f10e8c7fad8f02b1e98651b9f` |
| Debug SHA-256 | `8ae189fc42c21171a252898c79fbf1952938cf8922b066483849b256bf6fcd8f` |
| Shared GNU build ID | `93586163b4fceaa7c5b1f3d8d10ff9ec` |
| Debug-link CRC32 | `613233ea` |

| Gate | Result | Evidence |
| --- | --- | --- |
| Local Rust checks | PASS | `cargo fmt --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `cargo test --locked --offline --release` passed on ARM64 macOS. The 48 passing tests include allocation-free hybrid setup and both rekeys. The isolated stack-budget helper is ignored by default. |
| Known answers | PASS | Each HMAC width checked full output length and its expected tag prefixes for 975 ACVP cases. The cases cover short, block-length and long keys. The native consumer uses complete RFC 4231 case 1 tags. [NIST ACVP data](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) · [RFC 4231 §4.2](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2) |
| Native ELF and matching symbols | PASS | The Linux job passed 49 release tests, built the production ELF and compared packaged code bytes and build IDs. The downloaded manifest verified all four files. The debug-link CRC matches the split symbols. The manual dispatch skipped push-only attestation. |
| Native AVX-512 normal and unwind execution | PASS | Linux `7.0.0-1020-azure` on an AMD EPYC 9V74 guest confirmed AVX-512F and OS vector state. The separate job reused the hashed ELF, confirmed loader binding, and passed both HMAC normal and unwind checks. The fixture passes public input through the same production method. It interrupts the iterator after processing a full block and buffering 17 bytes, catches the typed unwind and verifies no tag was issued. Linked inspection establishes the context wipes. |
| Keyed context spill and erasure | PASS | The exact ELF contains no copy of the populated 288-byte context. Normal return and Rust unwinding destroy the original context for both widths. |
| ARM64 macOS hybrid stack regression | FAIL | The same isolated fixture on the rebuilt baseline overflowed at 540 KiB and completed at 556 KiB. This snapshot overflowed at 588 KiB and completed at 604 KiB. Both rekeys completed at their previous test budgets of 172 and 108 KiB. Each reported observation held in three fresh processes. Measurements are fixture bounds at 16 KiB resolution. |
| Complete provider erasure | BLOCKED | The crypto owner needs a complete inventory of transitive primitive frames, other provider secrets and uncovered unwind paths. |

Read-only automated reviewer `e1b_hmac_context_review` checked ownership, locked zeroization features and the fixture path. The reviewer independently reproduced all native bundle hashes, the shared build ID and debug-link CRC, matched 7,349 disassembled bytes to the exact ELF and approved the scoped fix. No human sign-off or formal compliance assessment is recorded.

Both normal exits clear the original message buffer at `rsp+0x90` and drop the original SHA states at `rsp+0x110` and `rsp+0x160`. Destructor callsites are `0x100ef2` and `0x100efb` for SHA-384, and `0x1014ae` and `0x1014b7` for SHA-512. The common SHA destructor at `0x14beb0` wipes state and block count. The ELF unwind table maps iterator calls `0x100ca7` and `0x101337` to landing pads `0x1010b2` and `0x101672`. Both pads pass the original context to the drop routine at `0x100630` before resuming unwinding. Initialization and finalizer unwind entries reach the same cleanup after local scratch destruction.

The selected controls are SC-12 for keyed-state cleanup, SC-13 for HMAC correctness, SA-11 for native and independent testing, and SR-4 for artifact identity. The crypto and CI owners retain examination and test evidence. Formal assessment requires approved baseline, tailoring and system scope. Scoped Power of Ten checks cover bounded slice iteration in IKE, no new recursion or allocation in the IKE path, scoped storage, checked widths and the warnings-denied build. Trait-object dispatch lets the fixture exercise the same compiled routine, a scoped Rust adaptation of rule 9. The fixture allocates its typed unwind payload. Complete function-length, assertion-density and transitive unsafe reviews are separate. [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800-53/a/r5/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

| Finding | Severity | Impact, owner and acceptance |
| --- | --- | --- |
| E1b-HMAC-CONTEXT | High | The baseline finalizer created a second keyed context and left the moved-from slot unwiped. The crypto owner replaced the move with a borrow. Independent re-review verified that the exact native ELF destroys the original context on both exits. Resolved for the reviewed ELF. |
| E1b-HMAC-NORMALIZE | High | A separate pre-existing 208-byte move of key-derived digest state occurs while normalizing keys longer than 128 bytes, at `0xffc0f` and `0x100231`. Normal cleanup leaves the source slots unwiped. The crypto owner needs to remove the move or verify erasure of its source on normal and unwind exits. Open. |
| E1b-STACK-REGRESSION | Medium | The ARM64 macOS guarded hybrid fixture needs more stack with the patch. The IKE owner needs to investigate the changed stack requirement and repeat the guard test against the applicable host budget. Production stack limits have not been verified. Open. |
| E1b-TRANSITIVE | High | Other provider frames, compiler copies, registers and unwinder state lack a full destruction inventory. The crypto owner needs independent evidence for each required location and deployment artifact. Open. |
