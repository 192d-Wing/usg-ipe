# E1b direct witnesses for abandoned rekey keys

**Release HOLD.** Provider-wide E1b remains open.

The fixture extends the existing initiator final-rekey fault tests. It uses synthetic handshakes and a debugger started with the reference host. The provider is loaded from the same production ELF used by the native CI jobs. The debugger inspects original destination storage and records only assertions. The protocol and cryptographic implementation have no added probe calls. [Prior rollback sign-off](e1b-initiator-final-rekey-rollback.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52828580838)

**E1b-REKEY-DIRECT-ERASURE · Evidence gap closed for the tested paths.** Previous runtime checks observed private and shared KEX slots. Child KEYMAT and IKE successor cleanup relied on scoped ownership and disassembly. The IKE FSM and test maintainers own acceptance. Require an initialized original value at the fault and zero bytes at the same address after cleanup, for returned error and synchronous unwind.

| Gate | Result | Evidence |
|---|---|---|
| Source snapshot | PASS | Isolated commit `570446bc22c280c26d949217958fb6ba53a0148f`, tree `ce139d55e0285d53a29c400bd72c66e7ecad7eba`, based on `a05b7c8`. Test-host instrumentation and workflow changes only. |
| Pinned Rust checks | PASS | Rust 1.100.0 on ARM64 macOS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 86 passed with one existing guarded stack fixture ignored. The independent reviewer reproduced these gates. |
| ARM64 native runtime | PASS | Linked debugger fixture passed all four cases. Verified 28 package hashes, source revision, linked provider, build IDs and debug-link CRCs. Host `1d84bad442c42214ef3327b90e9e8b1e` / `e3596f1b`. Provider `4c616ec62f84a7de550424d05490732a` / `ca8c52f4`. |
| AVX-512 native runtime | PASS | AMD EPYC 9V45 with AVX-512F and OS vector state confirmed. Direct fixture passed on the x86-64 package. Verified all 28 hashes, revision, linkage and matching symbol metadata. Host `9e7ffac858c7c1fe62ea4c9b89b3d5ce` / `31e4d7df`. Provider `67c90055054e2054433141d1b93a9a8d` / `cb1cf946`. |
| Independent E1b re-review | PASS, scoped | Read-only automated reviewer `rekey_witness_review` independently reproduced the pinned local gates, verified both native artifacts and the qualified execution log, and traced the live populated ranges and post-cleanup reads against the matching ELFs. |

The four native cases exercise initiator final rollback with HMAC-SHA-384. The Child test identifies the 72-byte output at the call to PRF+ expansion. When the second block faults, it requires the first 48 bytes to contain derived material and the untouched 24 bytes to be zero. It reads the original range after the failed derivation returns to its caller or at the unwind continuation after its cleanup. The IKE test identifies the successor keys at their derivation destination and checks the derived `SK_d`, `SK_ei` and `SK_er` slots at the DELETE seal fault. It checks the same original inline ranges after rollback and before peer drop or the next event. The Rust fixture also checks old-SA ESP traffic, no stale replies or retransmits, allocation behavior on ordinary error, and local teardown. [Native probe](../../ci/rekey-erasure-check.py) · [Rollback fixture](../../tests/support/followup_rollback.rs)

Matched checkpoints for Child expansion, ordinary return, unwind continuation and successor destination are respectively ARM64 `0x66e78`, `0x52a24`, `0x66f18`, `0x528b8`, and x86-64 `0xaf9f9`, `0x8525a`, `0xafb49`, `0x85116`.

This adds scoped SC-12 key retirement, SA-11 fault testing and CM-2 artifact verification evidence. The Power of Ten review applies to bounded inputs, explicit rollback exits and measured ordinary-error allocations. The IKE and Child rekey protocol follows the existing RFC 7296 and RFC 9370 traceability. Broader compiler copies, spills and live registers remain outside these original-storage witnesses. [Prior standards traceability](e1b-after-final-rekey-rollback.md) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

The [first CI attempt](https://github.com/1456055067/usg-ipe/actions/runs/52828039789) stopped at debugger symbol lookup before any memory evidence. The corrected run reads the marker offset from the checksummed packaged executable and adds the mapped PIE base. The development workflow retains default-branch dispatch on the native jobs.
