# E1b long-key normalization and ARM64 hybrid stack

**Release decision · HOLD**

The production HMAC path normalizes long keys using an in-place digest core and buffer. The measured ARM64 hybrid setup stack returned to its prior completion budget. This review covers the two findings from the [keyed-context review](e1b-hmac-context.md).

## Snapshot and scope

Assessment date 2026-12-28 UTC. Codex authored the four-file patch. Private CI commit `d017e9be2a1f9ccccac042885f59a4c4a26ba355`, tree `c17d104d931d16197682cdd8c15467e2d819274a`, baseline `d94eb8944f070c8821bc84c638bc00559bdd31f0`. Native Linux uses locked dependencies, Rust 1.100.0, LLVM 23.1.5, and the production profile for `x86_64-unknown-linux-gnu`. ARM64 measurements use the same compiler and the release test profile on macOS 27.2.1. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52243226663)

Both production widths finalize the long-key digest by borrowing the original core and buffer. The normalized output and HMAC pad use zeroizing scratch buffers owned by their respective call frames. Erasure verification covers the production `compute_into` path. [RFC 2104 §2](https://www.rfc-editor.org/rfc/rfc2104.html#section-2)

## Verification

| Native bundle | Verified identity |
| --- | --- |
| ELF SHA-256 | `cd5fe8d27ddfc57865271c68b89d7b1dd8510a1d027c9ce6dc29e6a03360acea` |
| Debug SHA-256 | `4a6c7a02fbd7beccab93652a6c9754e488ac90d3e883f97795159e86776fbc5d` |
| Shared GNU build ID | `0a65c4e908d067eeddf95298e0a8202b` |
| Debug-link CRC32 | `5065f5a4` |

| Gate | Result | Evidence |
| --- | --- | --- |
| Local Rust checks | PASS | `cargo fmt --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `cargo test --locked --offline --release` passed. The 48 passing tests include allocation-free negotiation and both rekeys. |
| HMAC known answers | PASS | HMAC ACVP covers 975 cases per width, including 450 long keys. The linked fixture also uses full RFC 4231 tags for cases 1 and 6. Case 6 uses a 131-byte public fixture key. [NIST ACVP data](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) · [RFC 4231 §4.7](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.7) |
| ARM64 hybrid stack | PASS | Baseline overflowed at 588 KiB and completed at 604 KiB. The candidate overflowed at 540 KiB and completed at 556 KiB, matching the pre-regression bounds. Child and IKE rekeys passed at 172 KiB and 108 KiB. This is a macOS fixture measurement at 16 KiB resolution. |
| Native ELF and split symbols | PASS | The Linux job passed 49 release tests, built the production ELF and checked packaged code bytes and debug identity. All four downloaded package files matched the manifest. Manual dispatch skipped the push-only attestation. |
| Native AVX-512 execution | PASS | The first runner stopped at the CPU feature check on an AMD EPYC 7763. The retried AVX-512 job reused the original bundle and confirmed OS vector state and AVX-512F on an AMD EPYC 9V74. Linked execution passed the HMAC tag checks and the typed iterator unwind after normalization and message processing, with no tag published. [Successful job](https://github.com/1456055067/usg-ipe/actions/runs/52243226663/job/161559501472) |
| Linked normalizer erasure | PASS | Independent inspection verified the original core, buffer and guarded scratch reach normal and unwind cleanup. The ELF unwind tables establish erasure when unwinding from within normalization. |
| Provider-wide erasure | BLOCKED | Complete verification requires an inventory of transitive primitive frames, registers and unwinder state. |

Independent read-only automated reviewer `e1b_normalization_review` reconstructed separate builds, reproduced the ARM64 guard test and inspected the generated frames. The previous ML-DSA-87 seed constructor used 294,080 bytes and emitted an extra 57,344-byte matrix copy. The candidate uses 236,736 bytes with a single copy to the result. ML-DSA-65 returned from 188,992 to 158,272 bytes. The HMAC change altered code generation without modifying ML-DSA source. The result is tied to the reviewed compiler and revision. The reviewer independently matched the ELF and symbols, checked 7,120 disassembled bytes against executable bytes, verified the unwind tables and confirmed native AVX-512 execution of the original package. Both scoped findings passed review. No human sign-off or formal compliance assessment is recorded.

Both normalizers use the original buffer at `rsp+0x80` and digest core at `rsp+0x100`. Normal cleanup calls the core destructor at `0xe9d16` and `0xe9f76` after clearing the original buffers. The unwind table maps compression and finalizer calls to cleanup at `0xe9d29` and `0xe9f89`. Those paths clear the same buffers and call the destructor on the same cores at `0xe9dc5` and `0xea025` before resuming unwinding. The linked review also verified normal and unwind cleanup of the normalized-key scratch, HMAC pad scratch and original keyed context.

Build each host test binary using `cargo test --locked --offline --release --test tunnel --no-run --message-format=json`. Run `stack_budget::guarded_stack_budget` with `--ignored --exact --nocapture` in separate processes. Set `IKE_STACK_PHASE` to `hybrid`, `child` or `ike` and `IKE_STACK_BYTES` to the requested bytes. On the tested host, the candidate used requests of 524 and 540 KiB for the hybrid bounds and 156 and 92 KiB for the rekeys. The author reproduced each passing point five times and the failing point three times. The reviewer ran three trials per point.

The engineering crosswalk covers SC-12 for secret destruction, SC-13 for HMAC correctness, SA-11 for independent testing, and SR-4 for artifact identity. The crypto, IKE and CI owners retain the evidence. Formal assessment requires approved scope, baseline and tailoring. Scoped Power of Ten checks cover bounded IKE iteration, narrower storage ownership, no new production allocations and warnings-denied builds. The existing typed Rust unwind fixture and trait-object dispatch are scoped adaptations. Complete assertion-density, function-length and transitive unsafe assessments are separate. [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

| Finding | Severity | Impact, owner and acceptance |
| --- | --- | --- |
| E1b-HMAC-NORMALIZE | High | The baseline moved a 208-byte digest context and left the original unwiped. The crypto owner changed the production path to borrowed finalization. Independent native linked verification confirmed erasure on both exits. |
| E1b-STACK-REGRESSION | Medium | An extra ML-DSA matrix copy increased the ARM64 hybrid stack requirement. Independent host measurement and frame inspection accepted the restored pinned-build bounds. The IKE owner retains the fixture as evidence. |
| E1b-TRANSITIVE | High | Provider-wide erasure needs a full inventory and verified destruction on both exits. Open with the crypto owner. |
