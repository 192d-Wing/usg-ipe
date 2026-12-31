# E1b digest finalizer return erasure

**Release decision · HOLD**

The Linux x86-64 digest finalizer now wipes its full output scratch in place before clearing the nine volatile integer registers and the low 128 bits of XMM0–XMM15 on normal return. The return clear is scoped to the zeroizing Linux x86-64 build. The function stays out of line on that target so the caller-visible exit is available for review. A narrowly scoped assembly allowance covers the declared register clobbers. [Finalizer](../../vendor/digest-0.11.3/src/block_api/ct_variable.rs) · [Rust inline assembly](https://doc.rust-lang.org/reference/inline-assembly.html)

The implementing agent applied the patch. Independent read-only reviewer `e1b_register_review` identified that the first attempt moved the scratch buffer before destructing it. The correction ends its lexical scope before the return clear. The rebuilt local ELF passes the original scratch address to the destructor, followed by the register clears and the return epilogue.

## Snapshot and artifact identity

The private CI repository contains the corrected code in commit `476723c576b78629178ef5023c80f1a241e264dd`, tree `ee2cb7ba7b43854458b9d4a429d6ded56cf83511`, based on workspace commit `7fb3bf13e9c86d58fff3e48295762c1e804e34fc` and the existing worktree changes. [GitHub Actions run](https://github.com/1456055067/usg-ipe/actions/runs/52220687305)

| Local cross-linked artifact | Identity |
| --- | --- |
| `libusg_ipe.so` | SHA-256 `aaa26045aeb640586bd32048e16adf0e1724db83d333072af65c26f9b63d2511` |
| `libusg_ipe.so.debug` | SHA-256 `6a6f952d68a406381e93f5bb10d32991fa9a6645bdd09a1c2ec666d027655543` |
| Paired GNU build ID | `b76ec7acf763b4381822968f7a8fb040` |

Local Rust 1.100.0 and LLVM 23.1.5 built the `x86_64-unknown-linux-gnu` artifact using Zig and LLVM binutils on Darwin ARM64. The packaged ELF's code section matches the original link. The independent reviewer checked the build ID, debug-link checksum, and full- and truncated-output SHA-512-family wrappers.

The native CI artifact was built with Rust 1.100.0 and packaged with GNU binutils 2.42. The hosted x86-64 Linux VM reported AMD EPYC 7763, AMD-V, Microsoft full virtualization, and glibc 2.39. The downloaded checksum manifest passed, both files have the same build ID, and the runner's loader resolved `libusg_ipe.so` to the exact packaged file before the consumer passed both HMAC and ML-KEM profiles.

The independent reviewer verified the native debug-link checksum and artifact hashes, traced both finalizers to the original stack slot, and confirmed there is no reload into the cleared registers before normal return.

| Native artifact | Identity |
| --- | --- |
| `libusg_ipe.so` | SHA-256 `b39c0bf43c50087dd7b5b3f3dcffeebbd4c38be10af3e563cad37270ef06f589` |
| `libusg_ipe.so.debug` | SHA-256 `6277ff96184c626bedb43a0b23c4db20f7b31f3e3bdb84499e9502d6181376d6` |
| Paired GNU build ID | `6aa7820865964164eee6932a76e7de13` |

## Verification and disposition

| Gate | Result | Evidence |
| --- | --- | --- |
| Guarded digest scratch | PASS for the local and native ELF | Both wrappers finalize into the original 64-byte stack slot and pass that same slot to the zeroizing destructor. |
| Digest finalizer normal-return register clear | PASS for the reviewed ELF files | In the native ELF, destructor calls at `0xe8312` and `0xe8510` precede integer and XMM clears, then the epilogues return at `0xe8383` and `0xe8581`. The remaining instructions restore the frame and callee-saved registers. |
| Native x86-64 execution and paired artifact review | PASS, scoped | The `verify` job passed formatting, Clippy, all release tests, dependency advisories, and the linked consumer check and uploaded the ELF with its matching debug file. |
| Hosted provenance attestation | FAIL | GitHub rejected persisting the attestation because this is a user-owned private repository. The repository remains private. Repository ownership and plan suitability are release-owner decisions. [GitHub attestation eligibility](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) |
| Broader erasure | BLOCKED | The scoped normal-return fix does not establish register erasure on unwind, upper vector lane clearing, or complete coverage of compiler copies or spills elsewhere. The crypto owner must specify these boundaries and obtain independent evidence for any broader claim. |

Local `cargo fmt --all -- --check`, locked Clippy with warnings denied, and all 47 release tests passed. The packaged shared library and separate consumer passed both RFC 4231 HMAC checks and both ML-KEM round trips under QEMU. The local emulation results are separate from the native CI gates.

The review maps guarded ML-KEM data destruction guidance and linked-code evidence to the existing E1b requirements. Zeroize's documented limitations remain relevant outside the scoped register clear. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize guarantees](https://docs.rs/zeroize/1.9.2/zeroize/)
