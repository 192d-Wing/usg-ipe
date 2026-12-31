# E1b x86-64 production link and erasure evidence

**Release decision · HOLD · 2026-12-28 UTC**

The release link target is `libusg_ipe.so`, a Rust shared library exposing the existing sans-I/O API. It uses release optimizations and full debug information. The package contains the ELF, its separate debug file, matching `libstd`, and a separate Rust consumer. Hosts use the matching Rust toolchain and own their IKE and ESP I/O.

## Scope and artifact identity

Working tree based on `7fb3bf1`. The [manifest](../../Cargo.toml), [package command](../../ci/package-linux-x86_64.sh), [consumer](../../ci/linked-provider-check.rs), and [CI workflow](../../.github/workflows/assurance.yml) define the link and verification. Snapshot digest of the manifest, CI workflow and scripts, application sources, examples, and tests is `f1d4aa5e9fcceef5004d92fdec7f5fb7a9fcc565d3518406d02f066b5e95503e`. The [previously reviewed provider sources](e1b-provider-remediation.md) were used. Rust 1.100.0, LLVM 23.1.5, target `x86_64-unknown-linux-gnu`.

| Local artifact | Identity |
| --- | --- |
| Packaged `libusg_ipe.so` | SHA-256 `456efe167bf209d65709b4f50d8d0d83010d32002589c3cfd375cb0de55abde4` |
| Matching `libusg_ipe.so.debug` | SHA-256 `1ef91cc9962488ac8c7109796ff31b218d35e4f5197274125d416044dbf69f9e` |
| Same-link identifier | UUID GNU build ID `1955a6eda1d2c57604ca11afa0f4898f` |

Packaging compared original and packaged `.text` byte for byte and matched all three build-ID notes. Independent review additionally checked the debug-link checksum and every package hash. The local package was linked using Zig on ARM64 macOS and executed under QEMU. The loaded-library log confirms the consumer used the packaged ELF. The consumer checked full HMAC-SHA-384/SHA-512 known answers and functional ML-KEM-768/1024 round trips. The existing release suite separately checks the ACVP and approved AEAD vectors. [RFC 4231 §4.2](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2) · [GNU objcopy](https://sourceware.org/binutils/docs/binutils/objcopy.html)

## E1b findings and acceptance

| Gate | Result | Evidence or acceptance |
| --- | --- | --- |
| Packaged ELF and paired symbols | PASS locally | Build ID, debug-link checksum, executable section equality, package hashes, and loaded library verified. |
| Constant-time implementation mechanisms | PASS for inspected routines | `matches_tag` at `0xe0c10` uses public length checks and a complete byte loop. ML-KEM-768 and ML-KEM-1024 at `0xdeea0` and `0xdf3c0` use fixed-size comparisons and conditional candidate selection. |
| Guarded buffer erasure | PASS for inspected paths | Both ML-KEM routines retain explicit stack zero stores. The SHA-512-family digest wrapper at `0xf2920` calls its 64-byte scratch destructor on return and unwind. |
| Digest-wrapper register erasure · High | FAIL in the inspected ELF | At the normal exit the digest wrapper retains compiler copies of the output in XMM0 and RAX after wiping the memory buffer. The crypto owner needs an exit contract covering temporary registers and evidence that the exact release link satisfies it. |
| Native execution and complete copy/spill inventory · High | BLOCKED | The release owner must provide a completed run on the authorized x86-64 runner, with the exact ELF and matching symbols. Repeat the linked review for the production backends and required exits. |

FIPS 203 §3.3 supplies the ML-KEM intermediate-destruction requirement. Zeroize documents the distinction between guarded storage and register or compiler copies. This contributes engineering evidence for NIST SP 800-53 Rev. 5 SC-12, SC-13 and SA-11. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize 1.9.2](https://docs.rs/zeroize/1.9.2/zeroize/) · [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## Verification and independent disposition

Local `cargo fmt --all -- --check`, locked offline Clippy with warnings denied, all 47 locked offline release tests, ShellCheck, and CI YAML parsing passed. The production packaging script completed using LLVM binutils and the Zig cross-linker. GNU binutils independently paired an earlier cross-link's ELF and debug file. Zig emitted a deprecated linker optimization warning. The emulated official x86-64 Rust compiler faulted before building, so there is no local GNU-linked build result. The final cross-linked ELF and consuming process ran successfully under QEMU.

The `ubuntu-24.04` workflow packages the shared library, verifies the loaded dependency, runs the consumer, uploads the evidence directory, and includes the package and symbols in default-branch provenance attestations. No Git remote or authorized native CI run was available in this checkout.

The implementing agent authored the link and workflow. Separate read-only automated reviewer `e1b_production_link_review` confirmed final artifact identity, runtime binding, symbol pairing, the attestation scope, and the scoped linked comparison and erasure results. Native CI evidence and any erasure remediation require another review of the resulting exact artifact.
