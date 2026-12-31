# E1b native x86-64 Linux production verification

**Release decision · HOLD · 2026-12-28 UTC**

The production portion of E1b is blocked. The workspace contains an x86-64 GNU/Linux integration-test ELF with QEMU results. The final production executable, its build provenance, and access to an approved native verification runner are missing. The independent re-review confirmed these boundaries.

## Snapshot and evidence

Working tree based on `7fb3bf1`, Rust 1.100.0, LLVM 23.1.5, local host Darwin ARM64. Source digest `0efac35e96933befffb2cb8a49d6214f642d5d68ad0401e6956c9757f6f7082e` and vendor digest `01e7d9ddc209aec25ccc60b828daf52e50f9ad34a4157126af8d69626721345d` match the [previous review](e1b-provider-remediation.md#scope-and-snapshot). The repository has no configured Git remote. Its Ubuntu CI recipe inventories a release Rust library. A final linked production executable and a completed native run for this snapshot were unavailable. [CI recipe](../../.github/workflows/assurance.yml)

The retained symbolized x86-64 `kat` ELF SHA-256 is `1f02b5d1a86f197b4c91a54c9e935252512dc30a0ef587a8e6cbb9b63cda8e92`. Its Cargo manifest identifies an integration test. Independent read-only reviewer `e1b_native_review` verified the digest, the full-length tag comparison for equal-length data, branchless ML-KEM candidate selection, and the emitted zero stores for the inspected buffers. The SHA-384 finalizer calls the full-output guard on return and unwind. The previous execution log records 47 tests under QEMU and 11 additional known-answer and contract tests under a second QEMU CPU profile.

The orchestrator reran local formatting, locked Clippy, and release tests. All 47 ordinary tests passed. The macOS guarded-stack probe is excluded from the ordinary suite and was outside this verification pass.

```sh
uname -sm
rustc -vV
git rev-parse --short HEAD
git remote -v
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release --quiet
git diff --check
```

Both reviewers used the [prior digest and artifact procedure](e1b-provider-remediation.md#reproduction). `file` and `shasum -a 256` confirmed the retained ELF's identity. `llvm-objdump --demangle --disassemble` confirmed the linked instructions.

## Gate disposition

| Requirement | Status | Evidence or acceptance |
| --- | --- | --- |
| Source and vendor snapshot continuity | PASS | Both digests match the previously reviewed snapshot. |
| Linked constant-time and wipe mechanisms in the x86-64 test artifact | PASS for inspected routines | The artifact digest and linked code observations reproduced independently. |
| Native production artifact and execution · E1b · High | BLOCKED | The deployment owner supplies a linked production ELF with matching symbols or link map, compiler/linker and feature settings, build provenance, and an authorized native runner with the production CPU profile. Artifact identity, active backend, and native known-answer tests must be tied to that build. |
| Production constant-time and erasure verification · E1b · High | BLOCKED | The crypto owner supplies the sensitive routine boundary contract and independent linked-code evidence for the selected backends and the lifetime of compiler-created copies, spills, and registers on the relevant exits. Available wipe evidence covers the inspected owned objects. |

FIPS 203 §3.3 supplies the ML-KEM destruction requirement. The distinction between guarded storage and machine-level copies follows the pinned Zeroize documentation. This review contributes engineering evidence for SP 800-53 Rev. 5 SC-12, SC-13, and SA-11. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize 1.9.2](https://docs.rs/zeroize/1.9.2/zeroize/) · [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## Hardware-accelerated VM follow-up

The local Lima VM inventory reports ARM64 guests. Podman lists only the local machine connections, and the connected GitHub account exposed no repository or CI artifact for this project. The retained x86-64 ELF hash still matches the integration-test artifact above. No production ELF or hardware-accelerated x86-64 runner reference was available for this pass.

The production VM test, final linked-code review, and subsequent independent re-review remain pending. The earlier independent disposition applies to the retained test artifact. [QEMU accelerator and CPU model documentation](https://www.qemu.org/docs/master/system/introduction.html)

## CI acceptance path

GitHub's standard `ubuntu-24.04` runner is x64. Use it for the native execution check if its CPU exposes the production profile's required features. A self-hosted runner on a production-matched host can provide that profile when the hosted runner differs. Record the observed CPU features and selected crypto backends in either case. [GitHub-hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

Run the production application's final link and packaging in the approved CI repository. Retain the packaged ELF and matching debug information from the same link. Record the commit, lockfile, target, compiler and linker flags, build ID when present, and SHA-256 of both artifacts. Run the existing release suite alongside an approved functional check through the packaged application on the runner. [GNU objcopy documentation](https://sourceware.org/binutils/docs/binutils.html)

The independent reviewer uses the paired artifacts to confirm the expected comparison, selection, and wiping instructions and assess copy, spill, and register coverage at the specified exits. Functional test results and matching symbols are inputs to that review. E1b remains blocked here because the current workflow ends at a Rust archive, and the production application link target and authorized CI reference are still unavailable.
