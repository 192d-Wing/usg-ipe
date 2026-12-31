# E1b linked-host and OS-context verification on CI

**Release decision remains HOLD.** The requested audit target is the native CI runner profile. This review ties a separately linked Rust reference host and provider to synthetic OS-context evidence on the same ARM64 and AVX-512 Linux jobs. A distinct deployed service, its effective policy and any production crash collector remain separate scope. [Deployment assessment](e1b-os-context.md)

## Snapshot and correction

Assessment date 2026-12-29 UTC. Codex prepared GitHub-verified commit `ca6d938d9dc815a1b37a5f8047f4090efa0886bb` (tree `577ffda205838cdef1a56d7fe4273814448eadbd`) from `569b77b7544adcc5704b7451d29abb34ac83cd21`. The isolated checkout matched the submitted tree. The shared checkout retains earlier work. The independent read-only reviewer is `deployed_evidence_check`. Production code was unchanged. [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52465793577)

| Finding | Evidence and impact | Corrective work and acceptance |
|---|---|---|
| E1b-CI-EVIDENCE-LINK · Evidence gap | The prior reference host review covered the paired ELFs at `a09ee01`. The OS-context review used a separate workflow at `569b77b`. Each pass was scoped to its own artifacts and jobs. | The CI owner now builds the host and provider in each native context job. The gate verifies the full package manifest, GNU build IDs and debug-link CRCs, identifies the loaded provider and runs linked lifecycle tests. It retains the executable/debug pairs and summary logs for independent verification. [Host review](e1b-host-keymat-handoff.md) · [OS-context review](e1b-os-context-reference.md) |

The synthetic fixture tests a caught signal, authorized parent debugger access and a direct-to-file crash route on a disposable runner. Its hardened cases exercise signal deferral while registers contain markers, non-dumpable debugger and crash denial, and cleanup of the alternate stack, debugger buffer and intentionally produced positive core. The Rust host demonstrates linked identity and Child SA lifecycle behavior in a separate process. The workflow publishes no raw captures. [Workflow](../../.github/workflows/e1b-os-context.yml) · [Binary check](../../ci/check-reference-elf.sh) · [Synthetic fixture](../../ci/os-context-check.c)

## Verification

| Gate | Status | Evidence |
|---|---|---|
| Local regression checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed with 64 passing tests and one separately measured stack fixture ignored. `bash -n ci/check-reference-elf.sh` passed. |
| Native ARM64 | PASS | Neoverse-N2 on Linux `7.0.0-1020-azure` passed the synthetic context and linked lifecycle tests. The linked host build ID is `d5da245552cca5c8ca34bcc4c1f5919d` with debug-link CRC `3308b19f`. The provider build ID is `631ef67fd06140a85a44ae3ece4b4438` with CRC `cafb47b4`. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52465793577/job/162305359096) |
| Native AVX-512 | PASS | AMD EPYC 9V45 on Linux `7.0.0-1020-azure` confirmed AVX-512F and OS vector state and passed both suites. The linked host build ID is `0c9669e23b99fc9ed946c434e7f89b0e` with debug-link CRC `c09e0dd8`. The provider build ID is `49e0dc894d885f16ace4fd3638a4ce1a` with CRC `7f4a7252`. [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52465793577/job/162305359449) |
| Independent E1b re-review | PASS within scope | The reviewer independently parsed both ELF/debug pairs per architecture, recomputed debug-link CRCs and SHA-256, checked code and unwind equivalence to the previously reviewed linked packages, and reconciled both sets of native test results. |
| Production deployment E1b | BLOCKED | No distinct production host or collector was identified. Runtime policy and retention claims are limited to the CI fixtures. |

All eight downloaded executable and symbol file digests matched their runtime summaries. On both architectures, the reviewer found the host and provider's `.text`, `.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table`, `.rela.dyn`, `.rela.plt`, `.rodata` and `.plt` identical to the corresponding `a09ee01` binaries. Both native runners loaded the newly packaged provider from the reference host. The reviewer approved the CI scope. The Rust host's own adoption of the synthetic process controls and any production crash-collector retention remain outside this evidence.

SC-12 covers secret lifecycle, AC-3 debugger access, CM-2 runner configuration, SA-11 independent tests and SR-4 matching build evidence. Prior Power of Ten evidence for bounded code and explicit ownership applies at its reviewed boundary. The binary check hashes only the package files, and the synthetic code verifies loss of access to the unlinked core file on the runner. No physical-media erasure is asserted. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
