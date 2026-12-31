# Provider-wide E1b after the reference-host KEYMAT review

**Release decision remains HOLD.** The next provider-wide gate is asynchronous Linux context handling on the actual deployment. Identify the deployed host and kernel on each Linux target, then determine what can save, read or retain secret-bearing registers while cryptographic operations are in progress. [Reference-host review](e1b-host-keymat-handoff.md) · [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory)

## Snapshot and evidence

Assessment date 2026-12-29 UTC. The isolated production checkout was clean at `a09ee01fd2a1010c2cfd01155eb0a0bf168bb7b2` (tree `1e44a3eb08a081e006516f21effd564b13dfc411`). The development workspace retains prior changes and evidence reports. Codex compared the latest scope with source, CI packaging and the provider inventory. No production code or deployment settings changed in this assessment.

Separate read-only automated reviewer `os_context_priority` confirmed the prioritization. No new deployment leak was established. Runtime approval remains blocked on deployment evidence.

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed, with 64 tests passed and one separately measured stack fixture ignored by default. The native host and provider artifacts used Rust 1.100.0 and verified split symbols. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52454219086)

| Gate | Status | Evidence |
|---|---|---|
| Child SA KEYMAT in the CI reference host | PASS within scope | The independent review covered normal return, callback unwind, SAD rejection and rollback, both rekeys and deletion on native ARM64 and AVX-512 Linux. [Reference-host review](e1b-host-keymat-handoff.md) |
| E1b-OS-CONTEXT | BLOCKED on evidence | Linux signal delivery can save processor context in a userspace signal frame. The reviewed provider's ordinary return and Rust unwind paths do not establish handling of that saved context. No deployed kernel, process policy or capture behavior was verified in this assessment. [Linux signal-return documentation](https://man7.org/linux/man-pages/man2/sigreturn.2.html) |
| E1b-DEPLOYMENT-HOST | BLOCKED on evidence | Confirm which executable and provider are deployed. Any distinct host instantiation needs its own matching-symbol coverage. Check optional API reachability, including the public by-value `Schedule::mix_ppk` when used with inline keys. [Schedule API](../../src/schedule.rs#L138) |

## Acceptance

The platform owner records the actual ARM64 and AVX-512 Linux kernel and host builds and the process policies for signal handlers and stacks, tracing, core dumps and crash collection. Define whether each saved context must be prevented, restricted to an approved trust boundary, or erased within a specified lifetime. Verify the chosen controls with synthetic markers and isolated native fixtures, including the handling and retention of any resulting crash artifacts. The independent reviewer checks effective deployment configuration and test evidence tied to the actual host and kernel. Require a justified disposition for any remaining privileged access or capture path. [Linux signal-return documentation](https://man7.org/linux/man-pages/man2/sigreturn.2.html) · [Linux kernel core dump settings](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html#core-pattern)

Map key-lifecycle coverage to SC-12, access to saved state to AC-3, configuration to CM-2, independent testing to SA-11 and artifact identity to SR-4. Existing userspace Power of Ten checks for scoped ownership and bounded scratch continue to apply at their reviewed boundary. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
