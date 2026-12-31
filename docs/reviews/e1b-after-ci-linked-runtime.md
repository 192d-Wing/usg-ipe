# Provider-wide E1b after the combined native CI audit

**Release decision remains HOLD.** The next actionable gate in CI is proving that the linked Rust reference host establishes and enforces its Linux context policy while it owns keys. The combined job verified the matching-symbol host and provider and ran the synthetic controls on the same runner in a separate process. [Combined CI review](e1b-ci-linked-runtime.md)

## Scope and snapshot

Assessment date 2026-12-29 UTC. The isolated checkout was clean at `ca6d938d9dc815a1b37a5f8047f4090efa0886bb` (tree `577ffda205838cdef1a56d7fe4273814448eadbd`). The development checkout retains prior work. Codex compared the linked host test entry points and the synthetic Linux context fixture. No production code or settings changed. The last native run used Rust 1.100.0 for the host and provider and Linux `7.0.0-1020-azure` for both CPU targets. [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52465793577)

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 64 passes and one separately measured stack fixture. No new native context tests were run for this assessment.

The read-only automated reviewer `runtime_gate_priority` independently confirmed that the existing policy changes are confined to the synthetic process and the linked host's effective policy remains unverified.

| Gate | Status | Evidence and next check |
|---|---|---|
| CI host/provider identity and synthetic OS controls | PASS within scope | Independent native approval covers the linked executable/debug pairs and separate synthetic capture, denial and cleanup cases. [Combined CI review](e1b-ci-linked-runtime.md) |
| E1b-CI-HOST-CONTEXT | BLOCKED on evidence | Confirm policy establishment and verification inside the linked host before it loads or generates keys and at worker startup. Exercise caught-signal handling on the crypto worker, debugger denial for the intended principals, and dump suppression in isolated executions of the matching-symbol host using synthetic keys. Verify normal lifecycle under those same settings and obtain independent review on both native CPU targets. [Linked host check](../../ci/check-reference-elf.sh) · [Synthetic policy fixture](../../ci/os-context-check.c) |
| E1b-DEPLOYMENT | BLOCKED on evidence | A distinct production service requires its host/provider build identity, effective launch and kernel policy, and crash-collector access, forwarding and retention evidence. [Deployment assessment](e1b-os-context.md) |

No new residual copy or leak was established. The host owner defines the worker signal and diagnostic policy, the CI owner retains matching build and test evidence, and the platform owner supplies any production evidence. The selected engineering control mapping is SC-12 for secret custody, AC-3 for diagnostics access, CM-2 for effective settings, SA-11 for independent verification and SR-4 for artifact identity. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
