# Provider-wide E1b after native OS-context CI

**Release decision remains HOLD.** The next blocker is deployment equivalence and effective policy evidence for ARM64 and AVX-512 Linux. The reference host and synthetic OS-context cases have independent sign-off within their respective CI scopes. Production host identity, actual service configuration and capture retention remain open. [Reference host](e1b-host-keymat-handoff.md) · [Reference OS context](e1b-os-context-reference.md)

## Snapshot and checks

Assessment date 2026-12-29 UTC. The isolated production checkout was clean at `569b77b7544adcc5704b7451d29abb34ac83cd21` (tree `984cc29d06fa43cb72999b2c58130560737b10ad`). The shared workspace retains prior changes. Codex reconciled the two independent CI sign-offs against the provider inventory and the existing deployment assessment. No code or runtime settings changed. The native OS-context results use Linux `7.0.0-1020-azure`. The matching-symbol reference host used Rust 1.100.0 at `a09ee01`. [Native context CI](https://github.com/1456055067/usg-ipe/actions/runs/52465167534) · [Native host CI](https://github.com/1456055067/usg-ipe/actions/runs/52454219086)

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite had 64 passing tests and one separately measured stack fixture ignored by default. No new native or deployment tests were run for this prioritization.

The read-only automated reviewer `deployment_priority` independently confirmed the remaining deployment gate and distinguished it from the prior CI approvals.

| Gate | Status | Acceptance evidence |
|---|---|---|
| CI reference host KEYMAT and OS-context controls | PASS within scope | Prior independent review of the linked host/provider, and native synthetic signal, debugger, and direct-to-file crash results. |
| E1b-DEPLOYMENT-HOST | BLOCKED | The platform owner identifies the actual service, host and provider build IDs and matching symbols on both targets. Demonstrate equivalence to the reviewed linked path or review the actual build, including host-compiled generic paths and deployment-reachable APIs such as the by-value `Schedule::mix_ppk` wrapper if used. [Host scope](e1b-after-sample-in-ball.md#acceptance) |
| E1b-DEPLOYMENT-CONTEXT | BLOCKED | The platform owner documents the effective worker signal and stack configuration, debugger principals and exceptions, and the actual dump route. Verify the controls with synthetic data under equivalent service identity, capabilities, kernel and collector settings. Confirm whether retained artifacts are created, who can access them and how deletion is enforced. The CI fixture used a temporary private file route. [Deployment assessment](e1b-os-context.md) |
| Independent deployment sign-off | BLOCKED | Bind the results and any approved residual risk to the deployed build and configuration. No new production leak was confirmed. |

The selected engineering control mapping is AC-3 for capture access, CM-2 for effective configuration, SC-12 for key handling, SA-11 for independent verification and SR-4 for build identity. The platform owner and reviewer should distinguish evidence observed on the live configuration from synthetic tests on its isolated equivalent. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
