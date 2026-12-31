# Provider-wide E1b after the reference host policy review

**Release decision remains HOLD.** The next blocker is matching the deployed ARM64 and AVX-512 Linux services to the audited reference profile and verifying their effective runtime and retention controls. The linked reference host passed its native CI review. [Reference-host process-policy review](e1b-reference-host-process-policy.md)

## Snapshot

Assessment date 2026-12-29 UTC. The isolated checkout was clean at `5566b2a129ba3271f9a0e10995abbd05828ab495` (tree `bc5a42e8a899ba26ac92b00b05e1e81f0151b140`). The development workspace retains prior changes. Codex reconciled the host policy source, existing reports and native logs. No code or settings changed. CI used Rust 1.100.0 and Linux `7.0.0-1020-azure` on ARM64 and AVX-512 x86-64. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52467092658)

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 64 passes and one separately measured stack fixture ignored by default. No new native or deployment tests were run for this prioritization.

Read-only automated reviewer `post_policy_priority` independently confirmed the deployment priority and verified the in-tree caller scope of the PPK convenience API.

| Gate | Status | Evidence and acceptance |
|---|---|---|
| E1b-CI-HOST-CONTEXT | PASS within scope | Independent review verified linked-host pre-key policy and live synthetic Child SA behavior for the selected signal, same-UID debugger denial and isolated direct-to-file crash route. [Reference-host process-policy review](e1b-reference-host-process-policy.md) |
| E1b-DEPLOYMENT-HOST | BLOCKED | The deployment owner must identify each installed host and provider, matching symbols, concrete key-handling paths, and kernel profile. Independently verify equivalence or review the differing linked paths. [Prior deployment scope](e1b-after-os-context-reference.md) |
| E1b-DEPLOYMENT-CONTEXT | BLOCKED | Verify effective service and worker signal policy, authorized debugger access and actual crash routing. Exercise capture, access, retention and deletion where a production collector is enabled, using an isolated equivalent service and synthetic data. Document approved privileged access and snapshot boundaries as applicable. [Deployment assessment](e1b-os-context.md) |
| Deployment-specific public API reachability | BLOCKED on scope | Older evidence excludes the public by-value `Schedule::mix_ppk` wrapper with externally constructed inline keys. Its only in-tree caller is the codec test and the FSM uses the borrowed in-place path. Review the wrapper if it is part of the supported production surface. [Rekey scope](e1b-prf-rekey-owners.md#verification) |

The platform owner supplies an identified environment and effective configuration. The independent reviewer ties the test results and any approved exclusions to those artifacts and settings. This assessment established no new leak or code-level blocker for the exercised CI profile. The control mapping covers AC-3 for capture access, CM-2 for effective settings, SC-12 for secret custody, SA-11 for independent verification and SR-4 for build identity. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
