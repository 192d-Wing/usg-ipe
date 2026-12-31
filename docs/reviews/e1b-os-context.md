# E1b asynchronous Linux context assessment

**Release decision remains HOLD.** Deployment verification is blocked for ARM64 and AVX-512 Linux. The available binaries belong to the CI reference host.

## Snapshot and evidence

Assessment date 2026-12-29 UTC. The isolated production checkout was clean at `a09ee01fd2a1010c2cfd01155eb0a0bf168bb7b2` (tree `1e44a3eb08a081e006516f21effd564b13dfc411`). The development workspace retains earlier work. The local execution host reports Darwin ARM64. The reference host CI used Rust 1.100.0 and Linux `7.0.0-1020-azure` on Neoverse-V3 and EPYC 9V74. The repository workflow and GitHub API checks found an assurance workflow, zero deployment records, zero named deployment environments and zero registered repository runners. Querying the optional AVX-512 runner variable returned HTTP 404. No deployed process identity, kernel or service policy was available. [Reference host evidence](e1b-host-keymat-handoff.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52454219086) · [Assurance workflow](../../.github/workflows/assurance.yml)

Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 64 passing tests, with one separately run stack fixture ignored. Those tests establish repository behavior within their scope. They do not test deployment capture or retention. No new capture test was executed or deployment setting changed. Independent read-only automated reviewer `os_context_boundaries` confirmed the artifact and scope reconciliation. Independent deployment re-review remains blocked.

## Gates

| Gate | Status | Required deployment evidence |
|---|---|---|
| E1b-OS-SIGNAL | BLOCKED | Record the actual service's thread signal masks, installed handlers and signal stack policy. On an isolated equivalent service, use synthetic data and verify which contexts can be saved and how their lifetime is controlled. Linux may save processor context into a user-space frame as part of signal delivery. [Linux signal handling](https://man7.org/linux/man-pages/man7/signal.7.html) |
| E1b-OS-DEBUG | BLOCKED | Record service identity, namespace and effective capabilities, dumpable state, tracing policy and approved exceptions. Verify the intended debugger access decisions under the real service identity with a synthetic fixture. [Linux Yama documentation](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) |
| E1b-OS-CRASH | BLOCKED | Verify whether a crashing synthetic service leaves a core file or sends its state to a collector. For authorized collection, verify storage, access, forwarding and deletion against the deployment retention policy. Check effective routing as well as core limits, since Linux can ignore `RLIMIT_CORE` when piping a dump to a program. [Linux core dump behavior](https://man7.org/linux/man-pages/man5/core.5.html) |
| Independent deployment re-review | BLOCKED | Platform owner supplies the identified build and runtime evidence on both targets. A reviewer verifies the results, any corrective changes and their effective settings. |

Each row is missing evidence. This assessment established no new deployment leak or confirmed control gap to remediate. Acceptance requires an authorized isolated fixture for each actual service configuration, the matching host/provider and kernel identities, and an approved capture, access and retention boundary. Exercise only synthetic processes and record outcomes without retaining their raw state as audit evidence.

The selected-control crosswalk is SC-12 for secret handling, AC-3 for access, CM-2 for effective configuration, SA-11 for independent verification and SR-4 for artifact identity. Prior Power of Ten checks for ownership and wiping cover the reviewed userspace paths. Platform context handling requires deployment-specific evidence. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
