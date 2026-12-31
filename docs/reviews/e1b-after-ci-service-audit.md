# Provider-wide E1b after the native CI service audit

**Release decision remains HOLD.** The next blocker is erasure evidence for supported library entry points outside the linked reference host's call paths. The first confirmed coverage gap is the exported `Schedule::mix_ppk` convenience API. No secret spill was established in this assessment.

## Snapshot and scope

This is a prioritization review of clean commit `5566b2a129ba3271f9a0e10995abbd05828ab495`, tree `bc5a42e8a899ba26ac92b00b05e1e81f0151b140`, on 2026-12-29 UTC. The confirmed audit environment is native ARM64 and AVX-512 GitHub CI. Attempt 4 built both packages with Rust 1.100.0. The development workspace retains prior changes. No implementation or deployment changed. [CI service audit](e1b-ci-service-audit.md)

| Gate | Status | Evidence and acceptance |
|---|---|---|
| Linked reference host and provider | PASS | Independent attempt 4 re-review reconciled the exact ELF and symbol pairs and passed the scoped synthetic runtime probes. [CI service audit](e1b-ci-service-audit.md) |
| Public PPK key ownership | BLOCKED | The read-only automated reviewer `closure_priority` verified that `Schedule::mix_ppk` is a defined global, default-visibility dynamic symbol in both fresh provider ELFs. The method accepts and returns `Keys` by value. The codec test calls it and the FSM uses `mix_ppk_in_place`. An external Rust host can construct inline `Keys` that were outside the earlier rekey evidence. [Public wrapper](../../src/schedule.rs#L138) · [FSM call](../../src/ike_fsm.rs#L1535) · [Prior rekey scope](e1b-prf-rekey-owners.md#verification) |
| Provider release surface | BLOCKED | The release owner must reconcile supported external Rust entry points and host-instantiated paths with the erasure evidence or document justified exclusions. Start with the exported PPK wrapper. Preserve compatibility unless a narrower API is explicitly approved. [Library packaging](../../README.md#L84) |
| Distinct deployment | Conditional | If the release extends beyond the CI reference environment, tie the installed host and provider to matching symbols and verify effective signal, debugger and crash retention controls for that environment. [Deployment evidence scope](e1b-after-reference-host-process-policy.md) |

The provider owner should exercise PPK with caller-constructed inline `Keys` from an external Rust host on both native targets, using both supported PRFs. Acceptance requires matching-symbol inspection of caller and provider copies, spills and registers on success, error and synchronous unwind, followed by independent re-review. Keep the original PPK functional checks. A caller-owned in-place API is an option if the review confirms a gap and the release owner approves the compatibility impact.

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --release --locked --offline` passed on the pinned checkout. The release suite had 64 passes and one ignored stack fixture. This assessment did not rerun native probes or perform an erasure audit of the wrapper.

SC-12 maps to key ownership, SA-11 to independent verification and SR-4 to linking the evidence to the shipped binaries. The applicable Power of Ten checks cover limiting secret scope and verifying success and failure at API boundaries. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
