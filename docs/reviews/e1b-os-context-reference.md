# E1b Linux OS context in the CI reference environment

**Release decision remains HOLD.** This assessment covers a synthetic process profile on disposable hosted ARM64 and AVX-512 Linux runners. The deployed service and its actual crash collector remain a separate evidence boundary. [Deployment assessment](e1b-os-context.md) · [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52465167534)

## Snapshot and scope

Codex implemented GitHub-verified commit `569b77b7544adcc5704b7451d29abb34ac83cd21` (tree `984cc29d06fa43cb72999b2c58130560737b10ad`) from `a09ee01`. The isolated checkout matched the staged tree. The shared workspace retains prior changes. Production Rust and protocol code were unchanged. The separate read-only reviewer is `reference_context_review`.

Both targets ran Linux `7.0.0-1020-azure` with `ptrace_scope=1`. The ARM64 runner used Neoverse-N2. The x86-64 runner used EPYC 9V74 and passed the CPU and OS AVX-512F check. The optimized fixtures were compiled with `cc -std=c11 -O2 -Wall -Wextra -Werror`. Native fixture SHA-256 values were `a84d47d341f11493e147496a61d5a84b168f91b31d5d014d281f5c55a98ffdec` on ARM64 and `65cfa41450c9c048ca9e7c964c4c093a932c53d9b74079b1bd2e33851b26e40d` on x86-64. The fixture contains only public synthetic markers and runs with an empty environment except for a fixed system path. [Fixture](../../ci/os-context-check.c) · [Runner harness](../../ci/check-os-context.sh)

## Findings and verification

| Finding | Confirmed reference behavior | Control and result |
|---|---|---|
| E1b-OS-SIGNAL · High | An unmasked, thread-directed caught signal created a user-space frame with both synthetic scalar and vector markers on the owned alternate stack. The markers remained readable from that mapping after handler return. | The fixture blocks the signal across the marked interval, confirms it is pending, clears the registers and unmasks. The handler then runs, and the stack contains neither marker. The fixture disables, wipes, verifies and releases its alternate stack. Both targets passed. [Linux signal handling](https://man7.org/linux/man-pages/man7/signal.7.html) |
| E1b-OS-DEBUG · High | Under the hosted runner's tracing policy, the parent could attach to its dumpable synthetic child and read both markers from register sets. | The otherwise equivalent child sets `PR_SET_DUMPABLE=0`. The same parent is denied attachment with `EPERM`. The positive control's read buffer is explicitly wiped and checked. Both targets passed. [Linux dumpability](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) · [Linux Yama](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) |
| E1b-OS-CRASH · High | A dumpable synthetic child produced a private core containing both markers in ELF notes when the runner was configured for direct file routing. | The harness verified file ownership and permissions, unlinked the positive fixture and checked absence. The non-dumpable child produced no core under the same nonzero core limit. The hosted runner's original routing was restored and checked. Both targets passed. [Linux core dumps](https://man7.org/linux/man-pages/man5/core.5.html) |

The reference harness changes core routing only inside a dedicated disposable hosted VM. It tests the kernel-to-file route in a private temporary directory. It uploads outcome summaries and fixture hashes only. File absence after unlink establishes logical retention behavior for this directory. Physical media erasure, privileged debugger and snapshot custody, uncaught or synchronous signals, and the execution of deployed crash collectors remain outside this evidence. The signal result concerns the test thread and selected caught signal. [Workflow](../../.github/workflows/e1b-os-context.yml)

## Gate record

| Gate | Status | Evidence |
|---|---|---|
| Local Rust checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed with 64 passing tests and one separately measured stack fixture ignored. No production code changed. |
| Fixture checks | PASS | `bash -n ci/check-os-context.sh` and optimized warning-free Linux target cross builds for both architectures passed. Native positive and hardened fixture cases passed on both targets. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52465167534/job/162303293652) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52465167534/job/162303294059) |
| Independent re-review | PASS within scope | The reviewer matched the three fixture files to the signed commit, checked the native summaries and independently verified the positive controls, hardened cases, cleanup and summary-only artifact boundary. |
| Provider-wide E1b | BLOCKED | The platform owner still needs to identify production hosts and establish actual service signal handling, authorized debugger controls, crash routing and collector retention. [Deployment gap](e1b-os-context.md) |

The CI owner maintains the synthetic fixture and the platform owner is responsible for deploying or approving equivalent controls. The selected NIST engineering crosswalk maps access to AC-3, effective configuration to CM-2, secret lifetime to SC-12, test evidence to SA-11 and artifact identity to SR-4. The Power of Ten checks include bounded memory scans, test deadlines, checked ELF ranges and warning-free builds. The debugger fixture has a deliberate assembly wait bounded externally by child cleanup and the parent alarm. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
