# E1b runtime policy in the linked Linux reference host

**Release decision remains HOLD.** This audit covers the linked Rust reference host and its provider in native ARM64 and AVX-512 Linux CI. Effective policy and retention for distinct production services remain separate evidence.

## Snapshot and finding

Codex implemented GitHub-verified commit `5566b2a129ba3271f9a0e10995abbd05828ab495` (tree `bc5a42e8a899ba26ac92b00b05e1e81f0151b140`) from `ca6d938`. The isolated checkout matched the staged tree. The development workspace retains earlier work. The native package uses Rust 1.100.0. The separate read-only reviewer is `host_process_policy_review`. [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52467092658)

| Finding | Baseline and impact | Correction |
|---|---|---|
| E1b-CI-HOST-CONTEXT · Evidence gap | The prior native jobs verified signal and dumpability controls in a separate synthetic process. No effective policy check occurred in the linked reference host before it acquired keys. No host leak was established. | The CI owner builds an executable whose main sets and verifies non-dumpability and blocks the selected diagnostic signal before choosing any key-acquiring mode. The lifecycle worker verifies both controls with installed synthetic SAs and checks them again after rekeys and deletion. [Prior CI audit](e1b-ci-linked-runtime.md) · [Host startup](../../ci/reference-host.rs) |

The linked host is single-threaded. The parent sends its live synthetic-SA child one `SIGUSR1`, tests same-UID debugger attachment and asks the worker to consume the waiting signal synchronously without unblocking it. A separate execution of the same host deliberately aborts with a synthetic installed SA and a nonzero core limit. Both are isolated on a disposable CI runner. The positive C fixture exercises signal and register capture, permitted parent/child debugging, and direct-to-file core routing. The harness checks absence of a linked-host core on that route, removes the positive core and restores the runner's previous routing. No raw captures enter uploaded artifacts. [Host interaction](../../ci/check-host-context.py) · [Isolated core routing](../../ci/check-os-context.sh)

The signal probe observes a live-SA checkpoint in the linked host. The earlier native fixture separately demonstrates saved register context for this signal. The result covers the chosen signal, same-UID unprivileged debugger scenario and tested direct core route. Privileged tracing, other signals, kernel snapshots and production collector retention remain outside the tested scope. [Linux dumpability](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) · [Linux signal masks](https://man7.org/linux/man-pages/man3/pthread_sigmask.3.html)

## Verification

| Gate | Status | Evidence |
|---|---|---|
| Local checks | PASS | `cargo fmt --all --check`, locked Clippy with warnings denied and locked release tests with `RUSTFLAGS=-Dwarnings` passed. The release suite had 64 passes and one separately measured stack fixture. Shell and Python syntax checks passed. |
| Native ARM64 | PASS | Neoverse-V3 on Linux `7.0.0-1020-azure` passed linked lifecycle and rollback/unwind, live-host debugger denial and signal handling, and synthetic crash suppression. Host build ID `98bb6eba4c794a3399c7e077ec8dec57`, CRC `4df0827c`. Provider build ID `e713a5246f17b8b4b5554caac5ec0136`, CRC `fb1e5161`. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52467092658/job/162309621690) |
| Native AVX-512 x86-64 | PASS | Intel Xeon 6973P-C passed the AVX-512F and OS state check and the same linked lifecycle, live-host policy and crash probes. Host build ID `3c2803efb128b24a1ff6695584620a16`, CRC `91ffa18f`. Provider build ID `c2224a718e02ef34f3b6199df31eaaf3`, CRC `9284b0e1`. The first two native x86-64 jobs landed on EPYC 7763 runners without AVX-512F and stopped at the feature check. [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52467092658/job/162311235764) |
| Independent re-review | PASS within scope | The reviewer checked matching-symbol binaries and the startup and live-worker instructions on both architectures, then reconciled the positive controls, hardened cases and lifecycle logs. No in-scope finding remains. |
| Provider-wide E1b | BLOCKED | A distinct deployment still needs service identity, effective policy and artifact-retention evidence. [Deployment assessment](e1b-os-context.md) |

SC-12 maps to protection while keys are live, AC-3 to diagnostic access, CM-2 to process policy, SA-11 to synthetic verification and SR-4 to host/provider identity. Relevant Power of Ten checks cover explicit policy failures, bounded probe time, narrow signal scope and locked warning checks. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

## Independent artifact review

**ARM64.** The reviewer checked the exact host and provider build IDs, debug-link CRCs and four SHA-256 digests. The provider's executable, unwind, relocation and read-only sections matched the corresponding prior ARM64 artifact. In the host, the calls to set dumpability at `0xbbe8`, block the signal at `0xbc34` and verify effective policy at `0xbc78` precede the lifecycle, rollback and live-SA crash branches. The live callback checks the effective state, synchronously consumes the pending signal at `0xc2f0` and rechecks policy at `0xc2fc`. The independent ARM64 verdict passes.

**AVX-512 x86-64.** The reviewer checked the exact host and provider build IDs, debug-link CRCs and four SHA-256 digests. The provider's reviewed sections match the prior AVX-512 package. Instructions at `0x1091c`, `0x109d3` and `0x10a53` set dumpability, block the signal and verify the policy before all scenario calls. The live callback consumes the queued signal at `0xaa79` and rechecks policy at `0xaa88`. The independent AVX-512 verdict passes.
