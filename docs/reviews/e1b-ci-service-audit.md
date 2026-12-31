# E1b OS-context audit on native Linux CI

The ARM64 and AVX-512 Linux CI jobs passed the linked host and provider audit on 2026-12-29. The audit boundary was confirmed as native GitHub CI. A release to a separate environment remains on hold pending evidence tied to that environment.

## Snapshot and artifacts

Attempt 4 rebuilt clean commit `5566b2a129ba3271f9a0e10995abbd05828ab495` and tree `bc5a42e8a899ba26ac92b00b05e1e81f0151b140` with Rust 1.100.0 on Linux `7.0.0-1020-azure`. Each job confirmed that the linked Rust host loaded the packaged `libusg_ipe.so`. The build-ID and CRC checks paired each ELF with its debug file. The `reference-elf.txt` artifact records all four SHA-256 digests for each platform. [CI attempt 4](https://github.com/1456055067/usg-ipe/actions/runs/52467092658/attempts/4)

| Native runner | Host build ID and symbol CRC | Provider build ID and symbol CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `3f2e326424cd40883dc421b4c0b700da` · `58d9fc86` | `e88616126f7268bb9b725b8de27c2191` · `23374ec1` |
| x86-64 Xeon 6973P-C with AVX-512F and OS vector state enabled | `51d7bb7b72ae449d41ebcc624b3580c1` · `d300cbfe` | `562943cff593356697656c022b508258` · `f823ac90` |

## Verification

| Gate | Result | Evidence |
|---|---|---|
| ELF identity | PASS | Both live test jobs verified matching build IDs and debug-link CRCs and ran with the packaged provider. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52467092658/job/162336580231) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52467092658/job/162336580002) |
| Signal and debugger | PASS | The linked host enabled its policy before acquiring keys. With a synthetic Child SA installed, `SIGUSR1` remained pending until consumed synchronously, and same-UID debugger attachment was denied. Positive fixtures demonstrated unmasked scalar and vector capture and debugger access to a dumpable child. |
| Crash suppression and fixture retention | PASS | On an isolated direct-to-file core route, the positive fixture produced a core, verified register notes and unlinked it. The linked host produced no core after a deliberate crash with a synthetic SA and a nonzero core limit. The harness checked that no core files remained and restored the original route. The workflow uploaded binaries, symbols and logs only. |
| Linked lifecycle | PASS | Both architectures passed negotiation, ESP, both rekeys, deletion, rollback and callback unwind. |
| Local checks | PASS | On the pinned checkout, `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --release --locked --offline` passed. The release suite reported 64 passed and one ignored stack fixture. |
| Independent CI re-review | PASS | Read-only automated reviewer `deployment_audit_scope` independently parsed the fresh ELFs and symbol files, verified the build-ID notes, debug sections, debug-link names and CRCs, and reconciled all SHA-256 digests and probe logs. All allocatable file-backed sections and their virtual addresses matched the prior reviewed artifacts on each architecture, apart from the build-ID notes. [Prior review](e1b-reference-host-process-policy.md) |

The rerun covered the single-threaded linked host, the selected signal, the same-UID debugger case and the isolated core-file route. Privileged debugging, other signals, snapshots and external crash-collector retention were outside this scope. No new code or service-setting changes were needed. [Test harness](../../ci/check-os-context.sh) · [Linked-host policy probes](../../ci/check-host-context.py)

The evidence maps to AC-3 for diagnostic access, CM-2 for effective policy, SC-12 for key custody, SA-11 for verification and SR-4 for artifact identity. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
