# RT10-P2b NAT expiry and multiple Child SA review

Date: 2026-12-31 UTC. **Decision: scoped PASS for the ARM64 Linux reference host; release HOLD.** This extends the [actual-NAT baseline](rt10-actual-nat-2026-12-31.md), without changing the signed `6a82a78` release candidate or claiming an independent-peer result.

## Scope, snapshot and reviewer

The primary Codex agent implemented and ran the Rust host fixtures and Linux namespace runner. An independent read-only automated agent, `nat_expiry_review`, reviewed the draft obligation, source, matching ELF and retained evidence. No human approval is claimed. The working tree was already dirty at HEAD `7fb3bf1`; HEAD alone is not an identity for this test.

| Input | SHA-256 |
| --- | --- |
| `examples/ike_two_node.rs` | `cb23f4aefc4dec2a3fb8ae0ab801e7de185fa11fbc192abb5a45162912803a26` |
| `ci/two-node-nat-vm.sh` | `d656545120dbf1e054e3ef4dc913d0bdcb32d232d5f20052b1adb4837de42806` |
| `src/ike_fsm.rs` | `a2b1ec469d9bb37432f0a1d431aa452212d3b0308bec8fb0df11235d7b5a8c97` |
| `src/esp_dataplane.rs` | `7219bfb4191fe7b144839eefd6248c65b7db561b1938baf796de720073402eda` |
| `Cargo.lock` | `e9aef46e68749413223b7f51f8fa46013b6fff99c1ede93ccb39174886c4287f` |

All three runs used the same ARM64 Linux ELF SHA-256 `f3b5df1cce4022f23d9c6c7c7701bea5347b7bea00a2f4297a0c9125783914c1`, symbol-bearing Build ID `af9f380be1b120862475e0f571bf723d8c13aba1`. It was built offline from this worktree in cached `docker.io/library/rust:alpine` digest `sha256:e65fcdb83de760cfe701408c6f2d31e05dca6f089b9f84110e558baff0ee89c5` (Rust 1.101.0, `aarch64-unknown-linux-musl`). The isolated VM ran kernel `7.2.7-200.fc44.aarch64`. These are unsigned development artifacts.

## Standards and test method

The relevant obligation is [draft-ietf-ipsecme-ikev2-reliable-transport-10 §3.6](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-reliable-transport-10#section-3.6): with NAT, ESP uses UDP independently of the TCP IKE mapping; the non-NAT peer updates the ESP destination after authenticating traffic from a new tuple and uses that destination for other ESP SAs under the IKE SA, while leaving the IKE TCP endpoint unchanged. [RFC 7296 §2.23](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23), [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html), and [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html) govern NAT detection, UDP ESP and integrity/replay checks. The tested private-use reliable-transport Notify is not an assigned draft codepoint.

The [retained evidence](evidence/private-transport-nat-next/) contains three isolated namespace runs. Each uses initiator-only SNAT, separate TCP IKE mapping `:55001` and UDP ESP mappings, standalone ML-KEM-1024, ML-DSA-87, AES-256-GCM implicit IV, two-node ESP probe/echo, Child SA operations and IKE rekey. The runner asserts the observations and removes its namespaces and ephemeral credentials on exit.

| Run | Result | Witness |
| --- | --- | --- |
| Keepalive control | PASS | Three one-byte UDP keepalives traversed the router's forward chain; both rekeys and three ESP phases completed with the remapped source `:55002`. |
| Controlled idle expiry | PASS, scoped | Both peers suppressed keepalives. The runner inserted a new SNAT rule 27 seconds after phase-one echo; fresh ESP was sent at 32 seconds after node start, beyond the 25-second UDP conntrack timeout. The pre-switch old `:55000` rule and post-switch new `:55003` rule each recorded one mapping-creation packet. The responder rejected the constructed bad-tag packet without changing its saved `:55000` endpoint, then authenticated fresh ESP from `:55003` and replied there. Both rekeys and bidirectional ESP succeeded. This demonstrates recreation after the idle interval; the exact kernel expiry instant was not captured. |
| Two active Child SAs at remap | PASS, scoped | The initiator cached marker-2 ESP under Child A, then `CREATE_CHILD_SA` installed Child B without deleting A. After UDP rebind, the responder authenticated A's SPI from `:55002`, changed the shared ESP endpoint from `:55000` to `:55002`, and its reply used B's SPI. The initiator verified B's inbound SPI. IKE TCP remained at `:55001`. The constructed bad-tag and duplicate packets were rejected without endpoint reversal. The labels in host logs identify known fixture packet order; the dataplane returns one error type rather than distinct tag/replay error codes. |

The old and new SPI relationships, zero deletions before the multi-Child exchange, endpoint transitions, three keepalives in the control, zero keepalives in the expiry case, and matching ELF are asserted or recorded in the retained logs. The runner command was `podman machine ssh 'bash /Users/jwillman/Dev/usg-ipe/ci/two-node-nat-vm.sh OUTPUT /private/tmp/ipe-nat-build/target/release/examples/ike_two_node MODE'`. `OUTPUT` was `/private/tmp/ipe-nat-control-final`, `/private/tmp/ipe-nat-expiry-final`, or `/private/tmp/ipe-nat-multi1`, respectively; `MODE` was `run-separate-nat`, `run-separate-nat-expiry`, or `run-separate-nat-multi`. Each invocation exited zero. No packet capture, direct conntrack-table snapshot, independent implementation, or native x86-64 run is claimed.

## Build gate and findings

`cargo fmt --all -- --check`, `git diff --check`, `bash -n ci/two-node-nat-vm.sh`, and `cargo clippy --locked --offline --all-targets -- -D warnings` passed locally on macOS. `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release -q` passed suites of 14, 5, 2, 22 and 56 tests, with one ignored tunnel test. The ARM64 release example built and all three native ARM64 Linux namespace fixtures passed. Native ARM64 Clippy is absent from the cached build image. The source has no protocol-library edit; the initial review's R1 successful Child/IKE rekey ordering was rechecked through these host runs, while failed-install cases rely on their existing tests.

**RT10-P2b · Medium · Scoped PASS.** Location: `examples/ike_two_node.rs`, `ci/two-node-nat-vm.sh`, retained expiry and multi logs. Earlier tests did not deliberately expire a NAT mapping or demonstrate endpoint propagation across two Child SAs. Impact was unverified recovery and cross-SA ESP routing. Requirement: draft-10 §3.6. Owner: reference-host/transport QA. Corrective action completed: controlled idle and A-to-B remap fixtures. Acceptance: matching ELF, old/new SNAT creation, authenticated endpoint move with unchanged TCP, both Child SPIs active, bidirectional ESP and independent review. Re-review: independent automated scoped PASS; no human approval.

**RT10-P2c · Medium · BLOCKED evidence.** Location: private-use transport profile and interoperability boundary. Both nodes use this project's code, so independent draft interoperability remains unproven; the user deferred this test. Owner: interoperability QA. Acceptance: a separately implemented compatible peer and wire-level evidence. Re-review: BLOCKED.

**RT10-P4 · Medium · BLOCKED target evidence.** Location: CI target matrix. The new host modes were tested on native ARM64 Linux only; no x86-64 Linux runner or Clippy-equipped ARM64 image was accessible in this workspace. Owner: CI maintainer. Acceptance: matching-symbol x86-64 Linux run and target Clippy logs for this exact candidate. Re-review: BLOCKED.

**RT10-P3 · Medium · BLOCKED provenance.** Location: dirty tree and unsigned local ELF. No clean, signed source-to-artifact release record binds this work to a distribution. The checkout has no configured Git remote and the available GitHub CLI cannot reach its API; no target signing identity was supplied. Owner: release engineering. Acceptance: clean candidate, pinned inputs, signed provenance and independent digest review. Re-review: BLOCKED.

Selected NIST SP 800-53 Rev. 5 engineering crosswalk: SI-10 covers authenticated endpoint changes and negative packet input; SC-8/SC-13 cover protected IKE/ESP transport; SA-11 covers repeatable native Linux fixtures; CM-2 and SR-4 remain blocked for a signed candidate. This is not a tailored baseline or formal assessment. The Rust-adapted Power of Ten screen finds bounded receive loops and checked test-host actions, but the expiry helper's bounded polling, host allocations, vendored unsafe code and full ten-rule coverage are not a complete deployed-system assessment. **Release remains HOLD.**
