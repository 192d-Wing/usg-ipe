# RT10-P2 actual NAT behavior review

Date: 2026-12-31. **Decision: scoped actual-NAT test PASS for the ARM64 Linux reference host; release HOLD.** This updates the NAT evidence gap in [RT10-P1](private-reliable-transport-raw-ip-2026-12-31.md). It does not amend the signed `6a82a78` release candidate or establish interoperability with an independent peer.

## Scope and snapshot

The primary Codex agent implemented the isolated test host mode and runner. An independent read-only automated reviewer, `rt10_nat_review`, reviewed the applicable draft obligations and final evidence. No human approval is claimed. HEAD is `7fb3bf1` in a preexisting dirty worktree, so these source digests, not HEAD alone, identify the tested inputs:

| Input | SHA-256 |
| --- | --- |
| `examples/ike_two_node.rs` | `79964f6f3155ed3a33e2d09b51183cf9f545ca35b30ef1f35bd88575d2d71ac7` |
| `ci/two-node-nat-vm.sh` | `62648e12c439df3aed8f2a504e3e49869e8c19004138597efeb4a21b1f7f45ad` |
| `src/ike_fsm.rs` | `a2b1ec469d9bb37432f0a1d431aa452212d3b0308bec8fb0df11235d7b5a8c97` |
| `src/esp_dataplane.rs` | `7219bfb4191fe7b144839eefd6248c65b7db561b1938baf796de720073402eda` |
| `Cargo.toml` / `Cargo.lock` | `c50f5e4f86b8dc992e69a4f1c10a74ccb3f8604811e9a7dca626379d1b6eff71` / `e9aef46e68749413223b7f51f8fa46013b6fff99c1ede93ccb39174886c4287f` |

The ARM64 Linux ELF SHA-256 is `baab772e488ab32f21df3d783a4c4bd5cce53eadcb88115661baebbf6e36ed0c`, with symbol-bearing Build ID `81c8d7d52d31af865079b8b1e16ba3e38cb52958`. It was built offline with cached `docker.io/library/rust:alpine` digest `sha256:e65fcdb83de760cfe701408c6f2d31e05dca6f089b9f84110e558baff0ee89c5` (Rust 1.101.0, `aarch64-unknown-linux-musl`). The Linux VM reports `aarch64`, kernel `7.2.7-200.fc44.aarch64`. These are unsigned development artifacts, not release provenance.

## Test and standards trace

The runner created separate initiator, router and responder network namespaces, with two veth links and IPv4 forwarding. Its router used nftables SNAT to translate initiator IKE TCP/4500 to `10.91.61.1:55001`, initial ESP UDP/4500 to `10.91.61.1:55000`, and rebound ESP UDP/4501 to `10.91.61.1:55002`. The router set both UDP conntrack timeouts to 25 seconds. Only the initiator was behind SNAT. Key generation used ephemeral ML-DSA-87 credentials outside the namespaces; both networked peers ran inside them. No other IKE or ESP implementation supplied protocol logic.

The applicable obligations are [draft-ietf-ipsecme-ikev2-reliable-transport-10 §§3.6–3.7](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-reliable-transport-10), [RFC 7296 §2.23](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23) NAT detection, [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html) UDP ESP encapsulation and keepalives, and [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html) ESP authentication and replay. The private-use reliable-transport Notify remains a project profile, not an assigned draft codepoint. This test used TCP-first IKE, standalone ML-KEM-1024, ML-DSA-87, AES-256-GCM with implicit IV, then both Child and IKE SA rekeys and bidirectional ESP probe/echo traffic.

The [retained evidence](evidence/private-transport-nat/) shows:

| Check | Result | Observation |
| --- | --- | --- |
| NAT detection and transport choice | PASS | Initiator recorded `local=true`, responder `local=false`; both selected UDP ESP while IKE remained TCP. |
| Separate mappings | PASS | Responder saw IKE TCP peer `10.91.61.1:55001`, ESP source `:55000`, then ESP source `:55002`; nft SNAT rules each saw a first packet. |
| Authenticated ESP endpoint update | PASS | Bad-tag ESP from `:55002` left saved ESP peer at `:55000`; valid ESP changed it to `:55002`; replay from old `:55000` left it at `:55002`. The TCP peer stayed `:55001`. |
| NAT-side endpoint stability | PASS | Initiator's three keepalives all targeted responder `10.91.61.3:4500`, including after local UDP rebind. |
| Keepalives and mapping persistence | PASS, scoped | nft forward chain counted three 1-byte UDP keepalives; the new UDP SNAT rule counted one conntrack creation across subsequent ESP and keepalives with a 25-second timeout. This is consistent with mapping refresh; an idle-expiry control was not run. |
| Rekey and ESP lifecycle | PASS | Two Child installs, old Child deletion, IKE rotation, three ESP request/echo phases, bad-tag and replay rejection, and protected session teardown completed. |
| Independent peer and target matrix | BLOCKED | Both nodes use this project's implementation; no independently implemented private-profile peer or x86-64 NAT run was available. |

The runner asserts those observations and exits nonzero on a missing result. Its final invocation was `podman machine ssh 'bash /Users/jwillman/Dev/usg-ipe/ci/two-node-nat-vm.sh /private/tmp/ipe-nat-final2 /private/tmp/ipe-nat-build/target/release/examples/ike_two_node run-separate-nat'` and exited zero. The logs, nft counters, conntrack settings, runner identity and ELF identity were copied to the retained evidence directory. The topology ping passed. The nft NAT postrouting counter sees only mapping creation; the forward-chain counter measures each keepalive packet. No packet capture or idle-expiry experiment is claimed.

Build gates on this snapshot: `cargo fmt --all -- --check`, `git diff --check`, `bash -n ci/two-node-nat-vm.sh`, and `cargo clippy --locked --offline --all-targets -- -D warnings` passed locally on macOS. `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release -q` passed suites of 14, 5, 2, 22 and 56 tests, with one ignored tunnel test. The ARM64 Linux release example compiled cleanly. Native ARM64 Clippy in the cached image and matching x86-64 Linux test were unavailable for this addition.

## Findings, assurance limits and decision

**RT10-P2a, medium, actual NAT path evidence, scoped PASS.** Location: `examples/ike_two_node.rs`, `ci/two-node-nat-vm.sh`, and retained logs. Previous evidence used no NAT. The new test demonstrates translated IKE and ESP mappings, authenticated endpoint update, rejection behavior, keepalives, both rekeys and ESP. Requirement: draft-10 §§3.6–3.7. Owner: reference-host maintainer. Acceptance: a reproducible isolated NAT run, exact source/ELF identity and independent re-review. Re-review: independent automated reviewer PASS for this scoped host test; no human approval.

**RT10-P2b, medium, idle expiry and multiple-Child behavior, BLOCKED evidence.** The 25-second timeout and counters show mapping continuity in the active session, but the run did not deliberately allow the mapping to expire or install multiple simultaneous Child SAs during a remap. Impact: those transitions remain unproven. Requirement: draft-10 §3.6. Owner: transport QA. Corrective action: add controlled idle expiry and multiple-Child remap fixtures. Acceptance: observed expiry/recreation and authenticated update for each active Child SA. Re-review: BLOCKED.

**RT10-P2c, medium, independent interoperability, BLOCKED evidence.** The private-use Notify and same-code nodes do not establish independent draft interoperability. Owner: interoperability QA. Corrective action: test a separately implemented compatible peer when available. Acceptance: black-box IKE, rekey and ESP exchange with matching wire capture. Re-review: BLOCKED.

The initial review's R1 host rekey sequencing concern was rechecked through actual NAT for both successful rekeys and old Child deletion; this does not replay its failed-install cases. E2 independent-peer and target evidence remain open. Selected NIST SP 800-53 Rev. 5 engineering crosswalk: SI-10 (authenticated source and malformed ESP checks), SC-8/SC-13 (protected IKE and ESP), SA-11 (repeatable two-node and negative tests), and CM-2/SR-4 (blocked pending a clean signed build). No baseline, assessor or formal control assessment is claimed. In the Rust-adapted Power of Ten screen, the reference host uses finite receive loops and checks operation results; this NAT test does not measure full function-size, allocation, unsafe dependency, or deployed-host compliance. **Release remains HOLD.**
