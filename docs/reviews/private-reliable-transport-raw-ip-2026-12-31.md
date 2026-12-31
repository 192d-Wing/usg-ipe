# RT10-P1 raw-IP ESP reachability review

Date: 2026-12-31. **Decision: RT10-P1 scoped PASS for the two-node ARM64 Linux reference host; release HOLD.** This report supersedes the raw-IP gap in `private-reliable-transport-2026-12-31.md` for the current working tree. It does not alter the signed `6a82a78` release candidate or its approvals.

## Scope and snapshot

The implementation author is the primary Codex agent. An independent read-only automated agent, `raw_ip_review`, reviewed the protocol, host, runner, report and matching Linux artifacts and returned a scoped PASS with no remaining confirmed code defect. This is not a human review or independent-peer interoperability test. HEAD is `7fb3bf1` in a preexisting dirty worktree, so the base commit is not the build identity.

| Input | SHA-256 |
| --- | --- |
| `src/ike_fsm.rs` | `a2b1ec469d9bb37432f0a1d431aa452212d3b0308bec8fb0df11235d7b5a8c97` |
| `examples/ike_two_node.rs` | `eb48412f96800798a113ce1bb4be7621618656dab9b42ae7a1753eed6dc48a7e` |
| `ci/two-node-implicit.sh` | `f6be105354afe6911629a61b5895b801eb7fbdd81911330c3be9027847fcdd25` |
| `Cargo.toml` | `c50f5e4f86b8dc992e69a4f1c10a74ccb3f8604811e9a7dca626379d1b6eff71` |
| `Cargo.lock` | `e9aef46e68749413223b7f51f8fa46013b6fff99c1ede93ccb39174886c4287f` |

All nine retained run records in `docs/reviews/evidence/private-transport-raw-ip/` match the recorded protocol, host and runner source hashes above, one ARM64 ELF SHA-256 `f3fd8bd339fc0ee62deab752a94f4f7f03cc93052a58e3500797a56d14a43fa3`, and symbol-bearing Build ID `f2a5f58f45f2df9a28c0f4e279e77827046510bf`. The cached build image digest is `sha256:e65fcdb83de760cfe701408c6f2d31e05dca6f089b9f84110e558baff0ee89c5` (`rustc 1.101.0`, `aarch64-unknown-linux-musl`, LLVM 23.1.8). The two node containers ran in separate network namespaces on one Podman VM. The runner drops all capabilities and adds only `NET_BIND_SERVICE` plus `NET_RAW` for `run-separate*` modes. The `run-no-echo` combined-TCP case needs no raw socket. These records are unsigned development evidence, not release provenance.

## Standards and implementation

The applicable requirement is [draft-ietf-ipsecme-ikev2-reliable-transport-10 §3.7](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-reliable-transport-10#section-3.7), read with [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html), [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html), and [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329.html). With TCP-first IKE and no NAT, the host now sends protocol-50 ESP directly over IP, starts UDP/4500 probing after a 200 ms head start if no direct echo arrives, and commits the first authenticated echo path. A responder echoes an authenticated phase-one probe on its ingress path and waits for subsequent traffic before committing the initiator's selected path. If neither path works, the host sends protected DELETE and starts a fresh combined-TCP SA. UDP-discovery separate mode now uses raw ESP when no NAT is detected; a selected direct path without a raw socket fails closed.

The Linux raw socket adapter is confined to the Rust reference host. Its IPv4 parser bounds the header and total lengths, rejects fragments and wrong protocol/source/destination, and passes only the ESP slice to `Plane::unprotect`. Its socket creation, bind and connect are small audited `libc` calls over fixed local structures; no raw pointer arithmetic touches network buffers. The host bounds raw reads to 32 per tick and uses a single datagram write. The laboratory's fixed-length probe receiver drops unrelated lengths before authentication work. No cryptographic primitive or library key schedule changed.

## Verification and gate matrix

| Gate | Result | Evidence |
| --- | --- | --- |
| Formatting and source checks | PASS | `cargo fmt --all -- --check`; `git diff --check`. |
| Locked warning-denied Clippy | PASS, local macOS | `cargo clippy --locked --offline --all-targets -- -D warnings`. Native ARM64 build image lacks the Clippy component; native Clippy is BLOCKED. |
| Locked release tests | PASS | `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release -q`: suites 14, 5, 2, 22, and 56 passed with one ignored tunnel test. |
| Raw IPv4 parser unit | PASS, ARM64 Linux | `cargo test --locked --offline --release --example ike_two_node` in the pinned Rust image; malformed length, IHL, fragmentation, protocol and source are rejected. Output: `evidence/private-transport-raw-ip/raw-parser-unit.txt`. |
| Direct ESP and both rekeys | PASS, project peer | `run-separate-direct`; authenticated direct echo, Child/IKE rekeys and bidirectional ESP. |
| Direct blocked, UDP works | PASS, synthetic | `run-separate-direct-udp`; UDP selected after the direct head start. |
| One-way direct loss | PASS, synthetic | `run-separate-direct-oneway`; responder receives the direct request but its direct reply is dropped; UDP echo selects the path. |
| Competing responses | PASS, synthetic | `run-separate-direct-race`; delayed direct echo is authenticated and discarded after UDP wins. |
| Both ESP paths blocked | PASS, synthetic | `run-separate-direct-both`; protected DELETE, fresh combined-TCP SA, both rekeys and bidirectional TCP ESP. |
| Affected older modes | PASS, project peer | `run-separate`, `run-separate-fallback`, `run-no-echo`, and UDP discovery against a TCP-first responder. All were rerun with the final runner and ELF. |
| Native x86-64 and external peer | BLOCKED | No matching x86-64 raw-ESP run or independently implemented private-codepoint peer was tested in this task. |

The Linux runs use ML-DSA-87 authentication. The direct reachability cases use standalone ML-KEM-1024; UDP discovery uses P-384 plus ML-KEM-1024. The initial review's R1 rekey sequencing concern was rechecked for this host change through Child/IKE rekeys and ESP across the selected paths. Its E2 independent-peer requirement remains open. Same-project nodes establish host behavior, not external interoperability.

## Open findings and release decision

**RT10-P1, medium, raw-IP reachability, scoped verification.** Location: `examples/ike_two_node.rs` and `ci/two-node-implicit.sh`. Previously the no-NAT direct path was reported unavailable. The Linux reference host now has a raw protocol-50 adapter and tests direct success, direct-to-UDP selection, one-way direct loss, delayed competing responses, and blocked-both DELETE/restart. Requirement: draft-10 §3.7. Owner: reference-host maintainer. Acceptance for this host: all cases, both rekeys and ESP on matching source/ELF, plus independent read-only re-review. **Status: scoped PASS; independent automated re-review PASS.** This does not establish behavior on a deployed service or x86-64 host.

**RT10-P2, medium, NAT and external-peer evidence.** Location: `src/ike_fsm.rs` and host transport. Actual NAT mapping creation, expiry, authenticated source update and keepalives have not been measured. The private-use Notify number still prevents a general draft interoperability claim. Impact: path selection and mapping persistence across real NAT are unproven. Requirements: draft-10 §§3.4–3.7. Owner: protocol/host maintainers. Corrective action: isolated NAT topology and, when a compatible independent peer is available, black-box interoperation. Acceptance: packet traces showing mappings, keepalives, both rekeys and verified path selection. Re-review: BLOCKED.

**RT10-P3, evidence, provenance.** Location: dirty working tree and local VM runner. The HEAD/tree values do not identify every source byte used to build the ELF. Impact: no signed source-to-artifact release record. Requirement: project E3 release gate. Owner: release engineering. Corrective action: clean candidate, pinned build inputs and signed artifact provenance. Acceptance: independently verified source, lockfile, vendor, ELF, CI run and signatures. Re-review: BLOCKED.

**RT10-P4, evidence, target checks.** Location: CI Rust image and platform matrix. Native ARM64 Clippy is unavailable in the cached image, and this new raw host path has no x86-64 run. Impact: warning and target-specific behavior are not independently checked across both architectures. Requirement: project build gate. Owner: CI maintainer. Corrective action: pin a Clippy-equipped image and rerun raw host/parser checks on x86-64 Linux. Acceptance: warning-free matching-symbol target logs tied to this candidate. Re-review: BLOCKED.

Selected NIST SP 800-53 Rev. 5 engineering crosswalk: SI-10 covers envelope and transport input validation; SC-8 covers IKE/ESP protection; SA-11 covers unit and two-node tests. CM-2 and SR-4 remain evidence gaps pending a clean signed candidate. No control baseline, boundary, assessor or formal assessment is claimed. In a Rust adaptation of the Power of Ten, raw receive and send are bounded and unsafe code is isolated to fixed syscall arguments. Complete ten-rule and deployed-host assessments remain open. **Release remains HOLD.**
