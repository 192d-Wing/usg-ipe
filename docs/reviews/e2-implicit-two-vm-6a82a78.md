# E2 Implicit IV routed two-VM exercise

**Decision, 2026-12-31 UTC.** PASS for the scoped same-implementation, OS-routed two-VM exercise. Independent-implementation Implicit IV interoperability remains BLOCKED. This does not expand the signed Explicit IV initiator release profile.

## Scope and snapshot

The protocol baseline is `6a82a785be6c0929c16f9045e1e7d2bc70e21802`. The isolated checkout at `d040b9d623300e411723546c102591cfa87c1427` retained byte-identical `Cargo.toml`, `Cargo.lock`, `src`, `tests`, `vendor` and existing `examples/ike_interop.rs` inputs. Codex extended the Rust [two-node host](../../examples/ike_two_node.rs) and authored the [two-VM runner](../../ci/two-vm-implicit.sh). Their SHA-256 digests are recorded in the [build record](interop/6a82a78/two-vm-implicit-build.txt). The main workspace contains pre-existing dirty work and is not the release snapshot.

The runner built the test host offline with the locked dependency set in the cached Linux Rust 1.101.0 builder. The retained [ARM64 ELF](interop/6a82a78/ike_two_node-two-vm-linux-arm64.elf) is static, unstripped, and has SHA-256 `9c499f26ecf11d86bc003d12551c86930fe0dd2e518d806756b83842a6c584a8` and build ID `741d36d40e0a8c83a730e03c72d37661c925ddde`. Both VMs rehashed the same ELF. This is a supplemental test host, not either signed release artifact.

## Boundary and observed flow

```mermaid
flowchart LR
    P[Linux ping in VM A] --> TA[A TUN and Rust Plane]
    TA <-->|IKE UDP 500 and ESP UDP 4500 over VM network| TB[B TUN and Rust Plane]
    TB --> Q[Linux ICMP responder in VM B]
```

Dedicated Lima Linux VMs `ipe-implicit-a` and `ipe-implicit-b` had distinct boot IDs `0bfba154-6c28-45a4-85b8-14b7460c6375` and `81e1061c-21ae-450e-b469-3a90f04c5bcb`. Each had its own `/dev/net/tun`, `ipe0`, signing seed, `Peer` and `Plane`. The routes sent `10.80.0.1/32` to `10.80.0.2/32` through `ipe0`. Private signing seeds were generated within each VM; only public keys crossed between them. The runner removed the test keys and TUN devices on exit.

The [initiator log](interop/6a82a78/two-vm-implicit-initiator.txt) records a successful Linux `ping` after initial Child installation, after Child rekey, and after IKE rekey. Each phase crossed TUN into userspace ESP and back into the opposite VM's TUN, with reciprocal counters in the [responder log](interop/6a82a78/two-vm-implicit-responder.txt). The inner packet was 84 bytes and ESP was 112 bytes in both directions, consistent with no eight-byte explicit IV. Both roles selected `EspIv::Implicit`; both installed two Child SAs, retired the old Child, and observed IKE rotation. Both processes exited zero.

## Gate matrix

| Gate | Result | Evidence and limit |
| --- | --- | --- |
| Candidate and artifact identity | PASS | Protocol inputs matched `6a82a78`; builder digest, source hashes, ELF hash and build ID are retained. VM hashes matched the retained ELF. The test host is separate from signed release artifacts. |
| Separate Linux kernels and OS routing | PASS | Distinct VM boot IDs, VM network addresses and `ipe0` routes were recorded. Linux `ping` exited successfully in all three phases. |
| Hybrid IKE and Implicit IV Child | PASS for same-code pair | Both roles used the configured ECP-384 + ML-KEM-1024, ML-DSA-87 profile and selected Implicit IV. This run did not independently decode every IKE payload or prove interoperability with a distinct implementation. |
| Bidirectional ESP and both rekeys | PASS | Three 84-byte inner ICMP requests and three replies crossed ESP; each ESP datagram was 112 bytes. Child installation and deletion plus IKE rotation are in both logs. |
| Earlier synthetic negative fixtures | PASS | The earlier two-container test was rerun against the updated host and passed tag-tamper, replay and both-rekey checks. This VM run focused on routed traffic, not new negative traffic. |
| Formatting, static analysis and tests | PASS | Both the isolated checkout and main workspace passed formatting, locked offline all-target Clippy with warnings denied, and locked offline release tests with `RUSTFLAGS=-Dwarnings`. One separately guarded stack test remained ignored. |
| Independent review | PASS within scope | Read-only automated reviewer `two_vm_implicit_review` checked the final host, runner, hashes, ELF, routes, boot IDs and traffic logs. Its initial cleanup finding was fixed and closed on follow-up review. No human review is claimed. |
| Independent Implicit IV peer | BLOCKED | Both VMs use this project's implementation and provider. The previously tested black-box peer selected Explicit IV. |

## Verification, standards and controls

The runner command was `ci/two-vm-implicit.sh docs/reviews/interop/6a82a78`; the earlier runner was repeated as `ci/two-node-implicit.sh /private/tmp/ipe-two-node-regression`. Build checks were `cargo fmt --all -- --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. The test runner passed after a first failed setup attempt: initial TUN bring-up generated unrelated traffic, so the host was restricted to the expected IPv4 ICMP flow; a background responder process also needed full I/O detachment. The final run rebuilt from fresh credentials and passed. Failed setup logs were replaced by the successful run's evidence.

The scoped obligations are IKE exchanges and rekeys in [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html), intermediate and multiple key exchanges in [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242.html) and [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html), ESP in [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html), AES-GCM ESP in [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html), Implicit IV in [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html), and UDP encapsulation in [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html). The Implicit IV test checks absence of an explicit IV on the wire; it does not independently prove the transform's full nonce construction.

This is a selected-control engineering crosswalk to [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), not a formal assessment. The baseline, tailoring, enhancements, organization parameters and human assessor are unspecified.

| Control | Method, owner and evidence | Result and next evidence |
| --- | --- | --- |
| SA-11 developer testing | Test by project QA: Linux ping, rekeys and ESP counters in both logs | PASS for this lab; external peer, broader traffic and failure cases remain separate work |
| SC-8 transmission protection | Test by project QA: bidirectional ESP over the VM network | PASS for this single flow; production host configuration unassessed |
| SC-12 key management | Examine by project QA: per-VM ephemeral credentials and cleanup; inspect runner | PARTIAL; no production key management assessment |
| SR-4 provenance | Examine by project QA: source, builder and ELF digests, matching VM copies | PARTIAL; this supplemental ELF has no signed release attestation |

The Rust host has bounded run deadlines and checks returned actions. This scoped review did not repeat a full ten-rule Power of Ten assessment; the lab host's allocations and process spawning deviate from the strict heap rule. No NASA approval, allocation-free host operation or validated cryptographic module status is claimed.

## Findings and residual limits

**IIV-VM-1 · Evidence gap · Medium · Independent interoperability.** No independently implemented peer accepted Implicit IV with the hybrid PQ profile. Impact: this test cannot close external E2 Implicit IV interoperability. Requirement: independent interoperability evidence. Owner: interoperability QA. Corrective action: obtain an authenticated black-box peer that negotiates transform 30, inspect the negotiated Child SA and pass bidirectional ESP through both rekeys. Acceptance test: retained peer traces and independent review. Re-review status: BLOCKED.

**IIV-VM-2 · Low · Responder cleanup on early abort · `ci/two-vm-implicit.sh`.** Initial independent review observed the runner recorded a background wrapper shell PID while cleanup checked for `ike_two_node`, so early abort could leave a responder alive until its deadline. Requirement: remove ephemeral test processes and credentials on exit. Owner: Codex. Corrective action: record the actual responder child PID, wait for it and check its process name before cleanup kill. Acceptance test: fresh successful two-VM run, code and process-lifecycle inspection. Re-review status: CLOSED by `two_vm_implicit_review`. Early-abort kill was inspected statically but not fault-injected.

The test uses a userspace TUN relay and `ping`, not a production VPN daemon or kernel XFRM installation. It exercises ARM64 Linux VMs on one physical Mac, not physically separate machines or x86-64 Linux. The test host sends the single expected ICMP flow and does not assess arbitrary traffic selectors, packet sizes or hostile routing. The signed release profile remains Explicit IV initiator only.
