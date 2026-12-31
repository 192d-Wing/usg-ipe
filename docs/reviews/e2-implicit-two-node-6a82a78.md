# E2 Implicit IV two-node Linux exercise

**Decision, 2026-12-31 UTC.** PASS for this project's initiator and responder in two Linux containers with separate network namespaces on one Podman VM. Independent-implementation interoperability remains BLOCKED for Implicit IV. The signed Explicit IV release profile is unchanged.

## Scope and snapshot

The protocol baseline is `6a82a785be6c0929c16f9045e1e7d2bc70e21802`, tree `72bf91387614f2b204ace4d1add2d5a96fc0363a`. The isolated checkout at `d040b9d623300e411723546c102591cfa87c1427` has byte-identical manifest, lockfile, `src`, `tests`, vendor tree and existing interoperability example. Codex authored the new Rust host [ike_two_node.rs](../../examples/ike_two_node.rs) and container runner [two-node-implicit.sh](../../ci/two-node-implicit.sh). Their hashes are in the [build record](interop/6a82a78/two-node-implicit-build.txt). The main workspace has pre-existing dirty work and is not the release snapshot.

The cached Linux builder used Rust 1.101.0 and compiled these candidate inputs with `cargo build --locked --offline --release --example ike_two_node`. The retained [ARM64 static ELF](interop/6a82a78/ike_two_node-linux-arm64.elf) has SHA-256 `057dd58d7fcea4067f4471153a66dcae0c7658519e2effc98d497b2f1afe12a1` and build ID `944c02e3dd7cf8dc711d15f86867aa44b7bbb9c0`. This is a test build, not the signed release ELF. The runner records image digests, generates fresh ML-DSA-87 credentials, mounts each private key only into its own node, and removes temporary keys and network resources on exit.

## Architecture and test boundary

```mermaid
flowchart LR
    A[Linux container A: initiator Peer and Plane] -->|IKE UDP 500 and ESP UDP 4500| N[Isolated Podman network]
    N -->|IKE UDP 500 and ESP UDP 4500| B[Linux container B: responder Peer and Plane]
```

The logs show distinct Linux network namespace IDs `net:[4026534339]` and `net:[4026534253]`. Both containers share one kernel. The host dispatches IKE packets and timers, applies Child install, activation and deletion actions to `Plane`, and returns the required acknowledgements. ESP carries synthetic inner IPv4/UDP traffic through userspace UDP/4500. No TUN device, OS route, kernel XFRM or application traffic was exercised.

## Gate matrix

| Gate | Result | Evidence and limit |
| --- | --- | --- |
| Candidate and artifact identity | PASS | Existing protocol inputs match `6a82a78`. Host and runner hashes, ELF hash, build ID and image digests are recorded. The ELF was independently rehashed. |
| Separate Linux nodes | PASS | Each role ran in its own container and network namespace. The nodes share a kernel. |
| Hybrid IKE and Child | PASS for same-code pair | Both roles configured ECP-384 + ML-KEM-1024, ML-DSA-87, AES-256-GCM and HMAC-SHA-384. Both installed Implicit IV Child SAs and rejected any other IV selection. IKE datagrams were limited to 1200 bytes. Individual IKE fragments and signatures were not independently decoded in this run. |
| Bidirectional ESP | PASS | In three phases the initiator sent a 60-byte packet and authenticated the 60-byte reply. The responder authenticated each request and sent the reply. This length matches Implicit IV with no eight-byte explicit IV field. [Initiator log](interop/6a82a78/two-node-implicit-initiator.txt) and [responder log](interop/6a82a78/two-node-implicit-responder.txt). |
| Tamper and replay | PASS | At each phase an altered tag preceded the valid packet and a duplicate followed it. The responder rejected both in order and accepted exactly one packet. Three tag and three replay rejections are recorded. |
| Both rekeys | PASS | Both roles installed a second Implicit IV Child and retired the first. IKE rotation was observed on both sides. ESP phase 2 followed Child rekey and phase 3 followed IKE rekey. The final Child was deleted. |
| Independent peer | BLOCKED | Both nodes use this project's implementation and provider. The earlier black-box peer selected only Explicit IV. [Peer feasibility](e2-implicit-iv-peer-feasibility-6a82a78.md). |
| Independent review | PASS within scope | Read-only automated reviewer `two_node_implicit_review` inspected the code, candidate comparison, logs, namespace IDs and retained ELF. Its initial artifact-retention finding was fixed and closed on follow-up review. No human reviewer participated. |

## Verification and standards

The isolated checkout and the main workspace both passed `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. One separately guarded stack fixture remained ignored. The runner exited zero for both nodes and removed its containers and network. The logs contain no credentials, traffic keys or raw packets. `git diff --check` found no whitespace errors.

Host framing and transaction obligations follow [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html), [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html), [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html), [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242.html) and [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html). The Child transform and IV follow [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html), [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html) and [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html). This provides selected SA-11 and SC-8 engineering evidence under SP 800-53 Rev. 5. No formal control assessment or NASA approval is claimed.

## Findings and residual limits

**IIV-NODE-1 · Medium · Artifact retention · Runner.** The first script removed the ELF after the run, leaving only its digest. Codex changed the runner to retain the credential-free ELF and record its build ID. Independent rehash and build-ID inspection of the exact file after a successful rerun closed this finding.

**IIV-E2-1 · Evidence gap · Medium · Interoperability QA.** No separately implemented peer has accepted RFC 8750 AES-GCM Implicit IV transform 30 with this hybrid and PQ authentication profile. Acceptance remains an authenticated black-box peer exchange, bidirectional Implicit IV ESP before and after both rekeys, and independent trace review. Status BLOCKED.

This container run did not exercise OS routing. A later [two-VM routed test](e2-implicit-two-vm-6a82a78.md) exercised Linux TUN traffic on separate kernels. The example's packet generation and credential provisioning are for the lab. Do not treat it as a deployed VPN service. The documented Explicit IV initiator release profile is unaffected.
