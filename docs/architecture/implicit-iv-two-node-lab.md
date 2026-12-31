---
title: Implicit IV two-node Linux lab
status: scoped same-implementation pass; external interoperability blocked
source_revision: 6a82a785be6c0929c16f9045e1e7d2bc70e21802
---

# Implicit IV two-node Linux lab

The lab runs this project's Rust IKEv2 and ESP stack in separate Linux container network namespaces. It verifies AES-256-GCM Implicit IV negotiation, userspace ESP in both directions, and traffic through Child and IKE rekeys. [Evidence and independent review](../reviews/e2-implicit-two-node-6a82a78.md)

```mermaid
flowchart LR
    C[Ephemeral pinned credentials] --> I[Initiator Peer and Plane]
    C --> R[Responder Peer and Plane]
    I -->|IKE UDP 500| N[Podman network]
    N -->|IKE UDP 500| R
    I <-->|ESP UDP 4500| N
    N <-->|ESP UDP 4500| R
```

## Contracts

- Each role receives its own signing seed and the other role's public key. The runner removes temporary credentials after the run.
- The host binds packet sources to the expected node, dispatches IKE packets and timers to `Peer`, stages and activates Child SAs in `Plane`, acknowledges each action, and deletes retired SAs.
- Both roles require `EspIv::Implicit`. The test asserts 60-byte ESP for its 31-byte inner IPv4 packet, without the eight-byte explicit IV.
- Each phase sends a changed-tag packet, a valid packet, then a duplicate. The responder must reject the first and third and authenticate the middle packet. The initiator must authenticate its echo.
- Phases occur after initial negotiation, Child rekey and IKE rekey. The responder must retire the first and final Child SAs.

## Verification

Run `ci/two-node-implicit.sh OUTPUT_DIR` with cached Podman Rust and Alpine images. The script builds offline with the lockfile, starts two containers on an isolated network, retains the credential-free ELF and writes a hash, build ID and non-secret logs. The checked run and reviewer findings are recorded in [the review](../reviews/e2-implicit-two-node-6a82a78.md). Formatting, warnings-denied locked Clippy and locked release tests passed. Zensical is unavailable locally, so this page was not rendered.

## Limits

Both containers share one kernel and the same implementation. The packets are synthetic userspace ESP over UDP/4500. This container run did not exercise OS tunnel routing; the later [two-VM lab](implicit-iv-two-vm-lab.md) did. Neither run exercised an independently implemented Implicit IV peer. The release profile remains the documented Explicit IV initiator profile.
