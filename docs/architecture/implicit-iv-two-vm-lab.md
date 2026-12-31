---
title: Implicit IV routed two-VM Linux lab
status: scoped same-implementation pass; external interoperability blocked
source_revision: 6a82a785be6c0929c16f9045e1e7d2bc70e21802
---

# Implicit IV routed two-VM Linux lab

This lab runs the project's Rust IKEv2 and ESP host on two separate ARM64 Linux VMs. Linux `ping` traffic crosses each VM's TUN interface, the Rust ESP plane, and the VM network before returning through the peer's ESP plane and TUN interface. It checks the initial SA, Child rekey and IKE rekey. [Evidence and independent review](../reviews/e2-implicit-two-vm-6a82a78.md)

```mermaid
flowchart LR
    P[Linux ping in VM A] --> TA[TUN ipe0 in A]
    TA --> PA[Rust Plane and Peer in A]
    PA <-->|IKE UDP 500; ESP UDP 4500| PB[Rust Plane and Peer in B]
    PB --> TB[TUN ipe0 in B]
    TB --> Q[Linux ICMP responder in B]
```

## Contracts

- Each VM has a distinct kernel boot ID, its own ephemeral signing seed and its own `Peer` and `Plane`. Only public credentials are exchanged. The runner removes private credentials and TUN devices on exit.
- Both roles require `EspIv::Implicit`, and the test rejects an ESP length consistent with an eight-byte explicit IV. The only TUN flow admitted is the expected IPv4 ICMP request or reply between `10.80.0.1` and `10.80.0.2`.
- The initiator's Linux `ping` must exit successfully and both TUN-to-ESP and ESP-to-TUN counters must advance after initial negotiation, Child rekey and IKE rekey. The responder must observe three packets each way, both Child installations and final deletion.
- The host dispatches IKE packets and timers, stages and activates Child SAs in `Plane`, acknowledges actions and retires old SAs. These are lab host obligations, not kernel XFRM integration.

## Verification

Start the dedicated `ipe-implicit-a` and `ipe-implicit-b` Lima Linux VMs on a shared Lima user network. Each VM needs `/dev/net/tun`, `ip`, `ping` and `socat`. With the cached offline Rust builder available, run `ci/two-vm-implicit.sh OUTPUT_DIR`. The runner retains the credential-free ELF, source and builder digests, both VM ELF digests, boot IDs, routes, exit statuses and non-secret host logs. The checked run is recorded in [the review](../reviews/e2-implicit-two-vm-6a82a78.md). Formatting, locked all-target Clippy with warnings denied and locked release tests passed. Zensical was unavailable locally, so this page was not rendered.

## Limits

Both nodes use the same protocol implementation and provider. The VMs run on one physical host; this is not an independent peer test. The host handles the single ICMP test flow and is not a deployed VPN service. The signed release profile remains Explicit IV initiator only.
