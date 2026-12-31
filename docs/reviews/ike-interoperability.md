# Independent IKEv2 interoperability assessment

**Release decision · HOLD · 2026-12-28 UTC**

The Rust initiator and an independent strongSwan responder completed hybrid key exchange and verified each other's fragmented ML-DSA-87 authentication messages. The responder rejected the ESP proposal. No Child SA was installed, and neither rekey nor bidirectional ESP ran.

## Scope and clean-room method

The peer was the signed Alpine aarch64 `strongswan-6.2.0-r1` binary, reporting strongSwan 6.2.0 and OpenSSL 3.5.10. The Alpine edge image used manifest digest `sha256:4ca4adddc783b28e14870f21384f4e5b3243b5fb2281f689d3d51feea0aed1c0`. The rootless Podman lab exposed UDP only to the Mac loopback interface. The responder used its Linux namespace's XFRM interface. The initiator ran on aarch64-apple-darwin with Rust 1.100.0. The test used fresh pinned ML-DSA keys, no PPK, a 1200-byte initiator IKE datagram limit, and UDP encapsulation. The temporary lab and its keys were removed after evidence collection.

The responder was a black box. The lab used public configuration documentation, released binaries, packet-header summaries and protocol-level logs. No external implementation source or tests were inspected. The Rust driver uses the project's public API. Its provider wrapper reports the real signature verification result and delegates the cryptographic operations to RustCrypto. The production library was unchanged. The source and test fingerprint remained `7815126403841621a08ad8d6f386263de1d7ce9b405387bba888aec6fb50e1b9`.

## Results

| Check | Result | Evidence |
| --- | --- | --- |
| P-384 + ML-KEM-1024 hybrid negotiation | PASS | Both INIT messages show Transform Type 4 ID 20 and ADDKE1 ID 37. The peer selected the matching hybrid proposal. Both sides exchanged two protected IKE_INTERMEDIATE fragments. Successful subsequent message authentication confirms compatible key derivation. |
| Fragmented ML-DSA-87 authentication | PASS | The initiator sent five IKE_AUTH fragments and reconstructed the responder's four. The responder recorded successful initiator signature verification. The Rust provider recorded successful verification of the responder signature against its pinned public key. |
| Initial Child SA | FAIL | The initiator offered RFC 8750 AES-256-GCM implicit IV, transform 30, with ESN. The responder offered AES-256-GCM with an explicit IV, transform 20, and returned encrypted `NO_PROPOSAL_CHOSEN`. Its XFRM SA count was zero. |
| Child SA rekey through FOLLOWUP_KE | BLOCKED | There was no initial Child SA to rekey. |
| IKE SA rekey through FOLLOWUP_KE | BLOCKED | The responder kept the authenticated IKE SA. The initiator closed locally when its initial Child SA was refused, so the driver could not issue a rekey. |
| Bidirectional ESP | BLOCKED | No shared Child SA or traffic keys were installed. The driver did not send the ESP echo. |

See the [initiator transcript](interop/initiator.txt) and [filtered responder trace](interop/responder.txt). These files omit private keys, session keys and raw packet bytes. Two runs reproduced the same transition and transform rejection. The saved run includes the initiator's explicit verification outcome.

## Findings and acceptance criteria

| ID | Severity | Observed behavior and impact | Owner and acceptance |
| --- | --- | --- | --- |
| IOP-1 | Medium | The configured profiles have no common ESP encryption transform. The tested peer listed ordinary AES-GCM-16 and rejected unknown transform 30. [Proposal construction](../../src/ike_fsm.rs#L168) | Interoperability owner needs a separate peer with the same PQC and RFC 8750 profile, or a separately approved explicit-IV profile following RFC 8750 §5. Accept when the initial Child and both new SAs are installed, both rekeys finish on the wire and the independent peer sends and receives authenticated ESP. |
| IOP-2 | Medium | After the responder signature verifies, the AUTH handler requires Child selectors and a proposal. The valid Child-error response lacks them. The caller emits `AuthenticationFailed` and closes locally, leaving the peer's authenticated IKE SA established. [AUTH handling](../../src/ike_fsm.rs#L1484) · [failure path](../../src/ike_fsm.rs#L1780) | IKE owner should distinguish verified IKE authentication from Child negotiation errors. RFC 7296 §§1.2 and 2.21.2 require the initiator to preserve the authenticated IKE SA in this case. Local policy can delete it later using a protected Delete. Accept when this exact authenticated `NO_PROPOSAL_CHOSEN` exchange reports a Child failure and either preserves IKE for a later exchange or sends a protected Delete. |

Standards traceability covers [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) for multiple key exchanges, [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) for fragmentation, [RFC 7296 §2.21.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.21.2) for the authenticated Child-error path, and [RFC 8750 §5](https://www.rfc-editor.org/rfc/rfc8750.html#section-5) for transform negotiation.

## Reproduction

Build with `cargo build --locked --offline --release --example ike_interop`. Create a private scratch directory and run `target/release/examples/ike_interop provision <scratch>`. Mount or copy only `local.der` into the responder as `/etc/swanctl/pubkey/initiator.der`. Keep the initiator seed local.

In an isolated aarch64 Alpine edge container with container-local network administration, install `strongswan=6.2.0-r1`, OpenSSL, iproute2 and tcpdump. Bind host loopback UDP 15000 and 14500 to container ports 500 and 4500. Generate the responder's ephemeral ML-DSA-87 PEM with `openssl genpkey -algorithm ML-DSA-87` in `/etc/swanctl/private` with permissions restricted to the lab user. Export its public key as DER to `/etc/swanctl/pubkey/local.der` and copy that public file to the initiator scratch as `peer.der`. Add `10.80.0.2/32` to the container loopback device. Install the [connection profile](interop/swanctl.conf) and [daemon settings](interop/strongswan.conf), start `/usr/lib/strongswan/charon`, and run `swanctl --load-all`.

Run `target/release/examples/ike_interop run <scratch>`. The driver exits nonzero on the observed Child rejection. Its later phases require an installed Child and verify an ICMP echo through ESP before and after both rekeys. This lab run reached neither. Verify the peer's logs and `ip xfrm state count` inside the container. Remove ephemeral lab resources afterward.

Formatting, warnings-denied Clippy, the release lab build and all 44 locked offline release tests passed. A separate read-only Codex reviewer checked the captured black-box traces, inspected local behavior against the cited standards, confirmed both findings and independently reproduced formatting, Clippy and all 44 local tests. The reviewer assessed saved evidence. The two live lab runs were performed by the coordinating agent.
