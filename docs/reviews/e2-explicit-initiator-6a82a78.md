# E2 explicit IV initiator reference profile

**Decision.** E2 PASS for the reference initiator profile on candidate `6a82a78`. Publication remains a separate decision.

## Tested profile

| Setting | Reference configuration |
| --- | --- |
| Roles | usg-ipe initiates IKE and both rekeys. The external responder is Alpine aarch64 strongSwan 6.2.0-r1 with OpenSSL 3.5.10. |
| IKE | AES-256-GCM with a 16-byte tag, PRF HMAC-SHA-384, ECP-384 and ML-KEM-1024 as ADDKE1. |
| Authentication | Pinned ML-DSA-87 public keys, IKEv2 Digital Signature, no PPK, and the raw lab identities `ipe` and `peer`. |
| Transport | UDP with NAT traversal and non-ESP marker for IKE on the floated port. IKE encrypted fragmentation enabled with the initiator's 1200-byte datagram limit. |
| Child SA | AES-256-GCM-16, explicit eight-byte IV, ESN, IPv4 tunnel mode. The local selector is `10.80.0.1/32` and the peer selector is `10.80.0.2/32`. |
| IV negotiation | Call `Peer::set_esp_iv_policy(EspIvPolicy::PreferImplicit)` before starting the initiator, as the lab driver does. This offers both modes. Configure the peer to offer ordinary AES-GCM only, as in [the responder configuration](interop/swanctl.conf). Confirm the installed Child reports `EspIv::Explicit`, including after Child rekey. The library default is `ImplicitOnly`. |
| Rekey | Initiator drives Child and IKE rekeys with hybrid follow-up key exchange. The external peer uses ECP-384 + ML-KEM-1024 for the Child rekey and keeps the established IKE profile on IKE rekey. |

The profile covers the documented peer version and role, UDP transport, and these negotiated transforms. Responder interoperability, successful implicit-IV ESP with an independent peer, ChaCha20-Poly1305, standalone ML-KEM, other signature sets, PPK, TCP encapsulation and ESN rollover on the wire sit outside this black-box claim. The profile does not establish formal compliance or site-specific deployment controls.

## Candidate and lab evidence

Candidate `6a82a785be6c0929c16f9045e1e7d2bc70e21802`, tree `72bf91387614f2b204ace4d1add2d5a96fc0363a`. The clean isolated checkout at `d040b9d623300e411723546c102591cfa87c1427` differs from the candidate only in two provenance files. Git comparison confirmed identical `Cargo.toml`, `Cargo.lock`, source, vendored dependencies, examples and tests. The interoperability driver was rebuilt from these exact candidate inputs with Rust 1.100.0 on aarch64-apple-darwin. Its SHA-256 was `da28022893c90e4d3e41b7cbc40d87415cdbf8d562ca85fc06c8e3e5131fe2da`.

The lab reproduced the peer with the pinned Alpine image `sha256:4ca4adddc783b28e14870f21384f4e5b3243b5fb2281f689d3d51feea0aed1c0`, the signed Alpine package `strongswan=6.2.0-r1`, and the saved [daemon configuration](interop/strongswan.conf). The Podman peer had container-local network administration. UDP was bound only to host loopback. Credentials were freshly generated for this test and were removed with the lab. Only released binaries, public configuration, protocol log summaries and SA counters were used. No independent implementation source was used.

The [passing assurance run](https://github.com/1456055067/usg-ipe/actions/runs/52926709798) tested the exact native Linux candidate outputs. It ran the locked release suite and packaged, loaded and tested the linked providers. Its main linked hybrid lifecycle uses PPK and HMAC-SHA-512, so it supplies complementary native coverage rather than a repeat of the no-PPK, HMAC-SHA-384 peer session. The [E3 evidence](e3-release-provenance-6a82a78.md) identifies the signed ARM64/x86-64 archives from that run. The live black-box driver ran on macOS. This reconciliation combines fresh interoperability from the exact candidate source with native Linux assurance for the signed distribution. It does not record a live peer session executed by either Linux release ELF.

## Verification

| Gate | Result and evidence |
| --- | --- |
| Hybrid negotiation | PASS. IKE_SA_INIT shows ECP-384 and ADDKE1 ML-KEM-1024 and both peers complete fragmented IKE_INTERMEDIATE. The responder records the selected IKE suite. |
| Fragmented authentication | PASS. Five initiating and four responding IKE_AUTH fragments. Both logs confirm successful ML-DSA-87 authentication. |
| Initial Child and ESP | PASS. The initiator records explicit IV and the responder records AES-GCM-16-256 with extended sequence numbers. Authenticated echo 1 completes. |
| Child SA rekey | PASS. CREATE_CHILD_SA ID 3 and fragmented IKE_FOLLOWUP_KE ID 4 complete. The new Child retains explicit IV. Retirement ID 5 exchanges successfully, and authenticated echo 2 completes. |
| IKE SA rekey | PASS. CREATE_CHILD_SA ID 6 and fragmented IKE_FOLLOWUP_KE ID 7 complete. The initiator verifies IKE SPI rotation, ID 8 completes, and authenticated echo 3 completes. The responder's replacement Child reports two ESP packets in each direction. |
| Authenticated Child rejection | PASS. In the separate implicit-only run, the initiator verifies the responder signature, reports `ChildRejected(14)`, verifies zero installs and completes protected INFORMATIONAL with unchanged IKE SPIs. |
| Local negative and resource checks | PASS. The locked release suite includes incomplete fragment timer and duplicate handling, reassembly limits, replay, failed install and allocation tests. |
| Independent E2 review | Scoped PASS. Read-only automated reviewer `e2_exact_review` checked candidate source and driver identity, the fresh positive and negative peer traces, signed Linux archive and member hashes, and native linked execution logs. The reviewer independently reproduced the two focused locked release tests for retaining explicit IV during rekey and preserving IKE after Child rejection. |

[Initiator trace](interop/6a82a78/initiator.txt) · [Responder trace](interop/6a82a78/responder.txt) · [Responder SA state](interop/6a82a78/sas.txt) · [Implicit-only rejection](interop/6a82a78/rejection.txt)

Commands passed on the clean source checkout: `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`, `cargo build --locked --offline --release --example ike_interop`, and `git diff --check`. The release suite passed 88 tests with one separately guarded stack fixture ignored. Follow [the original reproduction procedure](ike-interoperability.md#reproduction) with fresh credentials and the pinned image, then run the rebuilt example once normally and again with `IPE_IMPLICIT_ONLY=1` after clearing the previous peer session.

**E2 / IOP-1 and IOP-2 · Medium historical findings · Interoperability QA.** Earlier tests found no shared ESP transform under implicit-only negotiation and loss of IKE liveness after an authenticated Child refusal. Acceptance requires successful explicit-IV Child installation, bidirectional ESP before and after both rekeys, and preserved IKE after authenticated Child rejection. The fresh candidate traces meet these criteria. Re-review before extending the claimed profile.

Standards traceability follows [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html) for IKE and Child rejection, [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242.html) and [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) for intermediate and follow-up exchange, [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) for IKE fragments, and [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html), [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html) and [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html) for the explicit-IV ESP and ESN scope. Selected SP 800-53 Rev. 5 evidence addresses SA-11 and SC-8. Release publication remains separate.
