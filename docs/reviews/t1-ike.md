# T1 IKE packet processing and action delivery

**Release decision · HOLD · 2026-12-28 UTC**

The caller-buffer codec, fragmentation operations and measured peer transitions make zero heap allocation calls on the test thread. This work follows the [established ESP slice](t1-esp.md). Successful IKE negotiation and rekey still allocate when constructing payload data, deriving keys and managing SAs. Strict Power of Ten Rule 3 remains open for the full runtime.

## Scope and independent review

The workspace was on Git HEAD `7fb3bf1` with the preceding ESP slice present as working-tree changes. The previous ESP fingerprint matched. The implementing agent made the IKE changes. A separate read-only Codex reviewer reproduced all 42 tests on the initial review snapshot and checked nonce progression, authenticated fragment framing, cached retransmission and deferred delivery pending SA installation. After streaming Child SA deletion actions was added, the reviewer reproduced all 21 tunnel tests on the final snapshot and checked delivery order.

Rust 1.100.0, aarch64-apple-darwin. From the project root:

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/support/*.rs tests/vectors/*.json | shasum -a 256
# 0781b18daa31f49f32e7b9207b45ea694ddb99d402f3ad68fe77332cfc46a31a
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --release --lib
cargo test --offline --locked --release
cargo test --offline --locked --test tunnel
git diff --check
```

Formatting, Clippy, release build, all 42 release tests and all 21 debug tunnel tests passed. No dependency changes. The test-only allocator counts allocation, zeroed allocation and reallocation calls without including deallocations or activity on other threads.

## Host and buffer contracts

- Use `MessageView` to validate and borrow an IKE packet, `Payloads` for a validated payload chain and `encode_into` to write a caller-owned packet buffer. The limits count IKE message bytes, excluding UDP, TCP and transport marker overhead. Adjust the datagram budget at the host boundary. [Wire codec](../../src/wire.rs#L210)
- Use `Peer::handle_with` for ordered delivery. Send borrowed packets during the callback or copy them into host-owned staging storage. Return installation and activation acknowledgements in a later call. Callbacks must complete without unwinding. The peer has committed protocol state when delivery begins. If the host interrupts delivery, discard the peer and remove its installed SAs. The vector-returning `handle` remains available. [Peer callback](../../src/ike_fsm.rs#L648)
- Admission must budget up to 474,349 bytes of reserved IKE packet and plaintext buffers per initiator peer and 539,884 per responder peer, plus metadata, configuration, keys and lifecycle storage. These figures sum the requested byte capacities at construction and exclude allocator overhead. The two outbound flight buffers preserve cached ciphertext while a fresh response is sealed. The inbound assembly accepts up to 128 fragments and 65,531 bytes of reassembled plaintext. [Peer and flight storage](../../src/ike_fsm.rs#L285)

## Findings and evidence

| Gate | Result | Evidence and owner |
| --- | --- | --- |
| T1 caller-buffer IKE codec | PASS on measured target | Validated nested proposal and selector fields without collecting them. Tested caller-buffer encoding, short output and borrowed round trip. Codec owner preserves generic header lengths and payload traversal from [RFC 7296 §3](https://www.rfc-editor.org/rfc/rfc7296.html#section-3). [Measurement](../../tests/tunnel.rs#L820) |
| T1 outbound fragmentation | PASS on measured target | The allocation test calls the same fragment planner and encoder the peer uses, then seals each body in place. The live tunnel tests cover cached and transmitted encrypted fragments. Verified first-fragment Next Payload and per-packet authenticated headers. [RFC 7383 §2.5](https://www.rfc-editor.org/rfc/rfc7383.html#section-2.5) |
| T1 receive and reassembly | PASS on measured target | Measured real fragmented IKE_AUTH receive through duplicate handling, timeout, reverse-order assembly, policy rejection and the protected error reply. The existing tunnel test still covers successful authenticated tunnel setup. [Measurement](../../tests/tunnel.rs#L762) |
| T1 established action delivery | PASS on measured target | Both bundled AEADs make zero allocation calls during complete INFORMATIONAL ping, retransmission, duplicate handling and deletion. Teardown streams Child retirement in insertion order before `Closed`. Verified by the independent reviewer. [Measurement](../../tests/tunnel.rs#L740) |
| T1 full runtime · Medium | FAIL | The Rust owner must replace owned negotiation payload construction, allocating key schedule and provider operations, and dynamic SA lifecycle storage before claiming full Rule 3 conformance. Accept after a measured successful fragmented setup and rekey using fixed-capacity host and provider paths. Compatibility APIs and custom provider defaults may allocate. |
| Crypto and interoperability | BLOCKED | Existing known answers and loopback passed. Provider-specific destruction and constant-time evidence and independent peer traces remain outstanding. |
| NIST SP 800-53 Rev. 5 and release evidence | BLOCKED | SI-10 and SA-11 gain bounded codec and action-path tests. Host admission and delivery, selected system controls, hosted CI and provenance remain with the system and release owners. [Existing evidence map](remediation-v3.md#selected-nist-control-evidence) |

Power of Ten assessment here is limited to the targeted Rule 3 paths. The [previous review](remediation-v3.md#gate-matrix-and-evidence-owners) carries forward other open rules and release controls.
