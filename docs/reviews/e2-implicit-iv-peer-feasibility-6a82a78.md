# E2 Implicit IV peer feasibility on 6a82a78

**Decision.** BLOCKED for successful interoperability with an independent RFC 8750 Implicit IV IKEv2 and ESP peer. The previously approved Explicit IV initiator profile remains the release scope. This assessment changes no source or release artifact.

## Scope and snapshot

Candidate `6a82a785be6c0929c16f9045e1e7d2bc70e21802` has identical source, tests, examples, manifest and lockfile to the clean isolated checkout `d040b9d623300e411723546c102591cfa87c1427`. The latter adds only two provenance files. The main workspace is dirty with pre-existing work, which was preserved. Checks ran on `aarch64-apple-darwin` with Rust 1.100.0.

## Gate matrix

| Gate | Result | Evidence and limit |
| --- | --- | --- |
| Implicit IV proposal and ESP processing | PASS locally | Child proposals use AES-GCM Implicit IV transform 30 or ChaCha20-Poly1305 transform 31. ESP omits the IV field and derives the eight-byte IV from ESN. See `src/ike_fsm.rs` and `src/esp_dataplane.rs`. |
| Local round trip | PASS locally | `established_esp_uses_no_heap_after_installation` tests both ciphers and IV modes, valid and bad tags, replay, packet length and allocation count. `compatible_esp_mode_is_selected_and_retained_on_rekey` checks mode selection and Child rekey. Both ends use this project's implementation. |
| Independent IKE negotiation | BLOCKED | The released strongSwan 6.2.0-r1 black-box peer rejected transform 30 with authenticated `NO_PROPOSAL_CHOSEN`. No Child was installed. See [the earlier interoperability report](ike-interoperability.md). A read-only search found no accessible, released peer documented for transform 30 together with ECP-384, ML-KEM-1024 and ML-DSA-87. |
| Independent bidirectional ESP and rekeys | BLOCKED | No independent peer established an Implicit IV Child. The successful [E2 peer run](e2-explicit-initiator-6a82a78.md) negotiated Explicit IV. |
| Independent one-way ESP decryption | AVAILABLE, NOT RUN | [Wireshark added AES-GCM and ChaCha20-Poly1305 Implicit IV decryption](https://gitlab.com/wireshark/wireshark/-/merge_requests/17703). It is a possible distinct packet oracle with synthetic keys, but cannot negotiate IKE or send ESP. |
| Independent assessment | PASS for evidence boundary | Read-only automated reviewer `implicit_peer_feasibility` separately searched released peer documentation and checked the black-box result. No human reviewer or compatible peer run participated. |

## Verification and standards

On the clean checkout, `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. One separately guarded stack fixture was ignored. `git diff 6a82a78 -- Cargo.toml Cargo.lock src tests examples` was empty. No new Implicit IV peer exchange was run.

The relevant requirements are [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750.html) §§4–8, [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303.html), [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html), and [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296.html). This maps to selected SA-11 and SC-8 engineering evidence under SP 800-53 Rev. 5, not a formal control assessment.

## Finding and acceptance

**IIV-E2-1 · Evidence gap · Medium · Interoperability QA.** The known independent peer rejects transform 30 and no accessible compatible peer is identified. This blocks an independent claim that Implicit IV negotiation, Child installation, both rekeys and bidirectional ESP work together. The owner is interoperability QA. Obtain a released peer with documented Implicit IV support and a compatible hybrid/PQ authentication profile, or an authorized test endpoint. Run it as a black box using public configuration and packet-level observations. Acceptance requires authenticated IKE, Implicit IV Child installation at both ends, bidirectional ESP without explicit IV octets, bad-tag rejection, Child and IKE rekeys, and authenticated ESP after each rekey. Pin the peer and candidate versions and independently review the trace and SA counters. Re-review is BLOCKED pending that evidence.

Wireshark can add a one-way packet check. It cannot close IIV-E2-1. Do not expand the release profile until the full peer run and independent review pass.

Subsequent [two-node Linux evidence](e2-implicit-two-node-6a82a78.md) demonstrates this project's own initiator and responder over separate container network namespaces. The independent peer gate remains BLOCKED.
