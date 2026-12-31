# IKE and ESP interoperability remediation

**Release decision · HOLD · 2026-12-28 UTC**

IOP-1 and IOP-2 from the [initial assessment](ike-interoperability.md) are resolved for the tested profile. The same black-box strongSwan responder completed hybrid negotiation, fragmented authentication, both SA rekeys and bidirectional ESP. A separate implicit-only run verified that a rejected Child leaves the authenticated IKE SA usable.

## Scope and checks

Rust 1.100.0 on aarch64-apple-darwin. The responder used the same signed Alpine aarch64 strongSwan 6.2.0-r1 package with OpenSSL 3.5.10 and the pinned, localhost-bound Podman lab from the initial assessment. Only released binaries, public configuration, packet summaries and protocol-level logs were used. The Rust protocol implementation follows the listed RFCs. No dependency version or feature changed.

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/support/*.rs tests/vectors/*.json examples/ike_interop.rs | shasum -a 256
# 78f35b3d6b0c2014868af7908c7b68c11dd250986be24bb0376a09caebd2127c
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
cargo build --locked --offline --release --example ike_interop
git diff --check
```

All 47 release tests passed. An independent read-only reviewer reproduced the suite, correlated the black-box traces, and verified the final Notify handling. An earlier review identified that an empty SPI requires ignoring the Notify Protocol ID. The final snapshot adds a regression test for this post-verification branch. The live lab separately tests protected traffic and actual signature verification.

## Findings and acceptance

| Finding | Resolution |
| --- | --- |
| IOP-1 · Medium · ESP transform mismatch | Closed on the tested peer. `PreferImplicit` offers both IV modes of the configured cipher. `ImplicitOnly` remains the default, and `ExplicitOnly` pins explicit IV. The accepted mode is carried to the plane and retained during Child rekey. The live peer selected explicit-IV AES-256-GCM with ESN. [IV policy](../../src/ike_fsm.rs#L822) · [RFC 8750 §5](https://www.rfc-editor.org/rfc/rfc8750.html#section-5) |
| IOP-2 · Medium · IKE_AUTH Child rejection | Closed in local and live reports. Once the signature verifies, a protected Child-only error emits `ChildRejected` and preserves the authenticated IKE SA. The responder includes ID and AUTH with the Child rejection. The live negative run completed protected INFORMATIONAL using the same IKE SPIs. [IKE_AUTH processing](../../src/ike_fsm.rs#L1617) · [RFC 7296 §2.21.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.21.2) · [RFC 7296 §3.10](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.10) |

Explicit mode places an eight-octet IV after the ESP header. Sender IV generation uses the monotonically increasing sequence number for the key. The receiver reads the wire IV to build the nonce and reconstructs the ESN for AAD. Local allocation tests cover both IV modes and both AEADs, including explicit IV tamper rejection. The library's owned and borrowed Child installation types now carry the negotiated `iv`. [ESP packet processing](../../src/esp_dataplane.rs#L457) · [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106.html) · [RFC 7634](https://www.rfc-editor.org/rfc/rfc7634.html)

## Live results

| Check | Result | Evidence |
| --- | --- | --- |
| Hybrid setup and fragmented AUTH | PASS | P-384 + ML-KEM-1024; ML-DSA-87 verified in both directions. AUTH used five request fragments and four response fragments. |
| Implicit-only rejection | PASS | `ChildRejected(14)`, no Child install and protected INFORMATIONAL liveness. [Negative trace](interop/rejection-initiator.txt) |
| Child SA rekey | PASS | CREATE_CHILD_SA ID 3, fragmented FOLLOWUP_KE ID 4, protected retirement ID 5. The responder logged replacement. |
| IKE SA rekey | PASS | CREATE_CHILD_SA ID 6, fragmented FOLLOWUP_KE ID 7 and protected old-IKE Delete ID 8. A new SPI pair was confirmed. |
| Bidirectional ESP | PASS | Authenticated echo request and reply before rekeys, after Child rekey, and after IKE rekey. The final responder Child counted two packets each way. |

[Initiator evidence](interop/explicit-initiator.txt) · [Responder evidence](interop/explicit-responder.txt)

Use the [initial lab setup](ike-interoperability.md#reproduction) with fresh credentials and the current driver. The driver offers both IV modes by default. Set `IPE_IMPLICIT_ONLY=1` on the run command for the rejection and liveness check. The independent reviewer assessed captured traces and ran the local suite. Live runs were performed by the implementing agent.

External ESP evidence covers the tested initiator role, responder version and AES-256-GCM explicit-IV ESN profile. Implicit IV and explicit ChaCha20-Poly1305 have local coverage. Broader interoperability, provider assurance, Power of Ten, deployed controls and hosted provenance retain their prior release gates.

