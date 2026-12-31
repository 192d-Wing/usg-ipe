# T1 negotiation and rekey lifecycle

**Release decision · HOLD · 2026-12-28 UTC**

Successful setup, Child SA rekey, IKE SA rekey and teardown recorded zero heap allocation calls in the tested bounded host. This closes the measured lifecycle slice of T1. Broader safety and deployment evidence remains open.

## Snapshot and verification

Git HEAD 7fb3bf1 with the preceding ESP and IKE work in the working tree. Baseline fingerprint 0781b18daa31f49f32e7b9207b45ea694ddb99d402f3ad68fe77332cfc46a31a. Final fingerprint 7815126403841621a08ad8d6f386263de1d7ce9b405387bba888aec6fb50e1b9. Rust 1.100.0, aarch64-apple-darwin.

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/support/*.rs tests/vectors/*.json | shasum -a 256
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --release --lib
cargo test --offline --locked --release
cargo test --offline --locked --test tunnel successful_negotiation_and_rekeys_do_not_allocate
git diff --check
```

The implementing agent ran the checks above. A separate read-only Codex reviewer reproduced all 44 locked release tests on the final fingerprint. Review covered PRF ordering, transcript handling, scratch buffer ownership and wiping, and SA staging, activation and retirement. The implementation also pre-reserves the legacy signed-octet buffer based on its actual component lengths. No new blocking findings in this slice.

A development iteration overflowed the default debug test stack. Payload assembly and signed-octet scratch now use preallocated peer storage. The focused debug lifecycle test passed on the default stack after the change. Stack high-water use remains unmeasured.

## Allocation boundaries

The test reserves peer and ESP tables and host packet queues, and generates signing credentials before measurement. Each measurement runs from the initiating event through packet delivery and host acknowledgements. The thread-local Rust allocator counts allocation, zeroed allocation and reallocation calls. Each setup exercises the cookie exchange, NAT detection notifications and fragmented AUTH. The harness rekeys the Child SA from its soft expiry, rekeys the IKE SA and retires it with a protected Delete. It applies real ESP stage, activation and deletion operations and passes traffic in both directions. [End-to-end test](../../tests/tunnel.rs#L1093)

| Profile | Setup | Child rekey | IKE rekey | Teardown |
| --- | --- | --- | --- | --- |
| P-384 + ML-KEM-1024, ML-DSA-87, AES-256-GCM, HMAC-SHA-512 and mandatory PPK | 0 | 0 | 0 | 0 |
| X25519 + ML-KEM-768, ML-DSA-65, ChaCha20-Poly1305 and HMAC-SHA-384 | 0 | 0 | 0 | 0 |
| Standalone ML-KEM-768, SLH-DSA-SHA2-256s, AES-256-GCM and HMAC-SHA-384 | 0 | 0 | 0 | 0 |

The test excludes initialization, long-term key provisioning, foreign allocator activity outside the instrumented Rust allocator and other targets. The ESP host reserves exactly two SAD slots for the overlapping Child generations. An additional test checks full-table rejection, release and reuse of a slot without allocating. The default is 32 slots, configurable at construction. [Host contract](../../README.md#bounded-ike-and-esp-lifecycle) · [Capacity test](../../tests/esp_allocations.rs#L106)

## Finding and release gates

| Gate | Result | Evidence and owner |
| --- | --- | --- |
| T1 lifecycle allocation | PASS for measured profiles | Peer arenas are restored and wiped after ordinary success or failure. Bounded nonces, key shares and key schedule inputs avoid runtime heap storage. Peer Child and lifetime tables and plane SAD slots are reserved at construction. Legacy owned APIs and custom provider defaults may allocate. Host and platform owners must budget startup heap and measure stack on deployment targets. |
| PQC and crypto regression | PASS locally | Existing known answers and schedule regression checks pass. ML-KEM and ML-DSA use nonallocating features with zeroization still enabled. Provider-specific destruction and side-channel evidence remain outstanding. |
| Protocol and local QA | PASS for covered checks | The trace preserves ordered Child activation and protected old-IKE retirement. Independent peer traces and full requirements coverage remain outstanding. [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) · [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242) · [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370) |
| Power of Ten and NIST controls | BLOCKED for full assessment | Rule 3 lifecycle evidence is scoped to the measured APIs and target. SC-12, SI-10 and SA-11 gain local lifecycle and capacity evidence. Deployment and inherited controls belong to the system owner. |
| DevSecOps | BLOCKED | No dependency versions changed. Optional feature edges changed and the [current SBOM](evidence/cargo.cdx.json) was regenerated. The prior checksum manifest identifies the historical remediation snapshot. Hosted CI and provenance remain outstanding. |
