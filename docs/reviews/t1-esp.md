# T1 established ESP packet processing

**Release decision · HOLD · 2026-12-28 UTC**

The caller-buffer ESP path met its allocation target with both bundled AEADs on aarch64-apple-darwin. This assessment covers the first slice of [T1](remediation-v3.md#host-boundary-and-findings). Strict Power of Ten Rule 3 remains open for the runtime as a whole.

## Scope and snapshot

The input matched the remediation checksum manifest. Rust 1.100.0 built the following source and test snapshot. The command uses the same inputs as the previous remediation fingerprint.

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/vectors/*.json | shasum -a 256
# 1cc8258f32707cd39cf40df29c053c56268176e3aa090791df506768dd70bea2
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --release --lib
cargo test --offline --locked --release
cargo test --offline --locked --test esp_allocations
```

Formatting, Clippy and release build passed. All 39 release tests and the focused debug allocation test passed. The dependency lockfile is identical to the prior snapshot.

## Caller contract

The host owns the output and scratch buffers. `protect_into` needs 24 bytes plus the inner IP length and two ESP trailer bytes rounded up to a multiple of four. `unprotect_into` needs the received packet length minus the eight-byte ESP header. The returned length identifies the valid output prefix. A short buffer fails before sequence, replay or byte-accounting changes. Authentication or subsequent validation failure wipes the used receive region. The host owns disposal of successfully returned plaintext. [ESP buffer APIs](../../src/esp_dataplane.rs#L344)

SA setup compiles selectors once and retains separate zeroizing storage for each directional key and salt. The ESP paths use the bundled RustCrypto provider's detached in-place AEAD. The existing vector-returning APIs remain available, and custom providers inherit an allocating compatibility method unless they implement the in-place operation. [Provider interface](../../src/crypto.rs#L66)

## Verification and finding status

| Gate | Result | Evidence |
| --- | --- | --- |
| Build and known answers | PASS | The existing NIST CAVP AES-256-GCM and RFC 8439 ChaCha20-Poly1305 cases now also compare in-place ciphertext and tag bytes and check decryption and tamper rejection. [Known-answer checks](../../tests/kat.rs#L96) |
| ESP functional regression | PASS locally | SPI, ESN, implicit IV and trailer behavior are preserved. Tests cover buffer limits, authentication failure without replay advancement, replay rejection and hard byte expiry. The existing tunnel tests also exercise the shared paths through the vector-returning APIs. [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303) · [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750) |
| T1 established ESP | PASS on measured target | The integration test counts allocation, zeroed allocation and reallocation calls on the packet-processing thread. A positive control confirms the counter observes a deliberate allocation. Both suites record zero calls for the measured cases after SA installation. Allocator instrumentation uses a separate test binary. Production code retains the crate-level unsafe-code prohibition. [Allocation test](../../tests/esp_allocations.rs#L90) |
| T1 full runtime | FAIL | IKE still allocates, as do SA lifecycle and lifetime event collection, the compatibility wrappers and the default provider fallback. The runtime owner must extend fixed-capacity storage and verify a complete lifecycle with allocation instrumentation before another independent review. |
| Provider assurance, independent peer, hosted CI and system controls | BLOCKED | This local regression run supplies no target-wide provider assurance, independent peer trace, hosted CI run or deployment evidence. Existing evidence owners and acceptance criteria still apply. [Remediation gate matrix](remediation-v3.md#gate-matrix-and-evidence-owners) |

The implementing Codex agent ran the checks above. A separate read-only Codex reviewer verified ESP framing and state ordering, selector equivalence and provider compatibility, and independently reproduced the allocation test and all 11 primitive tests on snapshot `3e086339e212`. The final snapshot adds the reviewer’s suggested buffer-sizing comment. It changes no executable code.
