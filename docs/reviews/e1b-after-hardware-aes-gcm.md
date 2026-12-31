# Provider-wide E1b after hardware AES-GCM

**Release decision remains HOLD.** The next priority under E1b-TRANSITIVE-COVERAGE is independent, artifact-matched erasure evidence for the ChaCha20-Poly1305 packet operation, starting with the stream cipher's packet XOR and keystream handling.

## Scope and evidence

This is a prioritization based on recorded reviews and source inspection of production candidate `8c45a750da3f30bdd267e86d3d9e8907e91ad1b7`. The isolated CI checkout was clean. `git log`, `git status --short`, `rg` and `sed` identified the snapshot, covered scopes and reachable calls. The pinned Rust 1.100.0 native build and independent assessor disposition are recorded in the hardware AES-GCM report. This assessment ran no new builds or tests and grants no new independent approval.

| Gate | Status | Evidence |
|---|---|---|
| Hardware AES-GCM and GHASH packet operation | PASS within reviewed scope | Matching native ARM64 and x86-64 ELFs and independent review cover success, rejection and applicable synchronous Rust unwind. [Hardware review](e1b-hardware-aes-gcm.md) |
| ChaCha20-Poly1305 packet erasure | BLOCKED | Prior reviews cover the one-time key's guarded owner, selected MAC ownership and cleanup, and the AVX2 constructor fix. RFC 8439 and the linked consumer establish functional coverage. They leave the stream backend, packet scratch and Poly1305 update/finalization temporaries without a complete artifact-matched disposition. [Constructor review](e1b-aead-constructors.md) · [Provider follow-up](e1b-provider-erasure-followup.md#provider-inventory) |
| Provider-wide E1b | BLOCKED | Continue the inventory for the remaining HMAC and signing paths and track asynchronous interruption separately. [Provider follow-up](e1b-provider-erasure-followup.md#open-findings) |

## Next review

The provider owner should start at [the ChaCha20-Poly1305 packet path](../../vendor/chacha20poly1305-0.11.0/src/cipher.rs#L51). It calls the stream wrapper for packet encryption and authenticated decryption. The locked `cipher` 0.5.3 implementation in `stream/core_api.rs` uses local keystream buffers and the array XOR helper for full batches. That helper family produced confirmed packet copies on the separate AES-GCM path. For ChaCha20 this is an inspection lead. A spill finding requires confirmation in the linked artifact. Also trace the block-zero keystream that derives the one-time key and the working state in Poly1305 update and finalization.

Acceptance requires the exact ARM64 and AVX-512 x86-64 Linux production ELFs with matching symbols, evidence of the ChaCha20 and Poly1305 backends actually selected, and independent tracing of stack and register erasure on seal, successful open, rejected authentication and applicable synchronous Rust unwind. Include full batches and partial tails, retain the RFC 8439 known answer, and check that rejection leaves the packet intact. The crypto provider and CI owners should attach the verdict to the provider inventory. These checks address destruction, independent testing and artifact identity under SC-12, SA-11 and SR-4. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
