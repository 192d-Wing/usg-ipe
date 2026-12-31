# Provider-wide E1b after IKE authentication key retirement

**Release decision · HOLD.** The next blocker is the lifetime of protected IKE packet plaintext in the FSM, starting with IKE_AUTH.

Codex assessed clean CI commit `475072767d77d78ae40c0a76db82cca57418f24f`, tree `c7eda1d329c92ed6acbcc2391c0f7f811d29f716`, and the matching ARM64 and AVX-512 Linux artifacts built with Rust 1.100.0. The development workspace retains prior changes. This review made no production changes or new CI builds. [Native artifact identities](e1b-auth-key-retirement.md)

**E1b-IKE-PLAINTEXT-LIFETIME · Medium.** The outbound AUTH plaintext stays in `request_plain` after sealing and after terminal IKE_AUTH until another outbound message overwrites it or the peer closes or drops. Retransmission already uses the encrypted flight. Inbound `open` and fragment assembly detach the plaintext as a bare `Vec<u8>`. Dispatch returns it to wiping storage after normal return or a returned error. A synchronous unwind in protected payload processing skips that restoration. The plaintext is freed without its intended wipe. Independently of that inbound path, `seal_part` wipes the staging body on a returned provider error. A provider unwind can leave a plaintext or partly transformed body in the live peer's staging buffer. These paths expose confidential payloads, including IKE_AUTH identity data, to longer memory lifetimes. They concern packet contents. [Open and dispatch](../../src/ike_fsm.rs#L1105) · [Fragment assembly](../../src/ike_fsm.rs#L604) · [Seal staging](../../src/ike_fsm.rs#L733) · [Outgoing plaintext](../../src/ike_fsm.rs#L1789)

The FSM owner should keep protected plaintext under wiping ownership through dispatch and sealing, clear outgoing AUTH plaintext when the encrypted flight is committed, and preserve IKE_INTERMEDIATE plaintext only through its last IntAuth use. Preserve the encrypted retransmit cache and preallocated scratch. Verify SK and SKF on seal, open, returned error and synchronous unwind with synthetic markers, before peer drop and at any buffer release. Cover signed Child rejection, authenticated retransmission, and zero-allocation negotiation and rekeys on matching-symbol ARM64 and AVX-512 Linux. Obtain independent remediation re-review.

Independent read-only reviewer `post_kex_priority` confirmed the inbound unwind edge in both exact production ELFs. On ARM64, the protected dispatch call at `0x51f50` lands at `0x52674` and frees the original vector directly at `0x52688`. On AVX-512, the call at `0x8382c` lands at `0x83f31` and frees the vector at `0x83f49`. Both resume unwind without wiping the opened plaintext. Outbound lifetime and staging observations were confirmed in source. The corresponding ESP caller-buffer conditions are a separate review target.

| Gate | Result | Evidence |
|---|---|---|
| Terminal authentication keys | PASS within scope | [Prior native independent review](e1b-auth-key-retirement.md) |
| Local pinned build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 68 passed and the guarded stack fixture was ignored by default. |
| Protected IKE plaintext lifetime | FAIL | Exact native instructions confirm inbound deallocation without wiping on unwind. Source confirms normal outbound retention and missing seal unwind cleanup. A corrected native runtime witness is pending. |
| Provider-wide E1b | BLOCKED | This finding and separate packet-path evidence remain open. |

The engineering crosswalk covers SC-8 for confidential packet handling, SA-11 for fault and lifecycle tests and SR-4 for linked artifact identity. Relevant Power of Ten checks cover scratch scope and allocation before processing.
