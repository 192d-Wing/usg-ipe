# Provider-wide E1b after the IKE_AUTH scratch review

**Release decision remains HOLD.** The next confirmed erasure gap is the four-byte IKE AEAD salt in `PacketKeys::crypt` nonce scratch. The affected copy belongs to the derived key-and-salt material tracked by this project's E1b review. [IKE nonce construction](../../src/ike_fsm.rs#L718)

## Snapshot and evidence

The review used commit `6d9f4b20905866396c756746313a0bc4ccd6a00a`, matching staged tree `ab21cc22a1bee1a6e02c464a956c38f354c3cd9e`, and Rust 1.100.0 native artifacts on ARM64 Neoverse-N2 and AVX-512 Xeon 6975P-C Linux. Codex examined `llvm-nm` and `llvm-objdump` output. Read-only automated reviewer `after_auth_priority` independently confirmed the remaining retention on both targets. No production source changed and no new native fault fixture ran for this prioritization. [Matching artifacts](e1b-ike-auth-scratch.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed, with 65 tests passed and one guarded stack fixture ignored by default.

## Finding and acceptance

**E1b-IKE-NONCE-SALT · Low.** `PacketKeys::crypt` borrows the AEAD key and builds a 12-byte nonce in a plain stack array. Its four-byte salt comes from the derived IKE encryption material. The provider call receives a borrow of the nonce, and the nonce array has no destruction guard. Stale salt bytes can remain in retired stack storage. This is a key-material lifecycle finding. The security of ChaCha20-Poly1305 does not depend on salt secrecy. [RFC 7634 §5](https://datatracker.ietf.org/doc/html/rfc7634#section-5)

| Target | Observed native path |
|---|---|
| ARM64 | Inlined seal stores the salt at `fp-0x28` at `0x4b41c` before `0x4b42c`; open stores it at `fp-0x60` at `0x4c9a0` before `0x4c9c8`. The error-path clears at `0x4b444` and `0x4ca00` apply to packet scratch. |
| AVX-512 | `PacketKeys::crypt` stores the salt at `rsp+4` at `0x766f2`, calls the provider at `0x76720`, and returns at `0x7672b` without clearing the nonce. |

The IKE owner should wipe the nonce in place on scope exit and review the salt copy for retained registers. Acceptance requires seal and open on success, provider error and synchronous unwind for both AEADs with matching-symbol ARM64 and AVX-512 evidence. Preserve nonce construction and allocation-free negotiation, including fragmented IKE messages. Independent remediation re-review remains pending.

| Gate | Result | Evidence |
|---|---|---|
| IKE_AUTH signed-octet scratch | PASS | Existing independent sign-off covers the live peer's scratch after success, error and caught unwind. [IKE_AUTH audit](e1b-ike-auth-scratch.md) |
| IKE AEAD nonce scratch | FAIL under scoped erasure criteria | Confirmed salt retention in both native profiles. |
| Remaining public entry points | BLOCKED | Continue reconciling supported external key-handling APIs and host-instantiated paths with matching-build evidence before provider-wide sign-off. Open coverage includes relocation of a live `Peer` and external `Schedule::rekey` and `Schedule::child` callers with inline input owners. This assessment established no spill in those paths. |

SC-12 maps to lifecycle custody, SA-11 to return and unwind verification, and SR-4 to artifact identity. Relevant Power of Ten checks cover limiting scratch scope and handling provider outcomes. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
