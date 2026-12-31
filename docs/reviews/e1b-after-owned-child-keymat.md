# Provider-wide E1b after the owned Child SA KEYMAT review

**Release decision remains HOLD.** The next blocker is IKE_AUTH signed-octet scratch retained in a live `Peer` after a provider unwinds. This affects the internal FSM caller that writes into a reused buffer. [Signed-octet caller](../../src/ike_fsm.rs#L1581)

## Snapshot and method

This prioritization used CI commit `c9fdde56aaf4583b5dd510ba1482cf0ef585ed4e`, matching local staged tree `5b17b81cbd0a1c8d33e06c3ccc0a7af62a94c777`, and the matching-symbol ARM64 Neoverse-V3 and AVX-512 Xeon Platinum 8573C Linux artifacts built with Rust 1.100.0. Codex traced the source, provider instructions, and unwind metadata. Read-only automated reviewer `post_owned_priority` independently checked the evidence. No production code changed and no new native fault fixture ran for this assessment. [Artifact identities](e1b-owned-child-keymat.md#snapshot-and-verification)

`cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 65 passes and one ignored guarded stack fixture.

## Finding and acceptance

**E1b-IKE-AUTH-SCRATCH · Medium.** `Peer::signed_operation` fills the peer's reusable signed-octet buffer and invokes a provider sign or verify callback. Its explicit wipe follows the call. If a supported Rust `Provider` panics and the host catches the unwind while retaining the peer, the buffer retains the signed octets, including the `SK_p`-derived MAC and any `IntAuth` chain. The buffer's owner wipes on eventual peer drop. The linked finding concerns the AUTH scratch contents and lifetime. [Provider contract](../../src/crypto.rs#L151) · [Scratch and callbacks](../../src/ike_fsm.rs#L1581)

| Target | Signing path in the matching provider ELF |
|---|---|
| ARM64 | `0x554e8` populates the buffer through `IntAuth::signed_into`. The indirect sign call at `0x55528` precedes the wipe at `0x55544`. Its frame unwind table has no cleanup landing pad. The outer `send_auth` cleanup drops the temporary payload body at `0x54d2c` and resumes unwind. |
| AVX-512 | `0x871de` populates the buffer, the indirect sign call at `0x87230` precedes the wipe at `0x8724c`, and the frame has no cleanup landing pad. The outer `send_auth` cleanup at `0x8680c` drops the temporary payload body before resuming unwind. |

The FSM owner should bind the existing allocation to a wipe-on-drop guard for each signing and verification operation. Acceptance requires native matching-symbol inspection and a synthetic provider that unwinds after receiving populated signed octets. Observe the buffer after the host catches unwind and before peer drop. Verify normal return, provider error, unwind, both PRFs and recorded intermediate exchanges, with the negotiation allocation and stack budgets retained. Independent remediation re-review remains pending.

| Gate | Result | Evidence |
|---|---|---|
| Owned Child SA KEYMAT | PASS | Independent sign-off covers owned transfer, installation and scoped cleanup. [Owned KEYMAT audit](e1b-owned-child-keymat.md) |
| Public `IntAuth::signed` | PASS within prior scope | The public wrapper owns and wipes its scratch on unwind. [Constructor and transcript audit](e1b-secret-constructors.md) |
| Internal IKE_AUTH scratch | FAIL | Both providers skip cleanup of the reusable peer buffer on a sign callback unwind. The verify callback shares the source helper and requires its own fixture. |
| IKE nonce salt cleanup | Observed retention | IKE sealing and opening also leave the four-byte per-SA salt in nonce scratch. The independent trace found ARM64 stores at `0x4b36c` and `0x4c8f0`, and x86-64 at `0x76592`. This is a separate key-material hygiene issue. ChaCha20-Poly1305's security does not depend on salt secrecy. [RFC 7634 §5](https://datatracker.ietf.org/doc/html/rfc7634#section-5) |

SC-12 maps to custody of derived authentication material, SA-11 to fault-path verification, and SR-4 to artifact identity. Relevant Power of Ten checks cover bounding secret lifetimes and handling failure at the provider boundary. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
