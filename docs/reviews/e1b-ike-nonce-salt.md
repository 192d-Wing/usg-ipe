# E1b IKE AEAD nonce scratch cleanup

**Provider-wide release decision remains HOLD.** This review covers the IKE-side nonce scratch in sealing and opening on native ARM64 and AVX-512 Linux CI.

## Finding and correction

**E1b-IKE-NONCE-SALT · Low.** Both native providers at `6d9f4b20` retained the four-byte, per-SA salt in stack nonce scratch during the reviewed IKE packet paths. `PacketKeys::crypt` now guards the 12-byte nonce in a zeroizing stack owner and copies the salt using the existing scrubbed transfer. It appends the existing explicit IV and passes a borrow to the selected AEAD as before. The guard wipes the same buffer on success, provider error and synchronous unwind. The change adds no heap allocation. [Baseline evidence](e1b-after-ike-auth-scratch.md) · [IKE nonce construction](../../src/ike_fsm.rs#L718)

## Snapshot and verification

Codex implemented `a1ac10dc03620f8a6f148f4e4fe53e2e649084cb`, tree `71fb86f60ba965705d5f2f7bfcf5c13d1832b0c7`, checked against the isolated staged tree. The development workspace retains earlier changes. `ike_nonce_final` is the separate read-only automated reviewer. The final fixture accepts valid zero-valued salts. The first x86 runner passed the nonce cases but stopped at the AVX-512F environment check. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52606885845)

| Gate | Result | Evidence |
|---|---|---|
| Local checks and allocation regressions | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 65 passes and one separately run guarded fixture. Negotiation and both rekeys remained allocation-free. Forced-software-AES stack checks passed at 556, 172 and 108 KiB for negotiation, Child SA rekey and IKE SA rekey. |
| Native seal and open | PASS | On both architectures the linked Rust host ran a hybrid exchange and required the real AES-256-GCM or ChaCha20-Poly1305 operation to succeed before allowing normal return, returning an injected provider error, or throwing a typed panic. The caller caught unwind. The native negotiation, ESP, rekeys, AUTH scratch and OS-context regressions also passed. [Synthetic fixture](../../ci/auth_scratch.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52606885845/job/162786797654) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52606885845/job/162787919562) |
| Matching ELF and independent erasure review | PASS | The reviewer independently matched all four ELF/debug pairs by architecture, build ID and debug-link CRC, and recomputed all eight SHA-256 digests. The provider's instruction and unwind-table traces show in-place cleanup of the 12-byte nonce and clearing of the salt-transfer work register on both targets. |

Both selected runners used Linux `7.0.0-1020-azure` and Rust 1.100.0. The artifact logs record SHA-256 digests for the four files per target.

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `142947cd44fe508f115a5de867474ed1` · `55094621` | `f57c6505d6eaff5e05b034cf57a240a3` · `9333c3ba` |
| x86-64 EPYC 9V45 with AVX-512F and OS vector state | `720d6de0b53b22a8cac35eca5719024f` · `c2ac7064` | `f98314edc426c248db8953821492e2b6` · `2aa262f1` |

On ARM64, the two inlined seal paths clear all 12 bytes at `0x4b444`–`0x4b470` and `0x4b6b4`–`0x4b6e0`. Their unwind landing clears the same slot starting at `0x4b7b0`. Open clears at `0x4ca98`–`0x4cac4` and on unwind at `0x4d26c`–`0x4d298`. The salt-copy leaf clears `x3` at `0xcd864`.

On AVX-512, the open helper clears all 12 bytes at `0x767c2`–`0x767f9`, and its unwind table routes the copy and callback calls to cleanup at `0x7680d`. The inlined seal paths clear at `0x7a048`–`0x7a07f` and `0x7a3e2`–`0x7a419`, and the unwind landing begins at `0x7a50f`. The salt-copy leaf clears `eax` at `0x127594`.

The runtime fixture verifies operation outcomes. Nonce erasure is verified from linked instructions and unwind tables because the stack buffer's lifetime ends before the caller gets control. SC-12 maps to lifecycle custody, SA-11 to fault-path verification, and SR-4 to artifact identity. Power of Ten checks cover scoped scratch and allocation bounds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
