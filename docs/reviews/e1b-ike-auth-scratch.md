# E1b IKE_AUTH signed-octet scratch cleanup

**Provider-wide release decision remains HOLD.** This review covers synchronous signed-octet scratch cleanup at the IKE_AUTH provider boundary on native ARM64 and AVX-512 Linux CI.

## Finding and correction

**E1b-IKE-AUTH-SCRATCH · Medium.** In `c9fdde56`, signing and verification populated the peer's reusable AUTH scratch and wiped it after the provider returned. An unwind could leave the signed transcript and the `SK_p`-derived MAC in a retained peer. The buffer owner wiped on eventual drop. [Baseline evidence](e1b-after-owned-child-keymat.md)

`Peer::signed_operation` now guards a mutable slice of the existing preallocated buffer before transcript construction. The guard wipes the whole slice on return, provider error and synchronous unwind. It never moves or reallocates the backing storage. Both signing and verification use the guarded operation. [FSM implementation](../../src/ike_fsm.rs#L1581)

## Snapshot and verification

Codex implemented the final candidate `6d9f4b20905866396c756746313a0bc4ccd6a00a`, tree `ab21cc22a1bee1a6e02c464a956c38f354c3cd9e`. The local staged tree matched the CI tree. The development workspace retains earlier changes. `auth_scratch_final` is the separate read-only automated reviewer. Preliminary native runs failed the witness because the read filled bytes into a buffer inferred as `Vec<i32>` and the comparison scanned untouched sentinel elements. The corrected fixture uses `Vec<u8>` and observes initiator verification before another AUTH operation can reuse its scratch. [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52577168883)

| Gate | Result | Evidence |
|---|---|---|
| Local checks and allocation regressions | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 65 passes and one separately run guarded fixture. Negotiation and both rekeys remained allocation-free. The production guard also passed the forced-software-AES stack fixture at effective budgets of 556, 172 and 108 KiB for negotiation, Child SA rekey and IKE SA rekey. |
| Native success, error and caught unwind | PASS | Both independently linked Rust hosts drove a hybrid exchange and obtained the original scratch address from a real provider sign or verify call. Each operation passed with SHA-384 and SHA-512 on success, injected provider error and typed synchronous unwind. Signing error propagated as an error, and verification error produced an authentication failure and closure. Initiator verification was observed before any further processing could reuse its scratch. [Fixture](../../ci/auth_scratch.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52577168883/job/162684325848) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52577168883/job/162684325345) |
| Matching ELF and independent erasure review | PASS | The reviewer independently matched all four ELF/debug pairs by architecture, build ID and debug-link CRC and recomputed all eight SHA-256 digests. Both sign and verify cleanup paths wipe the original pointer and full slice length on normal return, error and unwind. The linked host separately verifies the full observed range byte by byte before peer drop. |

Both jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The native logs record the SHA-256 digests for the four files per target.

| Native target | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `d1b193a5b63d6a9c62c3fc398bf699d5` · `995b9318` | `020f0b39944caf2ea65dae6f1706f6bc` · `a9a2c233` |
| x86-64 Xeon 6975P-C with AVX-512F and OS vector state | `90cff9791930168b2654a5dff505ef3c` · `36efb698` | `9a74ac52fd6f366a4d3dc04d94c9767d` · `7b1d9ae6` |

The ARM64 sign path wipes at `0x55608` on return and `0x55678` on unwind. Verify wipes at `0x53e4c` for transcript construction error, `0x53f8c` after callback return, and `0x545e8` on unwind. The x86-64 equivalents are sign return `0x873a3` and unwind `0x873e8`, and verify construction error `0x857ca`, callback return `0x85898` and unwind `0x85ef8`. Both unwind tables cover transcript construction and the provider callback; cleanup precedes resuming unwind.

The fixture uses a bounded Linux self-read of the synthetic scratch range that the callback supplied. It checks the full observed range after the call or unwind completes, while both peers are still owned by the host. It emits only the verdict. The IKE AEAD nonce salt finding is tracked separately. SC-12 maps to custody of derived authentication material, SA-11 to fault-path verification, and SR-4 to artifact identity. Applicable Power of Ten checks cover limiting secret scope, checking errors and preserving initialization-time allocation. [Linux self-read primitive](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
