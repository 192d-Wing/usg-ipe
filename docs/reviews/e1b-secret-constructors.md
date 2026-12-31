# E1b erasure at the public secret constructors

**Provider-wide release decision remains HOLD.** This review covers the constructors and public signed-octets path in the independently linked Rust CI host on ARM64 and AVX-512 Linux.

## Finding and correction

**E1b-SECRET-CONSTRUCTORS · High.** Both production providers at `0140adf` returned successfully with 1–128 bytes of generated or imported keying material in a retired constructor frame. ARM64 also retained key-bearing vector lanes. The issue is in the move of inline storage to the ABI return slot. The producer and downstream caller must maintain a single wiping owner for the secret payload. [Baseline instructions](e1b-after-public-ppk.md#finding-and-acceptance)

The two by-value constructors retain their signatures and now put payload bytes directly into zeroizing heap storage. Borrowed inline paths remain allocation-free and the provider's default AEAD adapter still uses a borrowed inline slot for bounded keys. `IntAuth::signed` writes the signed octets directly into its final heap owner. The signed-octets assembly used by the FSM still accepts a caller-supplied buffer and shares the scrubbed byte transfer. [Secret constructors](../../src/crypto.rs) · [Signed octets](../../src/schedule.rs)

## Snapshot and verification

Codex implemented `7db0739ad3390fc470838ca608b15d2f8e6c4fba`, tree `85f18c96192d7c08fc86772bbf85d2f9fcd2c160`. The local staged tree matched the CI tree. The development workspace retains prior changes. The independent read-only automated reviewer is `constructor_review`. Both jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The native artifact logs record SHA-256 digests for each executable and debug file. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52535025047)

| Native runner | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| ARM64 Neoverse-N2 | `4275beebdedb576e833b3f993e5b2c06` · `0f6c5aad` | `77274780ccf230ca838a949da94a3c8a` · `1dcee66b` |
| x86-64 EPYC 9V45 with AVX-512F and OS vector state verified | `da89cdc845e8a9a8cec18cb59e034b05` · `75cbbe57` | `1f280de5547c0310c9e32dd851ed6625` · `545aa95d` |

| Gate | Result | Evidence |
|---|---|---|
| Local checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. The release suite reported 64 passes, including allocation-free hybrid negotiation and both rekeys, plus one ignored stack fixture. The separate software-AES stack fixture passed at effective budgets of 556, 172 and 108 KiB for negotiation, Child SA rekey and IKE SA rekey. |
| External constructor paths | PASS | Both native jobs checked lengths 0, 1, 128, 129 and 1024, injected a partial entropy write followed by EIO for lengths 128, 129 and 1024, and unwound in the caller with both successful 128-byte owners live. The Linux entropy interposition exists only in the CI host. [Fixture](../../ci/secret_constructors.rs) · [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52535025047/job/162537986987) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52535025047/job/162537987301) |
| External `IntAuth::signed` | PASS | Both jobs checked independently generated SHA-384 and SHA-512 expected HMAC bytes, initiator and responder cases on both sides of the old inline size limit and injected unwind after a real PRF output. The existing codec test covers the recorded transcript. [Native transcript fixture](../../ci/ppk.rs) · [Codec test](../../tests/codec.rs) |
| ELF identity and independent erasure review | PASS | The independent reviewer matched all four ELF/debug pairs by architecture, build ID and debug-link filename and CRC, and independently recomputed all eight SHA-256 digests. Exact instruction and unwind-table evidence confirms constructor ownership, entropy-error cleanup, caller unwind and signed-octets cleanup on both targets. No residual spill was found in the reviewed paths. |

## Independent instruction trace

- **ARM64 constructors.** Import calls the scrubbed copy at `0x61b04`. Unwind reaches the zeroizing owner drop at `0x61b4c`. Random fills the heap directly at `0x61ca8`. Error drops the owner at `0x61ce8`, and its unwind paths drop it at `0x61d0c` and `0x61d20`. The external caller's unwind drops both successful owners at `0x10780` and `0x107c0`.
- **AVX-512 constructors.** Import calls the scrubbed copy at `0xba6bd` and drops the owner on unwind at `0xba6f8`. Random fills the heap directly at `0xba809`. Its error path issues volatile clearing stores at `0xba8b0` and `0xba8d0` before deallocation at `0xba900`. The unwind owner drop is at `0xba925`. The external caller drops both successful owners at `0x175b6` and `0x1760b`.
- The success paths move heap metadata while the payload stays in its allocation. The scrubbed copy clears `x3` at `0xcd254` on ARM64 and `eax` at `0x126e44` on x86-64. The native fixture exercises the observable entropy failure and caller unwind. Constructor-internal unwind and register cleanup are verified from the linked instructions and unwind tables.
- **Signed octets.** Both targets write directly to one heap owner and wipe the temporary MAC. On ARM64 the callback's unwind reaches the MAC drop at `0x6d238`, and the output-copy unwind first drops the partial transcript at `0x6d228`. On x86-64 the callback unwind drops the MAC at `0xab16c`, and output-copy unwind drops both owners at `0xab14d` and `0xab157`. The reviewer independently recomputed the four HMAC fixtures.

SC-12 maps to secret custody and destruction, SA-11 to the synthetic fixtures and independent verification, and SR-4 to binding the evidence to the reviewed artifacts. Power of Ten checks cover ownership scope, error handling, allocation bounds and locked warning-free builds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
