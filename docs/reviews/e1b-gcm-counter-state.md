# E1b AES-GCM initial counter block erasure

**Release decision · HOLD**

Codex implemented the counter-state correction at isolated CI commit `b0475ff7f1bef27d6b4ebc9a156a78b1263440bd`, tree `9010a109f115b9ad400ce3e9e2ba93bb3acafb13`, based on `daad407`. The test deployment is the private native CI reference host and its dynamically linked provider. Scope is the production provider's AES-256-GCM mode with a 96-bit nonce. [Baseline finding](e1b-after-intauth-retirement.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52636464308)

**E1b-GCM-COUNTER-STATE · Low.** Previously, AES-GCM created a local initial counter block and passed a populated CTR state by value. The final ELF retained stack copies of the nonce and counter, including the four-byte per-SA salt. The corrected zeroizing path initializes a guarded block in place, applies AES to the original block for the tag mask, then borrows it for the rest of the packet. It increments only the low 32 bits before each payload block and writes directly into guarded scalar or batch scratch. Rejected opens still authenticate before payload XOR. The existing scrubbed byte transfer moves nonce bytes, and an outer register guard follows the storage cleanup. [Counter initialization and owners](../../vendor/aes-gcm-0.11.1/src/lib.rs) · [Counter progression and scratch](../../vendor/aes-gcm-0.11.1/src/keystream.rs)

| Gate | Result | Evidence |
|---|---|---|
| Local formatting and static checks | PASS | `cargo fmt --all --check`, explicit `rustfmt --edition 2024 --check` for the linked consumer and edited vendor Rust files, `cargo clippy --locked --offline --all-targets -- -D warnings` and `git diff --check`. |
| Local release gates | PASS | `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` and the same command with `--cfg aes_backend="soft"` in RUSTFLAGS. Each passed 67 tests and had one guarded stack fixture ignored by default. |
| Forced software macOS stack fixture | PASS | Hybrid negotiation and both rekeys passed the guarded 556, 172 and 108 KiB effective budgets. |
| Native hardware and forced software behavior | PASS | Both profiles on both native targets passed the CAVP tests, injected unwind fixture, linked seal/open and bad-tag checks, and the allocation-free linked IKE and ESP lifecycle. |
| Independent linked erasure review | PASS within scope | Read-only automated reviewer `post_kex_priority` independently matched all four builds and traced in-place erasure and register cleanup for seal, valid open, bad-tag rejection, and applicable unwind. |

## Artifact identities

Both native jobs used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The ARM64 runner was Neoverse-V3. The x86 runner was EPYC 9V45 with AVX-512F and OS vector state enabled. Each linked consumer independently checked hardware AES and GHASH dispatch or confirmed software AES on the forced build. The eight host/provider ELF and debug pairs matched by build ID and debug-link CRC. The audit also recomputed all 16 SHA-256 digests against the native job logs.

| Target and profile | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64](https://github.com/1456055067/usg-ipe/actions/runs/52636464308/job/162887338070) hardware | `988ea4661393a9644f2ce71f0a0799ee` · `365851b3` | `bb351e0a8ec3f40f0f73674d6f76b0ff` · `1984f780` |
| ARM64 software | `ff6c41317a5094cbe2a7e47815d0298f` · `da766537` | `145c24fe878d7b28040edfdf72833d02` · `a691ef41` |
| [AVX-512](https://github.com/1456055067/usg-ipe/actions/runs/52636464308/job/162887337650) hardware | `3d3c76c641eff74eb1306226cd20e239` · `f3b4bc53` | `c4b9d71a8b310fd42bdbbe1d2fd1629f` · `4c481e15` |
| AVX-512 software | `806190a096b101403f26f9eb2b5b0429` · `c1b6e611` | `8ffe4e29bb4bb6925c28862b9e6c7cc7` · `50a5d214` |

The typed unwind fixture wraps a real selected AES backend and interrupts after a tag-mask or body-block write during seal and open. It checks the caught panic and that no partial payload was published for the interrupted block. This generic fixture verifies runtime control flow. Physical erasure at the production provider boundary requires matching-symbol instruction inspection. NIST CAVP comparisons check full ciphertext and tag and successful opening. The independent linked packet fixture also checks a long packet with a partial block and confirms a bad tag leaves the entire input intact.

## Independent linked erasure review

The reviewer traced each production counter from initialization to its original-slot wipe. Successful open and tag rejection converge on cleanup. Applicable unwind edges clear the same owner before the register scrub. The counter increment leaf only reads and writes the low word and transfers the block through the scrubbed byte copy. Matching-symbol inspection also followed the scalar and batch scratch owners through their return and unwind cleanup.

| Profile | Open and seal cleanup on ordinary return | Open and seal cleanup on unwind |
|---|---|---|
| ARM64 hardware | `0x6c6fc–0x6c738` and `0x6c8f8–0x6c934` | `0x6c7b4` and `0x6c9ac` |
| ARM64 software | `0x74b24–0x74ba0` and `0x74d34–0x74d70` cover the inlined counter slots | `0x75058` and `0x7507c` |
| AVX-512 hardware | `0x9ab04–0x9ab4f` and `0x9ad4b–0x9ad96` | `0x9abd6` and `0x9ae1e` |
| AVX-512 software | `0x9d03c–0x9d087` and `0x9d5bf–0x9d60a` | `0x9d216` and `0x9d796` |

The reviewer found no escaping J0 or salt copy in the audited paths. The disposition covers the named finding for 96-bit nonces on the four CI builds. Provider-wide erasure remains a separate release gate.

The engineering crosswalk covers SC-12 for erasure of per-SA derived material, SA-11 for fault and rejection checks and SR-4 for artifact pairing. Relevant Power of Ten checks cover bounded counter progression, scratch ownership and no new packet-time allocation. Counter handling follows SP 800-38D inc32 and authenticated encryption/decryption.
