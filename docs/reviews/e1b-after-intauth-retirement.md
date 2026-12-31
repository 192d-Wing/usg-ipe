# Provider-wide E1b after IKE_AUTH transcript retirement

**Release decision · HOLD.** The next confirmed erasure gap is AES-GCM's internal initial counter block and CTR nonce state.

## Scope and evidence

Codex and independent read-only reviewer `post_kex_priority` examined clean CI commit `daad40777b6c4105ed1d4c3ce63f7d8097f8c4ce`, tree `08abe034df50501eec21bbc1323ee68fdb84bd86`. The matching host and provider builds used Rust 1.100.0 on native ARM64 Neoverse-N2 and x86-64 EPYC 9V74 with AVX-512F and OS vector state enabled. The working directory retains earlier changes. This assessment used the unchanged CI snapshot and its matching-symbol ELFs. [Native build and symbol identities](e1b-intauth-retirement.md#native-artifact-identity)

## E1b-GCM-COUNTER-STATE · Low

The AES-GCM provider builds the initial counter block `J0` from the 12-byte packet nonce, passes it into CTR, then passes the populated CTR object to the keystream routine by value. The locked feature graph enables `aes-gcm/zeroize` but leaves `ctr/zeroize` disabled, so `CtrNonce32` does not wipe its counter and nonce on drop. The original IKE nonce buffer already has a separately verified wipe. The downstream CTR copies include the four-byte per-SA salt in both IKE and ESP AES-GCM. The observed residue is limited to nonce and counter bytes. [AES-GCM counter initialization](../../vendor/aes-gcm-0.11.1/src/lib.rs#L387) · [By-value CTR handoff](../../vendor/aes-gcm-0.11.1/src/keystream.rs#L10) · [Prior IKE nonce review](e1b-ike-nonce-salt.md)

| Target | Independent linked evidence |
|---|---|
| ARM64 | Seal copies the populated counter at `0x6ad5c`–`0x6ad70` into the frame, including the nonce state at `sp+0x18`. The seal return at `0x6ae54` leaves this area intact. Open stages it at `0x6ab30`–`0x6ab60`. The common epilogue before `0x6ac8c` wipes mask and tag scratch. The bad-tag branch leaves the original counter copy. |
| AVX-512 | Seal copies the populated counter at `0x9a8d4`–`0x9a8e3`, including nonce state at `rsp+0x58`. The seal return at `0x9a9fd` leaves those bytes intact. Open stages corresponding bytes at `0x9a6bf`–`0x9a6c4` and leaves that original area at the common return `0x9a81a`. |

The provider owner should give `J0` and CTR nonce state wiping storage from initialization, avoid moving populated state into the keystream path, and verify all remaining compiler copies. Enabling the CTR wipe feature is one part of the fix. Acceptance requires independent inspection of original storage, compiler spills and registers on seal, valid open, bad-tag rejection and applicable synchronous unwind on matching-symbol ARM64 and AVX-512 Linux. Cover accelerated and forced software paths. Keep AES-GCM known answers and allocation-free IKE and ESP checks in the regression suite.

| Gate | Result | Evidence |
|---|---|---|
| IntAuth retirement | PASS within scope | Prior independent native review. [Retirement review](e1b-intauth-retirement.md) |
| Locked local checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. 67 passed and one guarded fixture was ignored by default. `cargo tree --locked --offline -e features -i ctr` confirmed the resolved CTR feature set. |
| AES-GCM counter erasure | FAIL | The independent review confirmed surviving stack copies on both native builds. Remediation and independent re-review are pending. |
| Provider-wide E1b | BLOCKED | Close the counter-state finding and reconcile remaining reachable paths against prior scoped reviews. |

The selected control mapping covers SC-12 for handling derived per-SA material, SA-11 for negative and unwind validation, and SR-4 for evidence tied to the linked build. The applicable Power of Ten checks cover scratch scope and bounded allocation. The test pass establishes functional behavior and does not establish erasure.
