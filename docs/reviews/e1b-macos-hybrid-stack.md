# E1b ARM64 macOS hybrid stack budget

**Provider-wide release decision · HOLD**

## Snapshot and implementation

Assessment date 2026-12-28 UTC. Codex authored revision `2eeddcddc6dc41f9e2a9f7e11dc4d6072a6574ed`, tree `f2e444d754a70e4508263f64345982666e186a3b`. The regression comparison is `1ed40b3f43ca8c1019e4076a4f6865668e3b6af8`. The earlier 556 KiB pass was at `95b2ee7a2089fa711c26a4762ba160fe75201e3d`. Tests ran on ARM64 macOS 27.2.1 build 26B131 with Rust 1.100.0, LLVM 23.1.5, the release profile and the locked dependencies. The fix changes `src/crypto.rs` only. The workspace contains prior changes, so comparative measurements used clean revision archives. [Prior CTR and register review](e1b-ctr-register-erasure.md)

The `sign_into` dispatcher delegates to separate non-inlined signing functions for ML-DSA and SLH-DSA. ML-DSA-65 and ML-DSA-87 instantiate the helper separately. This keeps each expanded key and signing workspace in the selected scheme's frame. The same validated seed slice, dependency operations, caller-owned output buffer and zeroizing key-drop types are used. The default cipher, signature policy and IKE transcript remain the same. No new allocation or unsafe code was introduced. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

Mach-O inspection of the forced-software fixtures shows a frameless `sign_into` dispatch that tail-branches to the selected helper. The independent reviewer measured 123,232 bytes for the selected ML-DSA-87 signing frame, including the saved registers, compared with 169,056 bytes for the old shared dispatch. The ML-DSA-87 seed expansion also reserves 56 KiB less than in the regressed revision on the author's clean build. Its prologue matches the earlier passing revision in the independent build. End-to-end pass and overflow results establish the budget.

## Guarded stack measurements

The fixture uses the existing 1 MiB live stack reservation on a worker thread. Effective budget is `pthread_get_stacksize_np` minus the reservation. Run each phase in a fresh process because overflow aborts the process. The tested hybrid uses ECP-384 and ML-KEM-1024, ML-DSA-87 authentication, fragmentation and bidirectional ESP. The rekey phases validate replacement and retirement through the existing lifecycle checks, including allocation counts. Provisioning and prerequisite phases run before the reservation is active for the measured phase.

| Phase | Required effective budget | Candidate forced-software AES | Tighter forced-software bracket |
| --- | --- | --- | --- |
| Hybrid negotiation | 556 KiB | PASS, 5 of 5 | 508 KiB passes and 492 KiB overflows, 3 of 3 each |
| Child SA rekey | 172 KiB | PASS, 5 of 5 | 156 KiB overflows, 3 of 3 |
| IKE SA rekey | 108 KiB | PASS, 5 of 5 | 92 KiB overflows, 3 of 3 |

The regressed revision overflowed at effective 556 and 588 KiB and passed at 604 KiB, three fresh processes per point. Candidate and regression fixture SHA-256 values were `432422680d98add3315ea1975a4dcaf77a27a62f5f2242225de93c175ebd924b` and `9834fabb520416819c00a0b502e8408ecd34643cd9228b4ab23c252478eef2af`, respectively. The default AES candidate also passed at 556, 172 and 108 KiB in three fresh processes per phase. The bracket is a process-level measurement at the sampled stack sizes. It includes the fixture's live call frames.

```sh
export RUSTFLAGS='-Dwarnings --cfg aes_backend="soft"'
cargo test --locked --offline --release --no-run --test tunnel --message-format=json > stack-build.json
stack_test=$(python3 - <<'PY'
import json
with open('stack-build.json') as log:
    print(next(row['executable'] for line in log
               if (row := json.loads(line)).get('executable') and row['target']['name'] == 'tunnel'))
PY
)
for check in hybrid:540 child:156 ike:92; do
    phase=${check%:*}
    requested_kib=${check#*:}
    for attempt in 1 2 3 4 5; do
        IKE_STACK_PHASE="$phase" IKE_STACK_BYTES=$((requested_kib * 1024)) \
            "$stack_test" --ignored --exact stack_budget::guarded_stack_budget --nocapture
    done
done
```

Check the `budget` value in the `begin` and `complete` lines. On the tested host the OS rounds these requests to effective 556, 172 and 108 KiB.

## Verification and disposition

| Gate | Result | Evidence |
| --- | --- | --- |
| Formatting and release build | PASS | `cargo fmt --check`, `git diff --check`, and locked offline Clippy on all targets with `-D warnings` and forced software AES. Locked offline release suites passed 51 tests each with default and forced AES. |
| Standards and signature behavior | PASS | The existing FIPS 204 ACVP cases compare the complete deterministic ML-DSA-65 and ML-DSA-87 signatures against their expected values using expanded vector keys. The provider tests separately exercise seed-based signing, verification and altered-message rejection for both ML-DSA variants and SLH-DSA. |
| Lifecycle and allocations | PASS | The existing release allocation test and guarded negotiation and rekey phases passed with no allocations within the measured lifecycle operations. |
| Independent ARM64 macOS re-review | PASS | Read-only automated reviewer `e1b_soft_aes_review` independently built the exact revision with warnings denied and software AES forced, ran the 51-test release suite, checked frame layout and key ownership, and reproduced all three guarded brackets in fresh processes. The independent Mach-O SHA-256 is `fd944629e420fd7bff2dfe2892f9486b23357de9f4e6911bec6fc4921a9d8e6e`. |
| Linux artifact evidence | N/A for this measurement | Native CTR and register evidence applies to the prior reviewed Linux ELFs. This re-review measures the ARM64 macOS regression. |

**E1b-MACOS-HYBRID-STACK, High, resolved for the measured build.** `RustCrypto::sign_into` retained one shared signing frame across dispatch. The crypto provider owner moved signing into parameter-specific frames. Independent acceptance required effective stack budgets of 556 KiB for negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey, with the existing lifecycle and allocation checks. The measured bracket applies to the pinned toolchain, host and fixture. The broader provider erasure findings keep the release on hold. [Provider-wide findings](e1b-provider-wide.md)

The engineering evidence supports selected SC-12 key ownership, SC-13 primitive correctness, SA-11 repeatable testing and SR-4 build identity checks. Scoped Power of Ten evidence covers allocation checks, bounded output copying, narrow key lifetimes and warnings-denied builds. Formal control assessment requires system and assessor evidence. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)
