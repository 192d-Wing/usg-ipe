# Hybrid IKE stack and provider assurance

**Release decision · HOLD · 2026-12-28 UTC**

The stack measurement gate passes for the tested ARM64 macOS release fixture. Independent QA reproduced the completion and overflow bounds for hybrid setup, Child SA rekey, and IKE SA rekey. The provider reviewer verified the new Poly1305 destructor coverage. E1 remains open for secret-bearing temporaries and deployment-target constant-time evidence.

## Scope and snapshot

- Working tree based on `7fb3bf1`. This pass adds an opt-in Rust stack probe, enables `zeroize` on the already pinned Poly1305 crate, and updates the SBOM edges. Dependency versions and checksums are unchanged.
- Rust 1.100.0 (`0ef1bc386059596dada8fb65b50425aab2ea637a`), LLVM 23.1.5, `aarch64-apple-darwin`, macOS 27.2.1 build 26B131, 16 KiB OS pages. Default Cargo release profile.
- The fixture uses P-384 + ML-KEM-1024, ML-DSA-87, HMAC-SHA-384, AES-256-GCM, explicit-IV ESP with ESN and no PPK. Both peers and the host callbacks run serially on one thread. The [prior black-box test](ike-interoperability-remediation.md) remains the independent peer evidence. This pass used the Rust fixture, application code, and pinned primitive sources.
- Source digest `9c808e1d68499b3c8c67c6ae5f57c8f4cd333afd3ac25b0075321f9206147858`. Measured tunnel executable SHA-256 `f4e9fef4266e32acbde59e0af34941119af4c728d6cbe8872749db7ebe88c957`.

## Guarded stack budgets

| Phase | Largest observed overflow | Smallest observed completion |
| --- | ---: | ---: |
| Hybrid setup through fragmented IKE_AUTH and Child activation | 540 KiB (552,960 B) | 556 KiB (569,344 B) |
| Child SA rekey from soft expiry through old Child retirement | 156 KiB (159,744 B) | 172 KiB (176,128 B) |
| IKE SA rekey through replacement of the IKE SPI pair | 92 KiB (94,208 B) | 108 KiB (110,592 B) |

The [probe](../../tests/support/stack_budget.rs) leaves a 1 MiB reservation live across the selected phase. Provisioning and preparatory phases use the full worker stack. It reports the size returned by `pthread_get_stacksize_np` minus the reservation. The linked ARM64 routine probes the stack in 4 KiB steps and retains the reservation and 80 B of frame overhead through the call to the selected phase. Each bound was tried five times in fresh processes. Each lower trial aborted with the worker's explicit stack-overflow diagnostic after the phase began. Each upper trial completed packet exchange and state assertions. Independent QA reproduced each bound twice and checked the linked reservation.

The measured path asserts fragmented setup in both directions, Child installs and retirement, new Child and IKE SPIs at their respective rekeys, Child SPI continuity across the IKE rekey, and bidirectional ESP payloads. The exchanges and ESP checks also ran under the existing zero-allocation counter. The measured quantities are fixture-level capacity brackets at 16 KiB resolution, including worker and host-callback overhead. Exact peak stack depth, worst-case bounds, and deployment host budgets remain unverified.

## Provider evidence

| Check | Result | Evidence |
| --- | --- | --- |
| Owned IKE and ESP material | PASS for inspected paths | [Application secret wrapper](../../src/crypto.rs#L10) and [key schedule](../../src/schedule.rs) store owned secrets and scratch in zeroizing types. [IKE retirement](../../src/ike_fsm.rs#L2159) replaces the predecessor after the authenticated Delete exchange. [ESP](../../src/esp_dataplane.rs) retires SAD entries. The linked `Secret::drop` contains zero stores for the inline and heap paths. |
| Owned provider keys and authentication state | PASS for inspected types | The independent review traced ML-KEM 0.3.8 decapsulation key, ML-DSA 0.1.3 seed and expanded key, SLH-DSA 0.2.0 signing seeds, elliptic-curve 0.14.3 and X25519 3.0.0 private and shared keys, and AES 0.9.4/GHASH 0.6.0/Polyval 0.7.3 state to active destructors. [ML-KEM destructor](https://docs.rs/crate/ml-kem/0.3.8/source/src/decapsulation_key.rs) · [ML-DSA destructor](https://docs.rs/crate/ml-dsa/0.1.3/source/src/signing.rs) |
| ChaCha20-Poly1305 keyed MAC state | PASS after fix | The AEAD's feature enables ChaCha20 wiping. The manifest now also activates `poly1305/zeroize`. On ARM64 the pinned Poly1305 0.9.1 destructor wipes the complete inline state, including multiplier, accumulator and pad. The lock and SBOM include the feature-dependent edge to zeroize. [AEAD manifest](https://docs.rs/crate/chacha20poly1305/0.11.0/source/Cargo.toml) · [Poly1305 destructor](https://docs.rs/crate/poly1305/0.9.1/source/src/lib.rs) |
| Constant-time comparison implementation evidence | PASS for inspected paths | Linked ARM64 `matches_tag` checks public lengths and accumulates equality for every byte. Its linked `subtle::black_box` is a store/load helper without conditional branches. Pinned AES-GCM and ChaCha20-Poly1305 source uses constant-time tag verification. Pinned ML-KEM source uses conditional selection for implicit rejection. [Application compare](../../src/crypto.rs#L52) · [AES-GCM source](https://docs.rs/crate/aes-gcm/0.11.1/source/src/lib.rs) · [ChaCha20-Poly1305 source](https://docs.rs/crate/chacha20poly1305/0.11.0/source/src/cipher.rs) |
| Complete explicit wipe of provider temporaries | FAIL | HMAC 0.13.0 uses plain key-derived padding and inner-digest temporaries. ML-KEM 0.3.8 uses plain local secret intermediates in encapsulation and decapsulation. Owned state and caller-side wipes are separately evidenced. [HMAC block API](https://docs.rs/crate/hmac/0.13.0/source/src/block_api.rs) · [ML-KEM encapsulation](https://docs.rs/crate/ml-kem/0.3.8/source/src/encapsulation_key.rs) · [ML-KEM decapsulation](https://docs.rs/crate/ml-kem/0.3.8/source/src/decapsulation_key.rs) |
| Deployment-target destruction and timing assurance | BLOCKED | Compiler move, spill and register erasure coverage and target-wide provider evidence remain open. The source and linked comparison checks cover the listed routines. [Zeroize guarantees](https://docs.rs/zeroize/1.9.2/zeroize/) · [AES-GCM platform assumptions](https://docs.rs/aes-gcm/0.11.1/aes_gcm/#security-notes) · [P-384 platform qualifications](https://docs.rs/crate/p384/0.14.0/source/README.md) |

E1a is the resolved Poly1305 feature gap. The crypto owner enabled the pinned destructor. Acceptance was locked feature inspection, backend destructor review and the release destructor and RFC 8439 tests. E1b remains open at high release priority for complete secret lifetime evidence. The crypto owner needs provider-level wipe coverage for those temporaries and evidence for the approved deployment builds. Acceptance is an independently reviewed inventory of all in-scope secret storage with destruction evidence and target-specific documentation for the selected primitive paths. Global constant-time and destruction assurances have no sign-off.

## Verification and independent disposition

```sh
shasum -a 256 Cargo.* src/*.rs tests/*.rs tests/support/*.rs tests/vectors/*.json examples/ike_interop.rs | shasum -a 256
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --release
cargo tree --offline --locked -e features -i poly1305
git diff --check
```

All 47 release tests passed. The guarded probe is ignored in the ordinary suite and run in separate processes. The 11 release KAT and provider contract tests include NIST ACVP ML-KEM, ML-DSA, SLH-DSA and HMAC, NIST CAVP AES-GCM and RFC 8439 ChaCha20-Poly1305. Destructor tests establish type contracts. Source and linked code supply the storage-wipe evidence.

```sh
ulimit -c 0
stack_build=$(mktemp)
cargo test --offline --locked --release --test tunnel --no-run --message-format=json > "$stack_build"
stack_test=$(python3 -c 'import json, sys; print(next(x["executable"] for line in open(sys.argv[1]) if (x := json.loads(line)).get("executable") and x["target"]["name"] == "tunnel"))' "$stack_build")
rm "$stack_build"
for trial in 'hybrid 528' 'hybrid 544' 'child 144' 'child 160' 'ike 80' 'ike 96'; do
    phase=${trial% *}
    kib=${trial#* }
    IKE_STACK_PHASE=$phase IKE_STACK_BYTES=$((kib * 1024)) \
        "$stack_test" --ignored --exact stack_budget::guarded_stack_budget --nocapture
done
```

The requested sizes differ from the observed budgets because the thread API rounds stack sizes. For linked-code verification, `xcrun llvm-objdump --demangle --syms "$stack_test"` locates `run_with_reserve`, `matches_tag`, and `Secret::drop`. Use their address ranges with `xcrun llvm-objdump --demangle --disassemble --start-address=… --stop-address=… "$stack_test"`.

The implementing agent authored the changes and evidence. Separate read-only automated reviewers `stack_assurance_qa` and `provider_assurance` independently reproduced the stack and build checks and reviewed the provider feature, source and KAT evidence respectively. Their sign-offs apply to those scoped results.

The allocation counter supports NASA/JPL Power of Ten rule 3 for the tested post-initialization paths, and the warning-free gates support rule 10. Rule 9 review confirms that the added foreign calls are test-only and operate on the live worker's pthread handle. The source and test evidence maps to NIST SP 800-53 Rev. 5 SC-12, SC-13 and SA-11. Formal controls, cryptographic module validation, and deployment-wide resource bounds retain their open status. [Power of Ten](https://doi.org/10.1109/MC.2006.212) · [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
