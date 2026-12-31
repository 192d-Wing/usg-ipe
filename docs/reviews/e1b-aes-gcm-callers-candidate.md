# E1b AES-256-GCM packet caller audit

**Release HOLD.** Audited candidate `3b5d8f9a9178537d2bc06a7138b2cdc8eb4e2745`, tree `0dab0a1c0ebce100fcba4282313b8a7557017c7e`. The audit uses the built-in provider and packaged IKE and ESP reference callers. Both ARM64 and x86-64 target Linux with Rust 1.100.0 and the production profile. The latter package is exercised on qualified AVX-512 hardware. Codex coordinates the audit. `prf_review` is the assigned independent read-only automated reviewer.

## Owners and verification boundaries

`RustCrypto::seal_with_checkpoint` and `open_with_checkpoint` borrow the traffic key. The AES key schedule and GHASH key stay in scoped owners. The nonce-derived counter, tag mask, generated keystream and expected tag have guarded destinations. Open compares the tag before decrypting. IKE and ESP pass a borrowed key and nonce storage and have separate packet cleanup obligations. The linked ESP fixture checks both IV modes and packet output APIs, provider error and unwind, sequence consumption, replay and zero packet allocations.

## Linked baseline observations

The independent reviewer traced working GHASH finalization into the caller-owned tag and zeroing of the 144-byte working state. ARM64 finalizes at `0x65540`, wipes at `0x65558`–`0x6556c`, and reaches unwind cleanup at `0x65590`–`0x655a8`. x86-64 finalizes at `0xa43c1`, wipes at `0xa43db`–`0xa440f`, and reaches unwind cleanup at `0xa4438`–`0xa4474`. Tag comparison reduces partial results in registers and places the finished accept/reject verdict on the stack. Rejected tags skip payload CTR. The tag, counter and mask are wiped before scoped register cleanup on normal and unwind exits. IKE and ESP use the borrowed key and guarded nonce paths reviewed on the same baseline. No surviving secret spill has been confirmed in these baseline observations. [IKE and ESP bridge review](e1b-chacha-callers-candidate.md)

On the baseline ARM64 ELF, CTR selects the AES instruction path at `0x6da64` or the software path at `0x6ded8`. Both have original batch and tail owners and scoped register cleanup. x86-64 can reach VAES-512 at `0xa2c00`, VAES-256 at `0xa2500`, AES-NI at `0xa3440` or software AES at `0xa39b0`. The reviewer traced those branches to guarded batch and tail cleanup in the exception tables. Hardware GHASH uses ARM PMULL or x86 PCLMUL. The portable branch has a separate runtime witness in the packaged provider.

## Exact native build evidence

The reviewer verified all four SHA-256 manifests and matching provider and reference host split symbols. Both hardware-required packages match the baseline loadable bytes and virtual addresses apart from their GNU build-ID notes. The forced-software packages were reviewed directly because they use a distinct configuration.

| Profile | ARM64 provider build ID / debug-link CRC | x86-64 provider build ID / debug-link CRC |
| --- | --- | --- |
| Hardware AES and GHASH | `657e8b1774d953fa2efa2b20ebc63217` / `7a42d158` | `f9d26569a5dc3e9487198d4084e4e9d9` / `8c17927c` |
| Forced software AES | `40952bc6aca63e5b5ffe4bfe011146b1` / `d4eab2f3` | `094736c287c5d9df1484b1e032efaa89` / `25abbcb0` |

In the software ARM64 ELF, J0 initializes at `0x77f98` and the counter leaf at `0x91b48` updates the final word and uses the scrubbed copy. Both original keystream scratch sizes are cleared on return and on unwind at `0x75318` and `0x752fc`. On x86-64 J0 initializes at `0xa28a0` and the counter leaf is `0xe1c20`. The original batch scratch clears at `0xd57d5` and unwinds via `0xd5b71`. The single-block and tail owner unwind is at `0xd5af4`. The x86 software GCM scope clears original tag and counter owners and invokes AVX-512 register cleanup on applicable exits.

| Gate | Result |
| --- | --- |
| Local format, Clippy and release | PASS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 88 passed and one optional stack test was ignored. CAVP compares full ciphertext and tag, valid open and rejected input. Buffer-size, CTR unwind and allocation tests passed. |
| Native hardware AES and hardware GHASH | PASS on ARM64, x86-64 and qualified AVX-512 job `163758006530`. The first AVX-512 runner was an EPYC 7763 and failed CPU admission. The retry used the same verified package on a Xeon Platinum 8573C and asserted hardware AES and GHASH. [Run 52894727995](https://github.com/1456055067/usg-ipe/actions/runs/52894727995) |
| Native software AES | PASS on ARM64, x86-64 and qualified AVX-512 job `163758296281` on an EPYC 9V74. This profile builds with `--cfg aes_backend="soft"` and asserts software dispatch. [Run 52894731143](https://github.com/1456055067/usg-ipe/actions/runs/52894731143) |
| Portable GHASH | PASS on both profiles and both target architectures, including qualified AVX-512 executions. The fixture forces the packaged runtime fallback in a separate inferior, independently of AES backend configuration. It compares 16 CAVP cases, tests tag rejection and observes unchanged stack/vector state and cleared GPRs across 288 blocks per job. |
| Independent review | Scoped PASS from `prf_review` for the provider, production IKE bridge and packaged ESP caller. No surviving secret spill was confirmed. |

Both qualified jobs passed full-block and partial-tail seal and open, bad-tag rejection, the ESP fault fixture and the existing transitive rekey unwind suite. The hardware job used a VAES-capable CPU and hardware GHASH. Alternate x86 VAES-256 and AES-NI dispatch paths were checked in linked code. Forced portable GHASH ran in the direct provider CAVP and block cleanup fixture. IKE and ESP fault fixtures used ordinary GHASH dispatch. Exact provider unwind evidence combines linked exception and wipe paths with typed constructor and CTR tests and sampled rekey faults. The ESP fixture injects faults at the provider boundary. Asynchronous OS context, statistical timing, generic nonce and tag sizes, and other downstream builds remain outside the scoped pass.

Previous scoped reviews cover hardware AES-GCM, CTR and J0, and the portable GHASH fallback. The current audit traces their call paths in the candidate's linked ELFs and distinguishes the synthetic runtime fallback fixture from the normal IKE and ESP dispatcher. The original E1 secret destruction requirement applies. The engineering crosswalk maps SC-12 to erasure, SC-13 to CAVP, SA-11 to fault testing and independent assessment, and SR-4 to matched build artifacts. Power of Ten screening covers bounded packet work, scoped owners, checked rejection and warning-free builds. [Hardware AES-GCM](e1b-hardware-aes-gcm.md) · [Counter state](e1b-gcm-counter-state.md) · [Portable GHASH](e1b-portable-ghash-erasure.md) · [Initial review](secure-engineering-v3.md)
