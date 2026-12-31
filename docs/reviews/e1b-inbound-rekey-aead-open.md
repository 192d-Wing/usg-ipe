# E1b inbound rekey AEAD open

**Decision: scoped PASS. Release HOLD.** On 2026-12-30, Codex implemented and tested isolated revision `388b9b5b0836260f844fcf45bacab820af04a946`, tree `c3b373249ff6f8140c1a0b36473e7a12ec634faf`, built with Rust 1.100.0 and the production profile for `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`. The code changes were applied to the user workspace. The CI branch used branch-specific dispatch guards while the workspace retains default-branch guards. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52853870599)

## Scope and findings

The initiator receives an exchange-36 CREATE_CHILD_SA response during Child or IKE rekey. Each of AES-256-GCM and ChaCha20-Poly1305 is tested with a valid tag, tampered tag, and a typed unwind just before authenticator finalization. The probe observes the live GHASH plus tag mask or the live Poly1305 and ChaCha owners. The valid response remains functional. Tampered responses publish no action. After a caught unwind, old-SA ESP remains usable and an authentic response can be retried. [Fixture](../../tests/support/followup_rollback.rs)

| ID | Severity | Observation and impact | Correction, owner, acceptance and re-review |
|---|---|---|---|
| E1b-INBOUND-SCRATCH | Medium, resolved | `PeerState::open` moved its zeroizing ciphertext scratch out of the peer before the provider call. An unwind dropped that allocation and caused a later retry to allocate. This weakened the allocation-free lifecycle after the fault. | IKE owner. An in-place drop guard now wipes scratch on error and unwind while retaining the peer's buffer. The authenticated nonfragment result still transfers the buffer to dispatch. The local tag and retry fixture passes, and the reviewer traced the cleanup. [Open path](../../src/ike_fsm.rs) |
| E1b-INBOUND-OWNER | Evidence gap, resolved for tested paths | The prior debugger covered outbound seal owners but lacked an observation point inside inbound authentication. A spill could have survived after the tag check or an unwind. | Crypto and CI owners. Shared normal/open entry points now use optional internal observation points after ciphertext authentication and before finalization or compare. The exact native checks found no retained sampled secret bytes in retired owners, the bounded stack interval or saved registers. Independent scoped re-review passed. [Provider](../../src/crypto.rs) · [Verifier](../../ci/transitive-unwind-check.py) |
| E1b-INBOUND-ACTION-QUEUE | Medium, open outside this gate | `PeerState::deliver` can drop a separately preallocated action queue on a caught unwind, causing one allocation on same-packet retry. Semantic retry passed; the allocation-free recovery contract remains unmet. | IKE owner. Restore the action queue transactionally and test allocation-free recovery in a separate lifecycle gate. For the later fix and independent re-review, see the [queue rollback report](e1b-delivery-queue-rollback.md). |

No AEAD owner spill was confirmed in the observed inbound cases. Responder requests, other inbound exchanges and post-authentication faults remain separate coverage. The initial review's E1 provider-destruction concern was rechecked for these inbound AEAD owners; E1 remains open outside this slice.

## Verification

| Gate | Result | Evidence |
|---|---|---|
| Local build and algorithm tests | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 87 passed, one guarded stack test ignored by default. The suite includes NIST CAVP AES-GCM and RFC 8439 ChaCha20-Poly1305 known answers. |
| Matching-symbol ARM64 | PASS | Neoverse-N2, 33 manifest hashes, host ID/CRC `013286cf424d87d018024bd59969b55b/574a10a1`, provider `4ebe771611d1b64631946b274fcf1242/a4efca87`. All 12 inbound cases and the 12 previous transitive cases passed. |
| Matching-symbol x86-64 | PASS | Host ID/CRC `8d567052fa9596df4621c5475994f61f/e00d06a5`, provider `207391d8458a125827a02ec7b67f9862/1d68f564`. All 33 hashes and the exact debugger script matched. All 12 inbound cases passed. |
| Qualified AVX-512 | PASS | First host failed the CPU qualification before erasure checks. The rerun on AMD EPYC 9V74 qualified AVX-512F and OS state, consumed the same x86 package, passed the existing 16-case volatile register check and all 12 inbound cases. Execution log SHA-256 `d03c9417c6fc0bcba78b8275c75614b1ebd6b1778d58c06e3e0dea4cfb59a47f`. |
| Independent review | PASS, scoped | Read-only automated reviewer `/root/inbound_open_review` checked the local gate results and independently verified source, manifests, ELF/debug pairing, compiled tag gating and cleanup, runtime identities and native logs. No human approval is claimed. |

The runtime verifier pins libgcc, libc and loader GNU build IDs. It pins the loaded Rust standard library by full SHA-256 because that file has no GNU build ID. ARM64 identities are `aea58f1f96d6a24f091d7963d7ba9b7baf9194cf`, `bdc1d7ba27eca48615c2a0dd25de151c9cdd1ef0`, `dba7d671e84002b8ef5842c07c45192b78336a61`, and `cbb193a8f4ca8a90d41c3d40ea0d619115687e0e15d7161a110f5af8deb99c5e`. x86-64 identities are `58736497cba1173fec6ad05c75e996dacefd1def`, `8cebda42d140fc2b09639f8b13a5d5f2e617ef09`, `231ab65dd867a89dce29cb958fd5ca50abb1aa34`, and `fa8ef7bcc98aee686829a0fcbb7a99c37063269642ffb9ff49c1bc28cb596afe` in the same order.

## Standards and limits

[RFC 7296](https://www.rfc-editor.org/rfc/rfc7296) supplies the authenticated IKE rekey and rejection behavior. [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370) supplies the multiple-KE rekey context. This engineering evidence supports selected NIST SP 800-53 Rev. 5 SC-12, SC-13, SI-10, SA-11, CM-2 and SR-4 checks, by source examination and native tests. It is not a formal control assessment. The Power of Ten Rust screening checked bounded loops, retained allocations, typed errors, unsafe and conditional primitive paths, and warning-free builds. [NIST catalog](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

The debugger checks recognizable eight-byte samples from live owners, a bounded retired stack window and ABI-saved registers through the catch. The existing AVX-512 boundary check also inspects volatile vector and opmask cleanup. Shorter or transformed fragments, unobserved runtime frames, other runtime builds and provider-wide E1b are outside this result. **Release remains on hold pending provider-wide closure and the remaining assurance gates.**
