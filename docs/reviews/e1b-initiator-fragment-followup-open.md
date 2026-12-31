# E1b fragmented initiator replies and inbound IKE_FOLLOWUP_KE

**Scoped PASS on 2026-12-31 UTC. Release HOLD.** Evidence snapshot b04a2eab1d5a3718b596ee84093a0bcce19c11e1, tree c4c53b566ad9fcdac55e95fe130953e242193007, built by CI with Rust 1.100.0. Codex authored the fixture and verifier changes in an isolated checkout based on the prior responder audit. The two files match the workspace. Only the CI branch changes the dispatch guards. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52866536336)

E1b-TRANSITIVE-COVERAGE lacked this inbound matrix. It is an evidence gap. Its acceptance is a valid, bad-tag and caught-unwind check at each named path, matching-symbol verification on both architectures, and separate review. Provider and CI owners retain the evidence.

The fixture adds 72 cases across AES-256-GCM and ChaCha20-Poly1305, Child and IKE SA rekeys, and six inbound paths. It targets the first and final SKF of initiator CREATE_CHILD_SA responses, then both directions of the first and final unfragmented IKE_FOLLOWUP_KE rounds. The fixture uses X25519 in the first follow-up and ML-KEM-768 in the final round. Bad tags and caught unwinds emit no actions and retain bidirectional old-SA ESP. The valid packet then advances the exchange, with a Child install delivery or IKE retirement as applicable. The fragmented cases suppress sends before full reassembly. Static release tests use the allocation counter for authentic retry. That counter alone does not account for all allocations inside the linked provider.

The linked verifier samples live authenticator state immediately before finalization and checks retired owners, a bounded stack interval and ABI-saved registers through the pinned unwinder. It checks recognizable eight-byte samples. Shorter and transformed copies, other backend and runtime builds, fragmented follow-up exchanges, and provider-wide closure remain outside this scope. The final Child install delivery is observed at the callback boundary.

| Gate | Result |
|---|---|
| Local formatting, Clippy, release suite | PASS. cargo fmt --all --check, cargo clippy --locked --offline --all-targets -- -D warnings, and RUSTFLAGS=-Dwarnings cargo test --locked --offline --release. 88 passed, one optional guarded stack test ignored. AES-GCM CAVP and RFC 8439 ChaCha20-Poly1305 known answers are part of that suite. |
| Native matched ELF and symbols | PASS. ARM64, x86-64 and qualified AMD EPYC 9V74 AVX-512 with OS vector state. All 120 inbound opens and 12 prior faults passed on the pinned runtime. |
| Independent automated E1b review | PASS within scope. Read-only reviewer follow_open_review independently ran the local gates and verified source, all 33 package hashes per architecture, ELF/debug pairs, verifier identity and the four runtime pins. |
| Provider-wide closure | HOLD pending remaining coverage. |

RFC 7296 defines the authenticated exchange, RFC 7383 the SKF boundary, and RFC 9370 the follow-up exchange. The checks re-evaluate scoped E1 provider destruction and support NIST SP 800-53 Rev. 5 SC-12, SC-13, SI-10, SA-11 and SR-4. Power of Ten screening covers bounded fragment counts, narrow secret ownership, and warnings denied. Rust unwind guards and the larger test driver are scoped adaptations. This evidence is for engineering assurance.


| Artifact | Host build ID and CRC | Provider build ID and CRC |
|---|---|---|
| ARM64 | 8e9520ce474fec92f6f2002fbe0b505a / e872ca11 | 83f2152c30cf8ec60be5d7c22c87e71f / 5d20073b |
| x86-64 and AVX-512 | 938e82e4d023ed41418013313fbf37ca / 9d623947 | 8376365c011fccca56140a52d51806a5 / b61e1acc |

AVX-512 reused the verified x86-64 package and also passed the existing 16 fault checks. The AVX-512 execution log SHA-256 is 48128e4511b284d3dce99cce4e07a3e3856521f7cddaf1df81e965225765d339. The manual dispatch skipped the push-only attestation.

Independent review of the first draft identified missing final-round cases and an assertion gap for first-fragment response timing. The final revision covers both and independently passed on the linked artifacts. No retained sample or additional spill was confirmed in the tested paths.
