# E1b fragmented IKE_FOLLOWUP_KE inbound authentication

**Scoped PASS on 2026-12-31 UTC. Release HOLD.** Codex authored the isolated CI snapshot 4965f661c96b3f98141f93a3ea395b8d15f56089, tree be6ae9cfe3e346a3a10c45761908c833935b703e. The workspace fixture and verifier match that snapshot. The CI branch changes workflow dispatch guards only. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52869252497)

The previous E1b inbound review left fragmented IKE_FOLLOWUP_KE outside scope. This is a missing-evidence finding assigned to the IKE and CI owners. Acceptance requires first and final SKF authentication on both roles and rekeys with both AEADs, native matched-symbol erasure evidence, and independent review.

The new fixture adds 96 cases. It generates fragmented first-round ML-KEM-1024 and final-round ML-KEM-768 follow-up requests and replies. For each cipher, Child/IKE rekey, direction, round, first/final fragment and valid/bad/unwind outcome, it verifies packet kind and exchange, no early Send, no action from a failed tag or caught provider unwind, authentic retry, and bidirectional old-SA ESP. The final Child install or IKE successor action is observed at the callback boundary. The release test allocator counter covers normal accepted packet processing and retries in the reference host, while native debugger allocation probes cover earlier response cases.

The linked native verifier samples live GHASH and tag-mask owners or Poly1305 and ChaCha owners before finalization, then checks retired owner memory, a bounded stack interval and ABI-saved registers through catch_unwind. It uses recognizable eight-byte samples. This is scoped erasure evidence. Shorter and transformed fragments, asynchronous interruption and provider-wide coverage require separate evidence.

Local gates passed with Rust 1.100.0 and locked dependencies: cargo fmt --all --check, cargo clippy --locked --offline --all-targets -- -D warnings, and RUSTFLAGS=-Dwarnings cargo test --locked --offline --release. The suite passed 88 tests and ignored one opt-in stack check. Existing AES-GCM CAVP and RFC 8439 ChaCha tests provide the approved AEAD KAT scope.

| Gate | Status |
|---|---|
| Local formatting, static analysis and release suite | PASS |
| Native ARM64 and AVX-512 matching-symbol execution | PASS. Both native packages and the qualified Intel Xeon 6975P-C AVX-512 run passed 12 earlier faults and 216 inbound opens. |
| Independent read-only E1b review | PASS within scope. Automated reviewer frag_follow_review independently checked source, 33 hashes per package, verifier bytes, both ELF/debug pairs, Rust 1.100.0, four runtime pins and native logs. No human approval is claimed. |
| Provider-wide E1b and release | HOLD |

RFC 7296 defines the authenticated exchange, RFC 7383 the encrypted fragment format, and RFC 9370 the follow-up key exchange. The scoped engineering crosswalk covers NIST SP 800-53 Rev. 5 SC-12, SC-13, SI-10, SA-11 and SR-4. Power of Ten screening checks bounded fragment work, explicit secret ownership, checked packet lengths, and warning-free builds. Formal control assessment is outside this audit.


The first AVX-512 host was an AMD EPYC 7763 without the required CPU support and stopped before verifier execution. Attempt 2 used an Intel Xeon 6975P-C with AVX-512F and OS vector state enabled, reused the same x86-64 package, and passed the 16 earlier volatile-register fault boundaries. Its execution log SHA-256 is 52e1dfac4d8cf0b9e6e19a2a70bd25581f90ebd86e5f2da27bf77cb3d8c08aaa. The manual dispatch skipped the push-only attestation.

No retained sampled AEAD owner bytes were observed in the requested first/final fragment cases. This closes the identified inbound follow-up evidence gap within the stated sample and runtime limits. Provider-wide E1b still needs a reconciled reachable-path inventory on one release candidate.
