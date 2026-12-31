# E1b ChaCha20-Poly1305 packet caller review

**Release HOLD.** Baseline `6faa1afd73e53231ebc944ccccb3657044e7b610`. Candidate `3b5d8f9a9178537d2bc06a7138b2cdc8eb4e2745`, tree `0dab0a1c0ebce100fcba4282313b8a7557017c7e`, adds the existing `esp-scratch` fixture to the native assurance jobs. Codex authored the workflow change. The scope is the built-in provider and linked IKE and ESP reference callers on native ARM64 and qualified AVX-512 Linux. The production profile uses Rust 1.100.0 and `RUSTFLAGS=-Dwarnings`.

## Packet and secret ownership

The IKE `PacketKeys` and ESP traffic owners lend the key to the provider. `RustCrypto::seal_with_checkpoint` and `open_with_checkpoint` use the borrowed packet key and clear volatile registers on exit. The packet path constructs the original ChaCha core and derives the Poly1305 key in guarded storage. Open authenticates before packet XOR. `PacketStream::apply_packet` writes each full block and tail into the packet buffer in place, using a single guarded 64-byte keystream block. The fixture checks ESP caller-owned and allocated buffers, both IV modes, provider error and unwind, sequence consumption, replay behavior and zero packet allocations.

The baseline ARM64 linked single-block writer uses NEON at `0x92664`. The x86-64 entry at `0xe2760` checks AVX2 and chooses `0xe2560` or the SSE2 body at `0xe2772`. AVX-512 qualification is separate from stream backend selection. The full-block and tail calls use the same single-block writer. `apply_packet` wipes its original 64-byte scratch on return. Earlier packet and Poly1305 reviews provide scoped evidence for the named leaf changes. [Packet review](e1b-chacha-packet-erasure.md) · [Poly1305 arithmetic](e1b-poly1305-arithmetic.md) · [ESP fixture review](e1b-esp-plaintext-unwind.md)

## Baseline instruction review

Independent read-only automated reviewer `prf_review` traced both packet branches to the original wiping scratch. ARM64 full and tail calls at `0x928f8` and `0x92944` use the 64-byte stack owner erased at `0x92a3c` onward. x86-64 calls at `0xe2acd` and `0xe2b59` use the same stack owner, erased from `0xe2c92`. Both builds select scalar Poly1305 for this packet path. Open wipes the expected tag before the accept/XOR branch. Open checkpoint unwind drops the MAC and then the ChaCha core and reaches the provider register cleanup. The provider scrub also covers ordinary seal and open exits. On AVX-512 it clears high ZMM state and mask registers.

The tag comparator temporarily stores each byte-equality predicate in `subtle::black_box::<u8>` at ARM64 `0x919b0` and x86-64 `0xe1560`. Its final comparison uses the same stack slot and replaces the intermediate with the accept/reject result before ordinary return. The leaf has no synchronous Rust unwind edge. No surviving keyed residue was confirmed at this slot for the scoped return, rejection or synchronous unwind requirement.

At the IKE boundary, `PacketKeys::crypt` lends the key and wipes the original 12-byte nonce on normal return and unwind. The ARM64 call is `0x4b48c`, with cleanup at `0x4b4c8` and `0x4b4ec`–`0x4b524`. The x86-64 call is `0x7afdd`, with cleanup at `0x7b026` and `0x7b080`. The linked ESP host imports `Sa::crypt`, which also lends its SAD key and wipes the original nonce. The ARM64 call at `0x7357c` reaches normal cleanup at `0x73580`–`0x735ac` and unwind cleanup at `0x735bc`–`0x735e8`. The x86-64 call at `0xc69fc` reaches cleanup at `0xc69ff`–`0xc6a36` or `0xc6a40`–`0xc6a77`.

## Evidence gates

| Gate | Result |
| --- | --- |
| Local Rust checks | PASS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. RFC 8439 and allocation tests passed. The guarded stack test was ignored as configured. |
| Native linked execution | PASS on ARM64 job `163749917934`, x86-64 job `163749918309` and qualified Intel Xeon Platinum 8573C AVX-512 job `163752643018`. Full-block, tail and bad-tag checks, ESP error and caught-unwind checks, and the existing IKE rekey fault suite passed. [CI run 52893181085](https://github.com/1456055067/usg-ipe/actions/runs/52893181085) |
| Independent review | Scoped PASS from `prf_review` for the production provider, IKE nonce and provider bridge, and packaged ESP caller on normal return, tag rejection and applicable synchronous Rust unwind. The reviewer matched all file-backed allocated section addresses and bytes to `6faa1af` aside from the GNU build-ID note in the provider and reference host. No surviving keyed spill was confirmed. |
| Provider-wide E1b | BLOCKED on remaining reachable callers and backend evidence. |

The relevant requirements are RFC 8439 AEAD and tag verification, the original E1 requirement for secret destruction, and selected engineering evidence for SC-12, SC-13, SA-11 and SR-4. Power of Ten screening covers bounded packet work, original guarded owners, checked error paths, allocation probes and warnings-denied builds. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) · [Initial review](secure-engineering-v3.md)

Final provider build ID and debug-link CRC pairs are `2495a0f4232ddfcbca700555bb520b2c` / `75ed9481` on ARM64 and `825efbbb7336c3bc991b849b6ffc2a68` / `6fdb4b0f` on x86-64. The host pairs are `ccdcaa78e84fa9a3a5a2e2bfa73157c3` / `3d122f40` and `6a3e170cea7e05a6ef665b300b245fa2` / `f23089b4`. Push-only attestation was skipped by manual dispatch.

Native AVX-512 execution selected the AVX2 stream writer. The SSE2 fallback was checked in disassembly. The ESP fixture injects faults at the provider boundary. IKE coverage combines the linked nonce and provider cleanup trace with the existing rekey fault suite. The verdict excludes statistical timing, asynchronous observation, generic dependency APIs outside the production provider call path and distinct downstream host builds and providers.
