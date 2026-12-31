# Provider-wide E1b after Poly1305

**Release decision remains HOLD.** The next priority under E1b-TRANSITIVE-COVERAGE is caller-side erasure in the HMAC-SHA-384/512 key-derivation path, starting with IKEv2 PRF+ expansion and its handoff to IKE and Child SA key storage.

## Scope and evidence

This is a read-only reconciliation of the existing reviews and production source at `98f4b08077db59f6860edf2039cbe9dce4b225c4`. The isolated CI checkout was clean. `git log`, `git status --short`, `rg` and `sed` identified the snapshot, prior dispositions and caller paths. No new build, machine-code review or independent approval was performed for this prioritization.

| Gate | Status | Evidence |
|---|---|---|
| Provider Poly1305 arithmetic and finalization | PASS within reviewed scope | Independent evidence covers the scalar packet path, including normal and applicable unwind cleanup on native ARM64 and AVX-512 x86-64 Linux. [Poly1305 review](e1b-poly1305-arithmetic.md) |
| HMAC-SHA-384/512 key-derivation callers | BLOCKED on evidence | Earlier independent reviews cover the keyed context, long-key normalization, compression, byte transfers and typed unwind inside the HMAC scope. The provider inventory still requires separate evidence for caller-side compiler copies and registers. No new spill is asserted. [HMAC context](e1b-hmac-context.md) · [Long-key normalization](e1b-hmac-normalization.md) · [Provider inventory](e1b-provider-erasure-followup.md#provider-inventory) |
| Provider-wide E1b | BLOCKED | Record artifact-matched evidence for each reachable production path, including remaining signing scopes and enabled fallback variants. Track asynchronous interruption separately. [Provider follow-up](e1b-provider-erasure-followup.md#open-findings) |

## Next review and acceptance

Start at [`RustCrypto::prf_parts_into`](../../src/crypto.rs#L306) and trace the digest into [`Schedule::expand`](../../src/schedule.rs#L36), which alternates two secret output slots and copies each PRF+ block into the schedule buffer. Follow SKEYSEED, intermediate PRF+ blocks, and final key material through construction and handoff of the next IKE and Child SA keys. Include initial and intermediate negotiation and both rekeys. Record live owners, memory copies, stack spills and volatile registers on normal return, error and applicable synchronous Rust unwind. Include both PRF widths and short- and long-key paths where reachable.

The provider and CI owners should obtain an independent disposition on the exact native ARM64 and AVX-512 x86-64 production ELFs with matching symbols. Retain existing HMAC known answers and handshake and rekey checks as functional evidence. Attach each caller and backend disposition to the provider inventory. This supports SC-12, SA-11 and SR-4. [RFC 7296 §2.13](https://www.rfc-editor.org/rfc/rfc7296#section-2.13) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
