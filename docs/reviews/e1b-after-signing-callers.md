# Next E1b gate after signing caller review

**Release HOLD.** This prioritization uses candidate `c62809fc04d1c4443b8c12bad3a7900da1207eb0`, tree `382537dd03d94f3483f370547499ad0c5acd876a`, built with Rust 1.100.0 on native ARM64 and x86-64 Linux CI with a qualified AVX-512 execution. The isolated candidate checkout matched this revision. The development workspace is separate. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52877676079)

| Gate | Disposition |
| --- | --- |
| Signing caller erasure | Scoped PASS from independent automated reviewer `signing_reviewer`. [Signing caller report](e1b-signing-callers-candidate.md) |
| HMAC and PRF+ caller coverage | BLOCKED on candidate evidence across public provider and key schedule entry points. Prior reviews cover named owners and selected rekey fault sites. [Candidate matrix](e1b-candidate-reconciliation.md) · [Transitive rekey review](e1b-transitive-rekey-unwind.md) |
| Provider-wide E1b | BLOCKED on the remaining caller and backend coverage. |

Prioritize HMAC-SHA-384/512 and PRF+ because they derive keys across IKE setup, intermediate exchanges, PPK mixing and both rekeys. The provider owner should map `RustCrypto::prf_into` and `prf_parts_into`, plus `Schedule::initial`, `stir`, `mix_ppk`, `child` and `rekey`, to the linked HMAC normalization, digest and PRF+ scratch, SKEYSEED and output handoffs. Include both PRFs, short and long keys, and mixed old/new PRF widths for IKE rekey. [PRF+ owner review](e1b-prf-rekey-owners.md) · [Public PPK review](e1b-public-ppk.md)

Compare prior reviewed instructions and unwind tables against the matching-symbol candidate ELFs first. Where prior evidence cannot carry forward, verify temporary erasure on return, applicable rejection and caught unwind on native ARM64 and qualified AVX-512 Linux. Keep the PRF known-answer and allocation-free rekey gates, and obtain independent review of the resulting coverage. This is an evidence gap with no newly confirmed spill. It concerns the original E1 key destruction requirement and selected SC-12, SA-11 and SR-4 engineering evidence. [Initial review](secure-engineering-v3.md)

This note records repository and review record inspection. It contains no new build, execution or independent verdict.
