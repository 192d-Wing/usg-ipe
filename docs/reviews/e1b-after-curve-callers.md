# Next E1b gate after curve caller review

**Release HOLD.** This evidence check uses `1dc86d78e313979afebc394bf4b4f709d9198a7c`, tree `c683250fe94bc12dc1072dbc661d88c3a1bf9b53`, and the Rust 1.100.0 native ARM64 and qualified AVX-512 Linux CI reference profile. It reviews existing evidence and does not record a new execution or independent verdict. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52896825286)

| Gate | Disposition |
| --- | --- |
| P-384 and X25519 caller erasure | Scoped PASS from independent automated reviewer `prf_review`. [Curve caller audit](e1b-curve-callers-candidate.md) |
| IKE to ESP Child SA ownership and teardown | BLOCKED on consolidating the owned and borrowed API paths against the current linked reference-host and provider artifacts. Earlier owner, rollback and teardown approvals apply to the paths and builds they observed. [Candidate matrix](e1b-candidate-reconciliation.md) |
| Provider-wide E1b | BLOCKED pending caller and host/runtime evidence reconciliation on the release candidate. |

Prioritize the Child SA KEYMAT handoff and lifecycle. Follow borrowed `Peer::handle_with` → `Plane::stage` and owned `Peer::handle` → `Plane::apply` or `Plane::install` into the actual SAD slots. Match the prior owner and exception-path evidence to the current builds first. Then run focused witnesses for any uncovered stage rejection, activation rollback, callback unwind, rekey and teardown. Verify original slot erasure, continued old-SA use where rollback retains it, and rejection of retired ESP. Check the allocation-free borrowed path and obtain an independent review of both matching-symbol host/provider pairs. [Borrowed handoff](e1b-host-keymat-handoff.md) · [Owned handoff](e1b-owned-child-keymat.md) · [Teardown](e1b-child-delete-unwind.md)

This is missing candidate coverage under the original E1 key destruction requirement and selected SC-12, SA-11 and SR-4 engineering controls. No new spill was confirmed. The linked runtime and host process policy remain separate rows to reconcile for this same CI reference environment. [Initial review](secure-engineering-v3.md) · [Linked runtime review](e1b-ci-linked-runtime.md)
