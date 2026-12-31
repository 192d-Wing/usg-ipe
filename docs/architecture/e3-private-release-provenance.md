---
title: Private CI release provenance
status: candidate-specific E3 pass
source_revision: 1ba44be4813547c8c86352cec056eb82df3dd2a7
workflow_revision: 31c30f37243c0839d3baa026978dcecd6398d7a1
---

# Private CI release provenance

The private GitHub repository cannot persist GitHub artifact attestations on its current plan. For the `1ba44be` CI release candidate, native ARM64 and x86-64 build jobs instead bind a manifest digest to a GitHub signed OIDC workload token. [E3 evidence and independent review](../reviews/e3-release-provenance-1ba44be.md)

```mermaid
flowchart LR
    S[Reviewed source commit 1ba44be] --> A[Native ARM64 build]
    S --> X[Native x86-64 build]
    W[Reviewed workflow commit 31c30f3] --> A
    W --> X
    A --> AM[ARM64 manifest and exact files]
    X --> XM[x86-64 manifest and exact files]
    AM --> AT[GitHub OIDC token: audience = manifest SHA-256]
    XM --> XT[GitHub OIDC token: audience = manifest SHA-256]
    AT --> V[Independent verifier with externally pinned workflow SHA]
    XT --> V
```

## Contracts

- The source checkout is exactly `1ba44be4813547c8c86352cec056eb82df3dd2a7` and the independently approved workflow commit is exactly `31c30f37243c0839d3baa026978dcecd6398d7a1`. A different workflow commit is a new candidate.
- Each package has exactly five executable or runtime files: the provider, its debug symbols, the linked reference host, its debug symbols, and one Rust standard-library shared library. `RELEASE-SHA256SUMS` binds these files plus the lockfile, manifest, compiler and build inputs.
- The verifier checks every file hash, the exact file set, GitHub's OIDC signature and repository/workflow/run claims, the manifest-digest audience, the pinned workflow commit, and the source revision. It fetches the current GitHub JWKS over TLS.
- Each native job runs formatting, locked Clippy, locked release tests and a dated `cargo deny check advisories` before packaging.

## Verification

Download both `e3-release-*` artifacts from [run 52903137611](https://github.com/1456055067/usg-ipe/actions/runs/52903137611), then use the reviewed verifier from workflow commit `31c30f3`:

```sh
python3 ci/verify-e3-provenance.py e3-release-arm64 31c30f37243c0839d3baa026978dcecd6398d7a1
python3 ci/verify-e3-provenance.py e3-release-x86-64 31c30f37243c0839d3baa026978dcecd6398d7a1
```

The independent automated reviewer repeated both checks and compared the production ELF code sections, runtime libraries and debug-link CRCs with the E1b reviewed packages. See the evidence report for exact digests.

## Limits

This is a candidate-specific GitHub OIDC digest binding, not a GitHub SLSA attestation. Neither repository branch has protection. The externally pinned reviewed workflow commit supplies an immutable input boundary for these exact files. The signing key may rotate, and CI artifacts expire after 90 days; retain the exact packages and independently authenticated signing-key evidence for archival verification. Other release gates remain scoped separately. Zensical rendering was unavailable in the local environment, so this page has not been rendered here.
