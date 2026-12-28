# Review workflow

Use `$secure-engineering-v3` for requested security reviews and release-readiness assessments of this project. If v2 is active, use one review approval gate. An explicit audit request authorizes the review. Separate implementation and approval. Report unavailable independent checks as blocked.

Keep the protocol implementation and tests in Rust. Derive protocol logic from applicable IETF standards, ipsecme drafts and NIST standards. Use primitive crates only for their cryptographic operations and supporting types. Never consult other IKE or ESP implementations for protocol logic. SHA-1 is limited to RFC 7296 NAT detection. The approved AEAD test sources are NIST CAVP for AES-256-GCM and RFC 8439 for ChaCha20-Poly1305.

Run formatting, locked Clippy with warnings denied and locked release tests. Preserve the original phase order for changes spanning layers. Recheck affected findings in [the initial review](docs/reviews/secure-engineering-v3.md) against the new snapshot. Keep release on hold while required evidence or independent sign-off is missing.
