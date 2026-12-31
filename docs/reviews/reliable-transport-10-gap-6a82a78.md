# IKEv2 reliable transport draft-10 scope review

Date: 2026-12-31. Decision: **FAIL for draft-10 support; release remains HOLD under the existing release assessment.** This is a feature and evidence gap, not an observed failure of the current UDP profile.

## Scope and snapshot

Reviewed the Rust protocol source corresponding to release candidate `6a82a785be6c0929c16f9045e1e7d2bc70e21802` in isolated checkout `d040b9d623300e411723546c102591cfa87c1427`. `git diff --exit-code 6a82a78 -- Cargo.toml Cargo.lock src tests vendor` was empty. The working tree has preexisting changes and was not used for build evidence. I authored this report; an independent read-only agent checked the transport findings and the candidate/source match. No human or external peer reviewed this feature.

Standards: [draft-ietf-ipsecme-ikev2-reliable-transport-10](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-reliable-transport-10) §§3.1–3.7, 8 and [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329.html). Draft-10 is an Internet-Draft with a pending `SEPARATE_TRANSPORTS` codepoint; it is not a published RFC.

## Evidence and gates

| Gate | Result | Evidence |
| --- | --- | --- |
| RFC 9329 TCP record codec | PASS, local scope | `src/transport.rs:22-90` has IKE/ESP framing and stream parsing; `tests/tunnel.rs:349-373` tests split records. |
| TCP connection and live interoperability | BLOCKED | The host owns sockets (`README.md:39`); `Action::ConnectTcp` is emitted after UDP timeout (`src/ike_fsm.rs:1228-1239`), but `examples/ike_interop.rs:246` rejects that action. No live TCP peer evidence was found. |
| Draft-10 transport negotiation | FAIL | `send_init` does not emit `SEPARATE_TRANSPORTS` (`src/ike_fsm.rs:1470-1507`), and capability handling does not accept or act on it (`src/ike_fsm.rs:1717-1745`). The generic Notify parser can parse unknown codes, but no draft-10 semantics are implemented. |
| IKE on TCP with independent ESP UDP/direct IP | FAIL | `Peer::use_tcp` sets a transport flag (`src/ike_fsm.rs:894-895`); no negotiated separate-transport state or host routing contract for IKE and ESP was found. |
| TCP-start reachability, NAT and fallback | FAIL | No draft-10 ESP reachability check, independent NAT mapping/keepalive, or fallback to combined TCP transport was found. |
| Build gate | PASS, scoped | Isolated checkout: `cargo fmt --all -- --check`; `cargo clippy --locked --offline --all-targets -- -D warnings`; `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release -q` (all exited 0; 1 test ignored). These tests do not prove draft-10 behavior. |

## Finding RT10-1

**Severity:** medium; missing protocol capability/evidence. **Location:** `src/ike_fsm.rs`, `src/transport.rs`, host contract and transport tests. **Observed behavior:** TCP framing and a host-controlled TCP switch exist, but draft-10 negotiation and separate IKE/ESP transport behavior do not. **Impact:** the project cannot claim draft-10 interoperability or rely on TCP-start IKE with UDP ESP for standalone ML-KEM on an unknown or restricted UDP path MTU. **Requirement:** draft-10 §§3.1–3.7. **Owner:** protocol and reference-host maintainers. **Corrective action:** add a draft-versioned Notify and transport policy, TCP-start and post-INIT negotiation, independent ESP reachability and NAT state, fallback, and tests for both roles. Do not ship a fixed codepoint before assignment without an explicit experimental interoperability profile. **Acceptance:** negative/positive wire and state tests, live two-node TCP-start and UDP-to-TCP cases with ESP UDP/direct IP and fallback, and independent black-box peer evidence against the exact candidate. **Re-review:** required after implementation.

## Implementation sequence

1. Add a disabled-by-default, versioned transport policy with an explicitly configured experimental Notify number until IANA assigns a value. Keep ordinary RFC 9329 behavior intact.
2. Extend the sans-I/O FSM with transport-tagged packet input, negotiated IKE and ESP transport state, and ordered host actions to connect or accept TCP. Reject subsequent UDP IKE traffic once the SA switches to TCP.
3. Implement both draft paths: UDP/4500 discovery followed by TCP/4500, and TCP/4500 from IKE_SA_INIT. Require a responder echo before separating transports; otherwise keep both IKE and ESP on TCP.
4. In the reference host, bind TCP/4500 and UDP/4500 independently, handle the IKETCP prefix and framed records, keep ESP endpoint state separate, and maintain UDP NAT mappings without relying on TCP activity.
5. Add a bounded ESP reachability decision after TCP-start Child SA establishment. On failure, send DELETE and restart using RFC 9329 combined TCP, subject to explicit local policy. Verify direct IP and UDP/4500 preference when both paths are available.
6. Run wire, negative-state, allocation and two-node tests for both roles, standalone ML-KEM-768/1024, hybrid KEX, fragmentation, both SA rekeys, and bidirectional ESP. Obtain independent black-box interoperability once the Notify number and a separate peer are available.

## Assurance limits

Selected NIST SP 800-53 Rev. 5 engineering crosswalk: the draft-10 feature is absent, so SC-8 (transport protection) and SI-10 (Notify/transport validation) remain unassessed for it; SA-11 (developer testing) lacks live draft interoperability evidence; CM-2 (baseline) can identify this candidate. No formal control assessment or deployment boundary was provided. For the Power of Ten Rust adaptation, the existing TCP parser has bounded record lengths, but this scoped review did not assess all ten rules or a new host transport loop. Current release status remains the HOLD recorded in `docs/reviews/e4-final-release-scope-6a82a78.md`.
