# usg-ipe

Experimental Rust 2024 library for a pinned IKEv2 and tunnel-mode ESP profile. Two local peers interoperate in memory. An independent strongSwan responder verified hybrid negotiation and fragmented authentication, then completed Child and IKE SA rekeys with bidirectional explicit-IV ESP. [Interoperability evidence](docs/reviews/ike-interoperability-remediation.md)

## Run

Use Rust 1.100.0 and the checked-in lockfile.

```sh
cargo test --locked --release
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release --test tunnel fragmented_tunnel
```

The last test establishes a P-384 and ML-KEM-1024 SA with ML-DSA-87 and mandatory PPK. It sends the encrypted fragments in reverse order, tests tampering, exercises ESP in both directions and rekeys both kinds of SA. See [the test harness](tests/tunnel.rs) for event dispatch.

## Trust boundaries

```mermaid
flowchart LR
    Network --> Transport[UDP or TCP framing]
    Transport --> Wire[Borrowed IKE payloads]
    Wire --> Peer
    Timers --> Peer
    Config[Pinned identities and policy] --> Peer
    Peer --> Schedule
    Schedule --> Provider
    Peer --> Provider
    Peer --> Actions
    Actions --> Transport
    Actions --> Plane[ESP SPD and SAD]
    Plane --> Provider
    Plane -->|Expiry| Peer
    Transport -->|ESP| Plane
    Plane -->|Validated inner IP| Host
```

- The host owns sockets, peer dispatch, clocks, admission counters, key provisioning, cookie key rotation and address changes. Give each peer a distinct session. Bind packets to the correct endpoint and SPI before dispatch. Keep long-term credentials outside the network parser.
- Pass an IKE message without its transport marker to `Peer::handle`. Apply actions in order. Schedule timer tokens in milliseconds. For UDP/4500 use `Frame::udp` and `udp4500`. After `ConnectTcp`, the host establishes the connection, writes `TCP_PREFIX` once as originator and calls `use_tcp`. Use `Frame::tcp` and `Stream::feed` for records. A framing error terminates the stream.
- Call `Peer::endpoints` before starting NAT detection. SHA-1 is isolated to the RFC 7296 address and port fingerprint. The cookie uses HMAC. The host switches transports on `FloatTo4500`.
- The experimental draft-10 profile is opt-in with `Peer::separate_transports`. It uses private-use Notify 40960 because IANA has not assigned `SEPARATE_TRANSPORTS`; it is for paired project peers, not general draft interoperability. For `TcpFirst`, connect TCP/4500 and set its actual local and remote endpoints before `Start`. For `UdpDiscovery`, send INIT on UDP/4500; apply `ConnectTcp` or `AwaitTcp` after the INIT reply. Feed `Event::PacketOn` with the packet's observed transport. Once TCP is selected, later IKE packets must arrive on TCP. `preferred_esp_transport` is a candidate path. After TCP-first Child SA establishment, probe direct-IP ESP when there is no NAT, start a UDP/4500 probe after a short delay if direct ESP has not answered, and report authenticated results through `Event::EspReachability`. The first authenticated response selects the ESP path. If neither path works, send an authenticated DELETE and create a fresh combined-TCP SA on `RestartCombinedTcp`. The two-node Linux lab exercises raw protocol-50 ESP using isolated containers with `CAP_NET_RAW`, direct-to-UDP selection, and the combined-TCP restart under synthetic loss. Actual NAT behavior remains untested.
- `Plane::apply` consumes Child SA actions. Follow the acknowledgement contract below. Feed monotonically increasing seconds to the data plane and forward each `Plane::poll` expiry to the owning peer. Poll even when idle. A hard limit blocks traffic and polling drops the SA.
- `Secret` zeroizes its allocation on drop. AEAD profiles have zero-length SK_ai and SK_ar. The library forbids unsafe Rust in its own code. Primitive crates, platform entropy, compiler-generated copies and host-owned buffers remain separate trust boundaries.

## Profile and limitations

| Area | Implemented | Remaining limits |
| --- | --- | --- |
| IKE | INIT, INTERMEDIATE, AUTH, CREATE_CHILD_SA, FOLLOWUP_KE, INFORMATIONAL, one outstanding request and cached responses | The original initiator drives requests. No simultaneous rekey resolution, general proposal selection, dynamic window growth or full error-notify coverage. |
| Authentication | Pinned ID_KEY_ID and raw public keys, method 14, Identity hash, ML-DSA-65/87, SLH-DSA-SHA2-256s, mandatory or optional PPK | CERT and CERTREQ have framing only. No PKIX chain processing. |
| KE | ML-KEM-768/1024 standalone or combined with P-384 or X25519. Transform types 6 through 12 use negotiated order. | One configured suite with unique groups. Four supported groups limit the number of distinct exchanges. No automatic downgrade. |
| Transport | Authenticated SKF, bounded reassembly, UDP markers and keepalives, TCP stream records, fallback signal, and opt-in private-use separate-transport negotiation | One assembly per peer, up to 128 fragments and 65531 plaintext bytes. INIT cannot use SKF. The draft-10 Notify number is unassigned; raw-IP ESP probing is tested in the ARM64 Linux reference host, while actual NAT behavior, x86-64 host behavior, and external interoperability remain unverified. Socket operations and transport recovery belong to the host. |
| ESP | AES-256-GCM or ChaCha20-Poly1305, implicit or explicit IV, 64-bit ESN, 64-packet replay window, matched IPv4 and IPv6 ranges, ports and protocol | Tunnel mode only. No inner IPv4 fragment handling or IPv6 extension chain traversal. Policy is derived from installed selectors with default deny. Expiry counters aggregate both directions. |

## Standards and test evidence

The protocol code follows [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296), [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242), [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370), [RFC 8784](https://www.rfc-editor.org/rfc/rfc8784) and [RFC 7427](https://www.rfc-editor.org/rfc/rfc7427). The PQC wire profile uses the [ML-KEM draft 09](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09) and [PQC authentication draft 12](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-pqc-auth-12). Additional exchanges use ordinary KE payloads and Notify 16441 for linkage.

Transport and ESP references include [RFC 7383](https://www.rfc-editor.org/rfc/rfc7383), [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948), [RFC 9329](https://www.rfc-editor.org/rfc/rfc9329), [RFC 4303](https://www.rfc-editor.org/rfc/rfc4303), [RFC 8750](https://www.rfc-editor.org/rfc/rfc8750), [RFC 4106](https://www.rfc-editor.org/rfc/rfc4106) and [RFC 7634](https://www.rfc-editor.org/rfc/rfc7634).

[Known-answer tests](tests/kat.rs) consume selected public test data. All fixtures are public examples and unsuitable for live keys.

- [NIST ACVP sample data](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) from internalProjection.json includes ML-KEM key generation and encapsulation, ML-DSA key generation and pure external verification, and 975 truncated MAC examples per SHA-384 and SHA-512 HMAC. Vector files retain group and case numbers. The short name kem.json identifies ML-KEM-keyGen-FIPS203. Additional NIST internalProjection cases cover ML-KEM decapsulation including implicit rejection, deterministic ML-DSA signing and SLH-DSA-SHA2-256s. See the [remediation assessment](docs/reviews/remediation-v3.md) for case numbers.
- [NIST CAVP GCM archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip) supplies 16 AES-256 cases from gcmEncryptExtIV256.rsp with Count 0, 96-bit IVs, 128-bit tags and nonempty plaintext and associated data.
- [RFC 8439 section 2.8.2](https://www.rfc-editor.org/rfc/rfc8439#section-2.8.2) supplies the ChaCha20-Poly1305 example. The key schedule and transcript regression checks use separately calculated HMAC expectations.

## Host transaction contract

This revision changes the host API. Process actions serially per peer. Deliver each local acknowledgement synchronously, exactly once, before delivering another packet, lifetime event or timer. See the [host loop](tests/tunnel.rs) for ordering. Do not call the immediately active `Plane::install` for an FSM action.

1. Save the inbound SPI before consuming `Action::InstallChildSa`. Call `Plane::apply` to stage inbound-only traffic. Return `Event::Installed { spi, success }` with the actual result. A failed operation must leave the plane unchanged.
2. Apply `Action::ActivateChildSa(spi)` and return `Event::Activated { spi, success }`. Process the actions returned by each acknowledgement, including rollback. Apply `DeleteChildSa` idempotently. If a teardown callback unwinds and the host keeps the plane alive, retry with `Event::Control(Command::Delete)` before processing another event. The peer can repeat the interrupted delete and completes the remaining deletes before delivering `Closed`. Never synthesize retirement from an install event. If the host cannot deliver acknowledgements, terminate the peer and remove its SAs.
3. Keep the old IKE SPI route until the final protected Delete completes. Retain a short-lived route for exact retransmissions to the same peer after rotation. The cached reply contains ciphertext only.
4. Schedule `SetFragmentTimer` separately from the exchange timer and return `FragmentTimeout(token)` at the requested delay. Each peer reserves 128 fragment slots, two 65,531-byte data buffers and a 65,535-byte first-packet buffer. Responders also reserve 65,535 bytes for duplicate matching. Apply host admission limits before creating peers. These reservations exclude crypto, message and action allocations. The host controls retries after STATE_NOT_FOUND. Three consecutive misses trigger an authenticated Delete.
5. Consume `Action::Audit` as an event category. The host supplies UTC time, a non-secret correlation ID, direction and outcome, and enforces retention and access controls. Never attach payloads, keys, cookie values, identities or raw addresses to these records.

## Assurance

The [original findings](docs/reviews/secure-engineering-v3.md) and [remediation evidence](docs/reviews/remediation-v3.md) track the release hold. Regenerate the complete lock-resolution inventory including dev dependencies with the following command.

```sh
cargo metadata --offline --locked --format-version 1 | cargo run --offline --locked --quiet --release --example sbom > docs/reviews/evidence/cargo.cdx.json
```

The x86-64 Linux CI build packages `libusg_ipe.so`, a Rust shared library for hosts using the matching Rust toolchain and bundled `libstd`. The package includes separate debug symbols from the same final link. The CI job checks that a separate Rust consumer loads the packaged library and exercises both HMAC and ML-KEM parameter sets. The [production link evidence](docs/reviews/e1b-production-link.md) tracks the scope and release disposition.

## Bounded IKE and ESP lifecycle

Create peers and planes before starting IKE. `Peer::new` and `Peer::with_child_capacity` take a `Box<Config>`. Box the configuration with empty credential slots, then populate the signing key, cookie key and any PPK in that allocation before passing it to the peer. The default reserves 32 Child SA slots. Use `Peer::with_child_capacity` and `Plane::with_capacity` to set limits. Leave a spare slot at each end for the old and replacement Child SAs to overlap during rekey.

Use `Peer::handle_with` and pass each `Delivery::Install` to `Plane::stage` within the callback. `ChildInstall::keymat` now borrows the peer's zeroizing owner for the callback's duration. Return the result with a later `Event::Installed` call. Apply activation and deletion actions in order, acknowledge each activation with `Event::Activated`, and use `Plane::poll_with` for lifetime events. Reserve transport buffers and host queues before the exchange. [Lifecycle verification](docs/reviews/t1-lifecycle.md)

The owned `Peer::handle` path and pre-established `Child` values use `ChildKeymat`. Construct it with `ChildKeymat::new` from the 72-byte key material. The owned allocation wipes its bytes when an action is dropped or consumed by `Plane::apply` or `Plane::install`.

When using `Schedule::child` or `Schedule::rekey` directly, allocate `KexInputs` before deriving shared secrets. Pass each `slot` directly to the KEX provider as its output, then pass the owner to the schedule. The schedule wipes the input slots on return or synchronous unwind.

Call `Peer::set_esp_iv_policy(EspIvPolicy::PreferImplicit)` before negotiation to offer explicit IV alongside implicit IV. The default remains implicit-only. Set the `iv` field when constructing a `Child` or `ChildInstall` directly. The peer retains its negotiated mode during Child rekey.
