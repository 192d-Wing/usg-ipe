# usg-iped startup contract

Run `cargo run --locked --offline -p usg-iped -- check --config apps/usg-iped/config/example.toml` from the repository root. This command accepts a trusted regular UTF-8 configuration file of at most 256 KiB. It does no network or credential I/O. Use only synthetic labels in examples. Errors name static categories, never the supplied values. Schema errors are deliberately generic.

Version 1 reserves one authenticated session and one provisional session per configured peer, one connected socket per peer, one TCP slot per TCP peer and two Child slots per permitted tunnel. IDs are peer-scoped for tunnels. Each interface is one routing domain with a common MTU. Both CIDRs must be aligned and the same IP family. Pairs overlapping in both directions on one interface are ambiguous when protocol and port filters also intersect. Remote identities and pin handles are unique. The same local identity must use the same signing handle. Signing and pin namespaces must be disjoint. The trusted supervisor must bind each label to the intended key.

The packet budget in bytes is at least `(peers + half_open) × (queue_per_peer + 6) × 65536`. Four scratch buffers and separate teardown and rekey entries supplement each normal queue. The example needs 3,670,016 bytes. Excess slots are unassigned. A1 also checks a separate 1 GiB registry ceiling. Each configured peer allowance includes the queue and six packet units above, 2 MiB for peer state and overhead, and 32 KiB per Child slot for two generations per permitted tunnel. Admission tests measure allocation requests. This does not cap process RSS, parser allocations, stack or cryptographic scratch.

Omit profile for pure ML-KEM-1024, select `hybrid` for ECP-384 followed by ML-KEM-1024 or explicitly select `both` for ordered alternatives with pure first. All use ML-DSA-87, SHA-384 PRF, AES-256-GCM and explicit ESP IV. No retry selects an alternative. The initial Child uses the first tunnel. Subsequent creates target the remaining names in configuration order. Identical selector pairs (including protocol and ports) on one peer are rejected even across interfaces.

## Linux preflight

`run --config FILE` always exits unsuccessfully in A0, even after successful checks. It cannot activate an SA. Use a disposable supervised test environment. A trusted supervisor must provide the following.

1. Supply a dedicated unprivileged account without supplementary privileges, no effective, permitted, inherited or ambient capabilities, trusted procfs, no tracer and a single thread. The service checks process status, sets no-new-privileges and non-dumpability, disables cores and blocks SIGUSR1 before acquiring keys. The supervisor controls privileged debugging, crash collectors, swap and retention.
2. Starting at fd 3 supply one connected TCP or UDP socket in peer order, matching both endpoints. Then supply one Linux TUN fd per unique interface sorted by ASCII name, without PI or virtual network header, with matching MTU. Supply no unrelated descriptors. The supervisor owns route exclusions and persistent cleartext blocking, including after process exit. See the extra descriptors for outer mode below.
3. Mount a trusted immutable directory at `/run/credentials/usg-iped` with restricted parent access. Provide service-owned single-link mode 0400 regular files named by validated handles. Use raw ML-DSA-87 seeds of 32 bytes and raw peer public keys of 2592 bytes. Never put key bytes in TOML, arguments, logs or environment. This checks representation size and access. Authentication and proof of peer ownership require protocol execution.

Preflight constructs a boxed template for the first Child of each peer, reserves the A1 registry and drops it without starting exchanges. Secret storage is populated in place. Full policy stays in the validated configuration during preflight. The supervisor contract is provisional pending native ARM64 and AVX-512 testing.

## Supervised acceptance on Linux

Provide trusted procfs and read-only sysfs views of the service's namespaces. Supply all descriptors from that same network namespace. Freeze the bindings and link configuration during preflight. Linux [TUNGETIFF](https://github.com/torvalds/linux/blob/master/drivers/net/tun.c) adds IFF_NOFILTER, which shares the [IFF_NO_PI bit](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_tun.h). The application also reads /sys/class/net/NAME/tun_flags for actual framing and refuses unavailable flags. It checks descriptor name, type, attachment, MTU and raw layer-3 framing. These checks depend on the supervisor's namespace contract.

Build with `cargo build --locked --offline --profile production -p usg-iped --bin usg-iped --example supervised` on the target or cross-compile with the appropriate target and linker. Use a disposable Linux test VM. In a new private directory owned by the test account place the two executables and config/example.toml under their base names. Run the following from there as the non-root test account. Only the namespace setup needs administrator privileges. The program and its child run as the test account. The fixture uses synthetic bytes of the expected widths, never deployed keys. The last case temporarily hides procfs inside the private mount namespace. The namespace disappears when the command exits.

```sh
sudo -n unshare --mount --net --fork --propagation private sh -eu -c '
mount -t tmpfs -o mode=755,size=1m,nosuid,nodev,noexec tmpfs /run
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
ip link set lo up
for dev in tun0 tun1 tunpi; do
  if test "$dev" = tunpi; then
    ip tuntap add dev "$dev" mode tun pi user "$1"
  else
    ip tuntap add dev "$dev" mode tun user "$1"
  fi
  ip link set "$dev" mtu 1400 up
done
ip route add blackhole 10.0.0.0/8
ip -6 route add blackhole 2001:db8::/32
dir=/run/credentials/usg-iped
install -d -m 0700 -o "$1" "$dir"
for name in hub-signing branch1-pin branch2-pin denied; do
  size=2592
  if test "$name" = hub-signing; then size=32; fi
  head -c "$size" /dev/urandom > "$dir/$name"
  chmod 0400 "$dir/$name"
  if test "$name" != denied; then chown "$1" "$dir/$name"; fi
done
mount -o remount,ro,nosuid,nodev,noexec /run
setpriv --reuid="$1" --regid="$2" --clear-groups timeout 20 ./supervised
ip route show type blackhole
ip -6 route show type blackhole
mount -t tmpfs -o ro,size=1m,nosuid,nodev,noexec tmpfs /proc
rc=0
msg=$(setpriv --reuid="$1" --regid="$2" --clear-groups ./usg-iped run --config example.toml 2>&1) || rc=$?
test "$rc" = 1
test "$msg" = "required process controls unavailable"
echo "PASS unavailable process controls"
' sh "$(id -u)" "$(id -g)"
```

The [Rust supervisor](examples/supervised.rs) requires exact diagnostics and silent TCP sockets during preflight. It separately checks the outer mode prefix and framed INIT. The preflight success marker is followed by the expected refusal to start a session loop. The outer fixture separately checks occupied-slot rejection, retirement and a fresh initiator SPI on same-tuple replacement. No TUN traffic, authenticated session, live firewall or routing claim follows from this test. The isolated namespace has only loopback and lab interfaces, with discard routes covering all sample selectors.


## A1 in-memory driver

[Registry](src/session.rs) admits one slot per configured binding from the ordered credential templates. Each slot starts provisional and can become established in place. No dynamic listeners or concurrent second admission for the same binding. Additional half-open reservations remain unused until A2. The full configured tunnel table is borrowed immutably. Admission compiles the remaining selector pairs, binds lifetime limits by tunnel index and enables ordered offers for `both`.

The owner supplies monotonically increasing milliseconds and calls step repeatedly, even during backpressure. One turn runs one input and at most two synchronous acknowledgements. Deferred work is stored inside the owning slot and destroyed on removal. Handles are local to one registry. Endpoint and SPI checks precede library processing. The library authenticates and handles duplicate requests, including protected Delete through one previous IKE route. One session has a fixed ingress pool, independent normal, rekey and delete command cells, two timer cells and a bounded expiry queue. A flight occupies at most 128 packet boundaries and 128 KiB. The in-memory sink holds outbound wire bytes until consumed. A flight undrained for 30 seconds causes that slot to be dropped on its next turn. Continue scheduling siblings after a slot failure. Audit delivery keeps the last 32 library events and counts overwrites.

Run `cargo test --locked --offline --release -p usg-iped --bin usg-iped session::`. The harness uses generated credentials, real library peers and ESP planes, synthetic endpoints and loopback sockets. Never use this preflight executable as a traffic service.

## Supervised Linux outer mode

`outer --config FILE` starts protocol traffic in a controlled lab. It inherits the preflight requirements above. The service authenticates and installs Children, checks inbound ESP and wipes the resulting packets. Use the separate serve mode below for TUN forwarding. Keep cleartext blocked.

Each peer has an optional `udp_budget` in UDP payload bytes (576–65507, default 2048). Before provisioning descriptors, change UDP to combined TCP with both ports 4500 below the conservative INIT threshold of 1920 for pure or both, 576 for hybrid. Also switch when any inner MTU plus 37 bytes for ESP exceeds the budget. Set the budget to the minimum path MTU less the actual outer IP and UDP headers. The service reserves four bytes for the UDP/4500 IKE marker on encrypted flights. Allow TCP slots for these peers. The listener uses UDP/500 or TCP/4500. Binding, transport and suite policy stay fixed across retries. UDP loss consumes the retry budget without switching transports. Private separate transport is unavailable. Use explicitly configured hybrid on both ends for hybrid-only operation.

After the primary sockets and sorted TUNs provide the following in consecutive descriptors.

1. For each remaining UDP peer in order, provide a connected UDP socket with both ports 4500, then a connected IP raw ESP socket (protocol 50). Both use the configured IP endpoints. Provision distinct paths upstream. Port translation to arbitrary remote ports and address changes are unsupported.
2. Provide one connected AF_UNIX SOCK_SEQPACKET socket even for UDP-only configurations. Keep its supervisor end open. Send one control byte and one SCM_RIGHTS connected TCP descriptor. Bits 0–6 select the zero-based peer index. With bit 7 clear, the request replaces a retired or disconnected TCP slot with fresh IKE and Child state on the original configured tuple. With bit 7 set, the request supplies a candidate for a TCP responder's existing authenticated SAs. The accepted socket must use the configured local endpoint. The peer source address and port may change. The candidate must start with a fresh IKETCP prefix and prove the SA with a fresh authenticated IKE request, including a fully reassembled encrypted fragment set or a valid non-replayed ESP packet. An unproven candidate expires after ten seconds. The daemon retains one displaced TCP stream and can select it again after receiving fresh authenticated traffic on it. A partially written record finishes before the send path changes. An unauthenticated or malformed candidate cannot replace the binding. The supervisor owns accept, retry timing and mapping the accepted connection to a candidate peer slot. Channel failure or malformed broker framing ends the service.

For isolated UDP and direct ESP tests, copy the Linux release unit-test executable for the binary as `app-tests` and [namespace.sh](tests/namespace.sh) to an otherwise empty private directory in a disposable Linux guest. Run `sh namespace.sh` there as a non-root user with sudo, iproute2, nft, util-linux and coreutils. The fixture grants the test processes only raw socket and low port capabilities within the lab. This is separate from the capability-free production startup fixture above.

## Supervised Linux forwarding

Use `serve --config FILE` only in an isolated, supervised deployment lab. It uses the same ordered descriptor set as outer mode. Keep `run` for fail-closed preflight. Establish persistent route exclusions and cleartext blocking before launch. Configure one layer-3 TUN per interface and attach only to the assigned namespace. Ensure the daemon receives no extra descriptors or capabilities. Do not share its socket or TUN open file descriptions with a competing reader. The daemon sets them nonblocking.

Each tunnel accepts optional numeric `protocol` (0 or omitted means any), `local_port` and `remote_port`. The ports are single exact values for TCP (6), UDP (17) or SCTP (132). Omit a port to allow the whole range. Mirror both addresses and ports at the remote peer. The same policy is used for negotiation, routing and ESP checks. Policy selection is unique within an interface. Raw IPv4 fragments and unsupported IPv6 extension chains are outside this profile. No inner packet is buffered for later admission. A blocked transport or TUN can lose a packet. Budgets cover application buffers, not socket queues or host RSS.

The supervisor reads ASCII events on its end of the sequence-packet broker. Each record has Unix UTC seconds, an opaque process-local correlation number (zero for service events), category, direction, outcome, per-link audit overwrites on audit events and cumulative failed exports. Delivery is best effort. Drain the socket, restrict access and retention, and discard records after the approved interval. No logs are written to disk by the daemon. A child activation event indicates one installed Child. It does not certify all configured tunnels are up.

Send SIGTERM or SIGINT to stop. At the next scheduler turn the service disables TUN reads and writes, refuses new admissions and queues IKE Delete on authenticated sessions. A busy exchange can finish within the drain interval. The only request the original responder can originate is the terminal Delete. An unauthenticated slot is discarded. After at most two seconds of scheduled drain plus any in-progress turn, remaining state is destroyed and the process exits. A forced kill bypasses userspace cleanup. Keep the independent host blocking rules in force through failure and restart. Restart with new sockets and fresh SAs for configuration changes. For an authenticated TCP responder, stream loss detaches the socket and retains the session under the normal protocol and Child SA lifetimes. There is no additional disconnect timeout or independent hard IKE lifetime for this responder profile. An expired Child is erased even while the IKE SA is detached. The broker can supply a continuation candidate while the IKE SA exists. A detached binding drops outbound inner traffic until the new socket proves ownership. The next valid protected inbound packet resumes traffic with the existing SAs and replay window.

### Forwarding fixture

Copy the Linux production `usg-iped`, `supervised` example and [service.sh](tests/service.sh) to a private directory in a disposable guest. Run `sh service.sh` there as a non-root test user with the namespace prerequisites above plus ping and /bin/kill. Use only this isolated lab. The fixture creates a private mount, PID and network hierarchy with ephemeral test credentials on tmpfs. It exercises two IP families, kills the lab initiator, checks refusal and firewall counters, hands a fresh connection to the surviving responder, then repeats service startup, rekey and shutdown. An unsuccessful child exit during the deliberate crash is expected. The three-node phases use four tunnels, both local roles, a pure run and a mixed hybrid run. They check sibling continuity across replacement and peer shutdown. Separate Rust tests use TCP loopback and datagram pairs as TUN substitutes to control exact rekey and packet ordering.

## Tunnel policy and installation

Each TUN is a PROTECT domain. Discard unmatched, ambiguous, expired or unsupported traffic. There is no BYPASS rule on TUN. Keep supervisor control, IKE and encapsulated outer routes outside the protected domain. Administrators must explicitly allow any other bypass on separate host routes and interfaces. Block cleartext escape for protected prefixes in both directions even when the service or TUN disappears. The supported inner profile excludes IPv4 options and fragments, IPv6 extension chains and nested AH or ESP.

Resolve the unique interface and tunnel before calling Plane::select_outbound with the authenticated session's inbound SPI ownership map. Restrict protect_into_matching to that local SPI. During overlap the most recently staged SA among those already active wins until it is retired. An expired winner still present blocks sending. Both live inbound generations independently enforce replay and negotiated selectors. The generic protect_into helper ranks by specificity and installation order for a single policy domain and cannot distinguish named tunnels.

See the [staging runbook](packaging/RUNBOOK.md) for target checks and rollback.

An initiator may set `ike_rekey_secs` to a value from 2 to 86,400 seconds. Omission disables locally scheduled IKE rekey. The daemon schedules it only once the peer is ready, behind queued commands and incoming packets. Responders accept negotiated rekeys without the setting. The service disables the timer when draining.
