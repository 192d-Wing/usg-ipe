#!/usr/bin/env bash
# Disposable GitHub Linux runner only. The peer runs with its own network namespace.
set -euo pipefail
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$#" = 4 || test "$#" = 5
daemon=$(realpath "$1")
provision=$(realpath "$2")
fixture=$(realpath "$3")
profile=$4
transport=udp
if [[ "$#" == 5 ]]; then
    adapter=$(realpath "$5")
    transport=tcp
fi
case "$profile" in
    pure) ke=mlkem1024 ;;
    hybrid) ke=ecp384-ke1_mlkem1024 ;;
    *) exit 2 ;;
esac
root_lab=$(mktemp -d /dev/shm/ipe-interop.XXXXXXXX)
lab=$root_lab/work
sudo chown root:root "$root_lab"
sudo chmod 755 "$root_lab"
sudo install -d -o "$(id -u)" -g "$(id -g)" -m 755 "$lab"
sudo install -d -o root -g root -m 755 "$root_lab/control"
ns=ipe-responder-$$
peer=ipe-initiator-$$
supervisor=
bridge=
cleanup() {
    if [[ -n "$supervisor" ]]; then
        if [[ -s "$root_lab/control/pid" ]]; then sudo kill -TERM "$(cat "$root_lab/control/pid")" 2>/dev/null || true; fi
        wait "$supervisor" || true
    fi
    if [[ -n "$bridge" ]]; then wait "$bridge" || true; fi
    docker rm -f "$peer" >/dev/null 2>&1 || true
    sudo ip netns del "$ns" 2>/dev/null || true
    sudo rm -rf "$root_lab"
}
trap cleanup EXIT
image=alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83
docker pull "$image" >/dev/null
image=$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")
printf 'Peer base %s\n' "$image"
docker run -d --name "$peer" --cap-add NET_ADMIN "$image" sleep 300 >/dev/null
docker exec "$peer" apk add --no-progress strongswan=6.2.0-r1 openssl iproute2 iputils >/dev/null
docker exec "$peer" apk info -v strongswan openssl
docker network disconnect bridge "$peer"
sudo ip netns add "$ns"
sudo ip link add ipe-r type veth peer name ipe-i
sudo ip link set ipe-r netns "$ns"
peer_pid=$(docker inspect --format '{{.State.Pid}}' "$peer")
sudo ip link set ipe-i netns "$peer_pid"
sudo ip -n "$ns" link set lo up
sudo ip -n "$ns" addr add 192.0.2.1/24 dev ipe-r
if [[ "$transport" == tcp ]]; then sudo ip -n "$ns" addr add 192.0.2.3/32 dev ipe-r; fi
sudo ip -n "$ns" link set ipe-r mtu 3000 up
docker exec "$peer" ip addr add 192.0.2.2/24 dev ipe-i
docker exec "$peer" ip link set ipe-i mtu 3000 up
docker exec "$peer" ip addr add 10.80.0.2/32 dev lo
docker exec "$peer" ip route add 10.80.0.1/32 dev ipe-i src 10.80.0.2
sudo ip netns exec "$ns" ip tuntap add dev tun0 mode tun
sudo ip -n "$ns" addr add 10.80.0.1/32 dev tun0
sudo ip -n "$ns" link set tun0 mtu 1400 up
sudo ip -n "$ns" route add 10.80.0.2/32 dev tun0 src 10.80.0.1
sudo ip -n "$ns" route add blackhole 10.80.0.0/24
sudo ip netns exec "$ns" nft add table inet ipe
sudo ip netns exec "$ns" nft 'add chain inet ipe input { type filter hook input priority filter; policy accept; }'
sudo ip netns exec "$ns" nft 'add rule inet ipe input iifname "ipe-r" ip daddr 10.80.0.0/24 counter drop'
sudo ip netns exec "$ns" nft 'add counter inet ipe udp_esp_in'
sudo ip netns exec "$ns" nft 'add rule inet ipe input iifname "ipe-r" udp dport 4500 @th,64,32 != 0 counter name udp_esp_in'
sudo ip netns exec "$ns" nft 'add chain inet ipe output { type filter hook output priority filter; policy accept; }'
sudo ip netns exec "$ns" nft 'add counter inet ipe udp_esp_out'
sudo ip netns exec "$ns" nft 'add rule inet ipe output oifname "ipe-r" udp dport 4500 @th,64,32 != 0 counter name udp_esp_out'
sudo nsenter -t "$peer_pid" -n nft add table inet ipe
sudo nsenter -t "$peer_pid" -n nft 'add chain inet ipe input { type filter hook input priority filter; policy accept; }'
sudo nsenter -t "$peer_pid" -n nft 'add rule inet ipe input ip daddr 10.80.0.2 ipsec in reqid 23 accept'
sudo nsenter -t "$peer_pid" -n nft 'add rule inet ipe input iifname "ipe-i" ip daddr 10.80.0.0/24 counter drop'
docker exec "$peer" sh -euc '
    umask 077
    mkdir -p /etc/swanctl/private /etc/swanctl/pubkey
    openssl genpkey -algorithm ML-DSA-87 -out /etc/swanctl/private/initiator.pem
    openssl pkey -in /etc/swanctl/private/initiator.pem -pubout -outform DER -out /etc/swanctl/pubkey/initiator.der
'
mkdir "$lab"/{daemon,wrong,credentials}
"$provision" provision "$lab/daemon"
"$provision" provision "$lab/wrong"
docker cp "$lab/daemon/local.der" "$peer:/etc/swanctl/pubkey/responder.der"
docker cp "$peer:/etc/swanctl/pubkey/initiator.der" "$lab/initiator.der"
python3 - "$lab" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
prefix = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
for name, path in (("peer-pin", root / "initiator.der"), ("wrong-pin", root / "wrong/local.der")):
    der = path.read_bytes()
    if len(der) != len(prefix) + 2592 or not der.startswith(prefix):
        raise SystemExit("unexpected ML-DSA-87 SPKI")
    (root / "credentials" / name).write_bytes(der[len(prefix):])
PY
install -m 400 "$lab/daemon/local.seed" "$lab/credentials/local-seed"
chmod 400 "$lab"/credentials/*
chmod 700 "$lab/credentials"
# The executable resides outside the scratch tmpfs, which may have noexec.
ln -s "$daemon" "$lab/usg-iped"
sha256sum "$daemon"
cat >"$lab/service.toml" <<TOML
version = 1
[limits]
peers = 1
tunnels_per_peer = 1
child_slots = 2
half_open = 1
tcp_connections = 1
queue_per_peer = 8
buffer_bytes = 4194304

[[peers]]
id = "initiator"
role = "responder"
profile = "$profile"
local = "192.0.2.1:$([[ "$transport" == tcp ]] && echo 4500 || echo 500)"
remote = "192.0.2.2:500"
transport = "$transport"
udp_budget = 2048
local_id = "peer"
peer_id = "ipe"
signing_ref = "local-seed"
pin_ref = "wrong-pin"

[[peers.tunnels]]
id = "test"
interface = "tun0"
local = "10.80.0.1/32"
remote = "10.80.0.2/32"
mtu = 1400
soft_secs = 300
hard_secs = 600
soft_bytes = 100000000
hard_bytes = 120000000
TOML
cat <<CONF | docker exec -i "$peer" sh -c 'cat >/etc/swanctl/swanctl.conf'
connections {
  pq {
    version = 2
    local_addrs = 192.0.2.2
    remote_addrs = 192.0.2.1
    proposals = aes256gcm16-prfsha384-$ke
    fragmentation = yes
    encap = yes
    mobike = no
    send_cert = never
    reauth_time = 0s
    rekey_time = 0s
    local {
      auth = pubkey
      id = "@#697065"
      pubkeys = initiator.der
    }
    remote {
      auth = pubkey
      id = "@#70656572"
      pubkeys = responder.der
    }
    children {
      tunnel {
        reqid = 23
        local_ts = 10.80.0.2/32
        remote_ts = 10.80.0.1/32
        esp_proposals = aes256gcm16-$ke-esn
        rekey_time = 0s
      }
    }
  }
}
CONF
if [[ "$profile" == hybrid || "$transport" == tcp ]]; then
    cat <<'CONF' | docker exec -i "$peer" sh -c 'cat >/etc/strongswan.conf'
include strongswan.d/*.conf
charon {
  filelog {
    witness {
      path = /tmp/ipe-exchanges.log
      default = -1
      enc = 1
      flush_line = yes
    }
  }
}
CONF
fi
docker exec -d "$peer" /usr/lib/strongswan/charon
ctl() { docker exec "$peer" swanctl "$@"; }
for _ in {1..30}; do
    if ctl --load-all >"$lab/load" 2>&1; then break; fi
    sleep 1
done
cat "$lab/load"
grep -F 'loaded connection' "$lab/load"
start() {
    sudo rm -f "$root_lab/control/pid" "$root_lab/control/events" "$root_lab/control/listening"
    sudo ip netns exec "$ns" unshare --mount --propagation private bash -euc '
        cd "$1"
        mount -t tmpfs -o mode=755,nosuid,nodev,noexec tmpfs /run
        mkdir -p /run/credentials/usg-iped
        mount --bind credentials /run/credentials/usg-iped
        mount -o remount,bind,ro,nosuid,nodev,noexec /run/credentials/usg-iped
        exec python3 "$2" "$3" "$4" "$5"
    ' sh "$lab" "$fixture" "$(id -u)" "$(id -g)" "$transport" &
    supervisor=$!
    if [[ "$transport" == tcp ]]; then
        for _ in {1..20}; do
            if test -f "$root_lab/control/listening"; then break; fi
            sleep .25
        done
        test -f "$root_lab/control/listening"
        (cd "$lab" && sudo ip netns exec "$ns" "$adapter") | tee "$lab/tcp-counts" >/dev/null &
        bridge=$!
    fi
    for _ in {1..20}; do
        if test -s "$root_lab/control/pid" && test -f "$root_lab/control/events"; then sleep .5; return; fi
        sleep .25
    done
    return 1
}
stop() {
    sudo kill -TERM "$(cat "$root_lab/control/pid")"
    wait "$supervisor"
    supervisor=
    if [[ -n "$bridge" ]]; then
        wait "$bridge"
        bridge=
        cat "$lab/tcp-counts"
    fi
}
traffic() {
    docker exec "$peer" ping -I 10.80.0.2 -c 1 -W 2 10.80.0.1 >/dev/null
    sudo ip netns exec "$ns" ping -I 10.80.0.1 -c 1 -W 2 10.80.0.2 >/dev/null
}
zero_sas() {
    local count
    count=$(docker exec "$peer" ip xfrm state count)
    grep -Eq '^[[:space:]]*SAD count 0[[:space:]]*$' <<<"$count"
}
await_event() {
    for _ in {1..30}; do
        if grep -Fq "$1" "$root_lab/control/events"; then break; fi
        sleep .25
    done
    grep -F "$1" "$root_lab/control/events"
}
wait_count() {
    local pattern=$1 expected=$2 file=$3
    for _ in {1..40}; do
        if [[ $(grep -Fc "$pattern" "$file") -ge "$expected" ]]; then return; fi
        sleep .1
    done
    return 1
}
start
if ctl --initiate --child tunnel --timeout 12 >"$lab/wrong-result" 2>&1; then
    exit 1
fi
cat "$lab/wrong-result"
grep -F 'AUTHENTICATION_FAILED' "$lab/wrong-result"
await_event 'category=authentication direction=in outcome=rejected'
zero_sas
if grep -Fq 'category=child direction=local outcome=active' "$root_lab/control/events"; then exit 1; fi
echo 'PASS wrong pin rejected with AUTHENTICATION_FAILED and zero Child SAs'
stop
sed -i 's/pin_ref = "wrong-pin"/pin_ref = "peer-pin"/' "$lab/service.toml"
start
ctl --initiate --child tunnel --timeout 12 | tee "$lab/positive-result"
if [[ "$profile" == hybrid ]]; then
    grep -E 'selected proposal: IKE:.*ECP_384.*ML_KEM_1024' "$lab/positive-result"
    grep -E 'parsed IKE_INTERMEDIATE response.*KE' "$lab/positive-result"
fi
await_event 'category=child direction=local outcome=active'
traffic
for direction in in out; do
    counter=$(sudo ip netns exec "$ns" nft list counter inet ipe "udp_esp_$direction")
    grep -Eq 'packets [1-9][0-9]*' <<<"$counter"
done
printf 'PASS authenticated %s %s tunnel with bidirectional protected traffic\n' "$profile" "${transport^^}"
events=$root_lab/control/events
if [[ "$transport" == tcp ]]; then
    touch "$lab/detach-esp"
    wait_count 'category=binding direction=local outcome=detached' 1 "$events"
    if [[ "$profile" == pure ]]; then sleep 62; fi
    touch "$lab/resume-esp"
    wait_count 'TCP fixture opened resume-esp' 1 "$lab/tcp-counts"
    wait_count 'category=binding direction=local outcome=detached' 1 "$events"
    sleep .5
    if grep -Fq 'category=binding direction=local outcome=resumed' "$events"; then exit 1; fi
    traffic
    wait_count 'category=binding direction=local outcome=resumed' 1 "$events"
    test "$(grep -Fc 'category=child direction=local outcome=active' "$events")" -eq 1
    echo 'PASS changed source address and port, replay did not resume, fresh ESP resumed original Child SA'
    if [[ "$profile" == pure ]]; then echo 'PASS original SAs retained across more than 60 seconds offline'; fi
fi
followup_count() {
    docker exec "$peer" awk '/parsed IKE_FOLLOWUP_KE response/ {total++} END {print total+0}' /tmp/ipe-exchanges.log
}
if [[ "$profile" == hybrid ]]; then before_child=$(followup_count); fi
ctl --rekey --child tunnel
for _ in {1..30}; do
    if [[ $(grep -c 'category=child direction=local outcome=active' "$root_lab/control/events") -ge 2 ]] &&
        grep -Fq 'category=child direction=local outcome=erased' "$root_lab/control/events"; then break; fi
    sleep .25
done
test "$(grep -c 'category=child direction=local outcome=active' "$root_lab/control/events")" -ge 2
grep -F 'category=child direction=local outcome=erased' "$root_lab/control/events"
if [[ "$profile" == hybrid ]]; then
    after_child=$(followup_count)
    test "$after_child" -gt "$before_child"
    echo 'PASS Child rekey received an IKE_FOLLOWUP_KE response'
fi
traffic
echo 'PASS independent initiator Child rekey and bidirectional traffic'
if [[ "$transport" == tcp ]]; then
    touch "$lab/resume-ike"
    wait_count 'TCP fixture opened resume-ike' 1 "$lab/tcp-counts"
    wait_count 'PASS identical cached IKE reply on candidate TCP stream' 1 "$lab/tcp-counts"
    test "$(grep -Fc 'category=binding direction=local outcome=resumed' "$events")" -eq 1
fi
if [[ "$transport" == tcp && "$profile" == pure ]]; then
    touch "$lab/hold-final"
    ctl --rekey --ike pq &
    rekey_pid=$!
    wait_count 'TCP fixture withheld the final protected IKE fragment' 1 "$lab/tcp-counts"
    sleep .25
    test "$(grep -Fc 'category=binding direction=local outcome=resumed' "$events")" -eq 1
    rm "$lab/hold-final"
    wait "$rekey_pid"
    echo 'PASS incomplete fragmented IKE did not promote the candidate'
else
    ctl --rekey --ike pq
fi
if [[ "$transport" == tcp ]]; then
    wait_count 'category=binding direction=local outcome=resumed' 2 "$events"
    test "$(awk '/category=binding .*outcome=resumed/ {print $2}' "$events" | sort -u | wc -l)" -eq 1
    echo 'PASS changed TCP port and continued the same IKE session with a fresh protected request'
fi
await_event 'category=ike direction=local outcome=rotated'
if [[ "$profile" == hybrid ]]; then
    after_ike=$(followup_count)
    test "$after_ike" -gt "$after_child"
    echo 'PASS IKE rekey received an IKE_FOLLOWUP_KE response'
fi
traffic
echo 'PASS independent initiator IKE rekey and bidirectional traffic'
if [[ "$transport" == tcp ]]; then
    touch "$lab/use-displaced"
    wait_count 'TCP fixture reused the displaced stream' 1 "$lab/tcp-counts"
    traffic
    wait_count 'category=binding direction=local outcome=resumed' 3 "$events"
    echo 'PASS retained old TCP stream received fresh ESP and became preferred again'
fi
ctl --terminate --ike pq --timeout 10
zero_sas
await_event 'category=session direction=local outcome=erased'
if sudo ip netns exec "$ns" ping -I 10.80.0.1 -c 1 -W 1 10.80.0.2 >/dev/null; then exit 1; fi
stop
if [[ "$transport" == tcp ]]; then
    grep -Eq '^TCP records to responder: IKE=[1-9][0-9]* ESP=[1-9][0-9]*; from responder: IKE=[1-9][0-9]* ESP=[1-9][0-9]*$' "$lab/tcp-counts"
fi
echo 'PASS authenticated deletion and zero peer Child SAs'
sha256sum "$daemon"
