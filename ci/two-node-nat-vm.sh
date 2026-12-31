#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: two-node-nat-vm.sh OUTPUT_DIR ARM64_ELF MODE" >&2
    exit 2
fi
output=$1
binary=$2
mode=$3
[[ -x "$binary" ]]
[[ "$mode" == run-separate-nat || "$mode" == run-separate-nat-expiry || "$mode" == run-separate-nat-multi ]] || { echo "unsupported NAT mode" >&2; exit 2; }
mkdir -p "$output"
uname -a >"$output/runner.txt"
sha256sum "$binary" >"$output/elf-sha256.txt"
file "$binary" >"$output/elf-file.txt"
lab_root=$(mktemp -d /private/tmp/ipe-nat-creds.XXXXXXXX)
suffix=$RANDOM$RANDOM
initiator_ns="ipe-ni-$suffix"
router_ns="ipe-nr-$suffix"
responder_ns="ipe-ns-$suffix"
responder_pid=
nat_helper_pid=

cleanup() {
    if [[ -n "$responder_pid" ]]; then
        kill "$responder_pid" 2>/dev/null || true
    fi
    if [[ -n "$nat_helper_pid" ]]; then
        kill "$nat_helper_pid" 2>/dev/null || true
    fi
    for namespace in "$initiator_ns" "$responder_ns" "$router_ns"; do
        while read -r pid; do
            [[ -z "$pid" ]] || sudo kill "$pid" 2>/dev/null || true
        done < <(sudo ip netns pids "$namespace" 2>/dev/null || true)
        sudo ip netns del "$namespace" 2>/dev/null || true
    done
    rm -rf "$lab_root"
}
trap cleanup EXIT

sudo ip netns add "$initiator_ns"
sudo ip netns add "$router_ns"
sudo ip netns add "$responder_ns"
sudo ip link add "vi$suffix" type veth peer name "vri$suffix"
sudo ip link add "vs$suffix" type veth peer name "vrs$suffix"
sudo ip link set "vi$suffix" netns "$initiator_ns"
sudo ip link set "vri$suffix" netns "$router_ns"
sudo ip link set "vs$suffix" netns "$responder_ns"
sudo ip link set "vrs$suffix" netns "$router_ns"
sudo ip -n "$initiator_ns" link set "vi$suffix" name eth0
sudo ip -n "$router_ns" link set "vri$suffix" name left
sudo ip -n "$responder_ns" link set "vs$suffix" name eth0
sudo ip -n "$router_ns" link set "vrs$suffix" name right
for namespace in "$initiator_ns" "$router_ns" "$responder_ns"; do
    sudo ip -n "$namespace" link set lo up
done
sudo ip -n "$initiator_ns" address add 10.91.60.2/24 dev eth0
sudo ip -n "$router_ns" address add 10.91.60.1/24 dev left
sudo ip -n "$router_ns" address add 10.91.61.1/24 dev right
sudo ip -n "$responder_ns" address add 10.91.61.3/24 dev eth0
sudo ip -n "$initiator_ns" link set eth0 up
sudo ip -n "$router_ns" link set left up
sudo ip -n "$router_ns" link set right up
sudo ip -n "$responder_ns" link set eth0 up
sudo ip -n "$initiator_ns" route add default via 10.91.60.1
sudo ip -n "$responder_ns" route add default via 10.91.61.1
sudo ip netns exec "$router_ns" sysctl -q -w net.ipv4.ip_forward=1
sudo ip netns exec "$router_ns" sysctl -q -w net.netfilter.nf_conntrack_udp_timeout=25
sudo ip netns exec "$router_ns" sysctl -q -w net.netfilter.nf_conntrack_udp_timeout_stream=25
sudo ip netns exec "$router_ns" sysctl net.netfilter.nf_conntrack_udp_timeout net.netfilter.nf_conntrack_udp_timeout_stream >"$output/conntrack-timeouts.txt"

sudo ip netns exec "$router_ns" nft -f - <<'NFT'
table ip ipe_rt10_nat {
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip saddr 10.91.60.2 ip daddr 10.91.61.3 udp dport 4500 udp length 9 counter comment "ESP NAT keepalives"
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.91.60.2 ip daddr 10.91.61.3 tcp dport 4500 counter snat to 10.91.61.1:55001
        ip saddr 10.91.60.2 ip daddr 10.91.61.3 udp sport 4500 udp dport 4500 counter snat to 10.91.61.1:55000
        ip saddr 10.91.60.2 ip daddr 10.91.61.3 udp sport 4501 udp dport 4500 counter snat to 10.91.61.1:55002
    }
}
NFT
sudo ip netns exec "$initiator_ns" ping -n -c 1 -W 1 10.91.61.3 >"$output/topology-ping.txt"

mkdir -m 700 "$lab_root/initiator" "$lab_root/responder"
"$binary" keygen "$lab_root/initiator" >"$output/initiator-keygen.txt"
"$binary" keygen "$lab_root/responder" >"$output/responder-keygen.txt"
cp "$lab_root/initiator/local.pub" "$lab_root/responder/peer.pub"
cp "$lab_root/responder/local.pub" "$lab_root/initiator/peer.pub"

sudo ip netns exec "$responder_ns" "$binary" "$mode" responder 10.91.61.3 10.91.60.2 "$lab_root/responder" >"$output/responder.txt" 2>&1 &
responder_pid=$!
if [[ "$mode" == run-separate-nat-expiry ]]; then
    (
        for _ in {1..300}; do
            if grep -Fq 'nat_idle_begin' "$output/initiator.txt" 2>/dev/null; then break; fi
            sleep 0.1
        done
        grep -Fq 'nat_idle_begin' "$output/initiator.txt"
        sleep 27
        sudo ip netns exec "$router_ns" nft list table ip ipe_rt10_nat >"$output/router-before-switch.txt"
        sudo ip netns exec "$router_ns" nft insert rule ip ipe_rt10_nat postrouting ip saddr 10.91.60.2 ip daddr 10.91.61.3 udp sport 4500 udp dport 4500 counter snat to 10.91.61.1:55003
        echo 'expired_mapping_new_snat_rule_inserted' >"$output/expiry-switch.txt"
    ) &
    nat_helper_pid=$!
fi
sleep 0.2
initiator_status=0
sudo ip netns exec "$initiator_ns" "$binary" "$mode" initiator 10.91.60.2 10.91.61.3 "$lab_root/initiator" >"$output/initiator.txt" 2>&1 || initiator_status=$?
responder_status=0
wait "$responder_pid" || responder_status=$?
responder_pid=
if [[ -n "$nat_helper_pid" ]]; then
    wait "$nat_helper_pid"
    nat_helper_pid=
fi
sudo ip netns exec "$router_ns" nft list table ip ipe_rt10_nat >"$output/router-nat.txt"
if [[ $initiator_status -ne 0 || $responder_status -ne 0 ]]; then
    echo "NAT two-node failure: initiator=$initiator_status responder=$responder_status" >&2
    exit 1
fi
grep -Fq 'nat_detected local=true esp=udp' "$output/initiator.txt"
grep -Fq 'nat_detected local=false esp=udp' "$output/responder.txt"
if [[ "$mode" == run-separate-nat-expiry ]]; then
    grep -Fq 'nat_idle_expired seconds=' "$output/initiator.txt"
    grep -Fq 'expired_mapping_new_snat_rule_inserted' "$output/expiry-switch.txt"
    grep -Fq 'esp_authenticated_mapping old=10.91.61.1:55000 new=10.91.61.1:55003' "$output/responder.txt"
    ! grep -Fq 'nat_keepalive count=' "$output/initiator.txt"
    grep -Fq 'counter packets 0 bytes 0 comment "ESP NAT keepalives"' "$output/router-nat.txt"
    grep -Eq 'udp sport 4500 udp dport 4500 counter packets 1 bytes [0-9]+ snat to 10.91.61.1:55000' "$output/router-before-switch.txt"
    grep -Eq 'udp sport 4500 udp dport 4500 counter packets 1 bytes [0-9]+ snat to 10.91.61.1:55003' "$output/router-nat.txt"
else
    grep -Fq 'nat_udp_rebound local=10.91.60.2:4501' "$output/initiator.txt"
    grep -Fq 'esp_authenticated_mapping old=10.91.61.1:55000 new=10.91.61.1:55002' "$output/responder.txt"
    grep -Fq 'esp_rejected ingress=Udp(10.91.61.1:55002) saved_esp_peer=10.91.61.1:55000' "$output/responder.txt"
    grep -Fq 'esp_rejected ingress=Udp(10.91.61.1:55000) saved_esp_peer=10.91.61.1:55002' "$output/responder.txt"
    grep -Fq 'nat_keepalive count=3 local=10.91.60.2:4501 remote=10.91.61.3:4500' "$output/initiator.txt"
    grep -Eq 'counter packets ([3-9]|[1-9][0-9]+) bytes [0-9]+ comment "ESP NAT keepalives"' "$output/router-nat.txt"
    grep -Eq 'udp sport 4501 udp dport 4500 counter packets 1 bytes [0-9]+ snat to 10.91.61.1:55002' "$output/router-nat.txt"
    if [[ "$mode" == run-separate-nat-multi ]]; then
        grep -Fq 'multi_child_cached_first_spi=' "$output/initiator.txt"
        grep -Fq 'multi_child_authenticated_first_spi=' "$output/responder.txt"
        grep -Fq 'multi_child_reply_from_second_spi=' "$output/initiator.txt"
    fi
fi
grep -Fq 'ike_rekey old=' "$output/initiator.txt"
grep -Fq 'child_install=2' "$output/initiator.txt"
grep -Fq 'two_node_private_transport_pass' "$output/initiator.txt"
grep -Fq 'two_node_responder_pass' "$output/responder.txt"
grep -Eq 'tcp dport 4500 counter packets [1-9][0-9]* bytes [0-9]+ snat to 10.91.61.1:55001' "$output/router-nat.txt"
grep -Eq 'udp sport 4500 udp dport 4500 counter packets [1-9][0-9]* bytes [0-9]+ snat to 10.91.61.1:55000' "$output/router-nat.txt"
echo "NAT two-node $mode passed"
