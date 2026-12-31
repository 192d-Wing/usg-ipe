#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: ci/two-vm-implicit.sh OUTPUT_DIR" >&2
    exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
output=$(mkdir -p "$1" && cd "$1" && pwd)
registry_dir="${CARGO_HOME:-$HOME/.cargo}/registry"
vm_a="${IPE_VM_A:-ipe-implicit-a}"
vm_b="${IPE_VM_B:-ipe-implicit-b}"
rust_image="${IPE_RUST_IMAGE:-docker.io/library/rust:alpine}"
lab_root=$(mktemp -d "${TMPDIR:-/tmp}/ipe-two-vm.XXXXXXXX")

cleanup_vm() {
    local vm=$1
    limactl shell "$vm" -- sudo sh -c '
        if test -f /tmp/ipe-responder.pid; then
            pid=$(cat /tmp/ipe-responder.pid)
            if test -r "/proc/$pid/comm" && test "$(cat "/proc/$pid/comm")" = ike_two_node; then
                kill "$pid" 2>/dev/null || true
            fi
        fi
        if test -f /tmp/ipe-socat.pid; then
            pid=$(cat /tmp/ipe-socat.pid)
            if test -r "/proc/$pid/comm" && test "$(cat "/proc/$pid/comm")" = socat; then
                kill "$pid" 2>/dev/null || true
            fi
        fi
        ip link delete ipe0 2>/dev/null || true
        rm -f /tmp/ipe-socat.pid /tmp/ipe-responder.pid /tmp/ipe-responder.status
        rm -rf /tmp/ipe-implicit-cred
    ' >/dev/null 2>&1 || true
}
cleanup() {
    cleanup_vm "$vm_a"
    cleanup_vm "$vm_b"
    rm -rf "$lab_root"
}
trap cleanup EXIT

if [[ ! -d "$registry_dir" ]]; then
    echo "offline Cargo registry is missing" >&2
    exit 2
fi
for vm in "$vm_a" "$vm_b"; do
    limactl shell "$vm" -- sh -c 'command -v socat >/dev/null && test -c /dev/net/tun'
done
ip_a=$(limactl shell "$vm_a" -- ip -4 -o addr show dev eth0 | awk '{split($4,parts,"/"); print parts[1]}')
ip_b=$(limactl shell "$vm_b" -- ip -4 -o addr show dev eth0 | awk '{split($4,parts,"/"); print parts[1]}')
boot_a=$(limactl shell "$vm_a" -- cat /proc/sys/kernel/random/boot_id)
boot_b=$(limactl shell "$vm_b" -- cat /proc/sys/kernel/random/boot_id)
if [[ -z "$ip_a" || -z "$ip_b" || "$ip_a" == "$ip_b" || "$boot_a" == "$boot_b" ]]; then
    echo "separate reachable Linux VMs are required" >&2
    exit 1
fi
limactl shell "$vm_a" -- ping -c 1 -W 2 "$ip_b" >/dev/null

mkdir -p "$lab_root/build" "$lab_root/public"
podman run --rm --pull=never \
    -v "$root:/src:ro" -v "$lab_root/build:/work" \
    -v "$registry_dir:/usr/local/cargo/registry:ro" \
    -e CARGO_TARGET_DIR=/work/target -w /src "$rust_image" \
    cargo build --locked --offline --release --example ike_two_node
binary="$lab_root/build/target/release/examples/ike_two_node"
retained="$output/ike_two_node-two-vm-linux-arm64.elf"
cp "$binary" "$retained"
limactl copy "$binary" "$vm_a:/tmp/ike_two_node"
limactl copy "$binary" "$vm_b:/tmp/ike_two_node"
binary_hash=$(shasum -a 256 "$retained" | awk '{print $1}')
hash_a=$(limactl shell "$vm_a" -- sha256sum /tmp/ike_two_node | awk '{print $1}')
hash_b=$(limactl shell "$vm_b" -- sha256sum /tmp/ike_two_node | awk '{print $1}')
if [[ "$hash_a" != "$binary_hash" || "$hash_b" != "$binary_hash" ]]; then
    echo "test host ELF differs across VMs" >&2
    exit 1
fi

for vm in "$vm_a" "$vm_b"; do
    limactl shell "$vm" -- mkdir -m 700 /tmp/ipe-implicit-cred
done
limactl shell "$vm_a" -- /tmp/ike_two_node keygen /tmp/ipe-implicit-cred
limactl shell "$vm_b" -- /tmp/ike_two_node keygen /tmp/ipe-implicit-cred
limactl copy "$vm_a:/tmp/ipe-implicit-cred/local.pub" "$lab_root/public/a.pub"
limactl copy "$vm_b:/tmp/ipe-implicit-cred/local.pub" "$lab_root/public/b.pub"
limactl copy "$lab_root/public/b.pub" "$vm_a:/tmp/ipe-implicit-cred/peer.pub"
limactl copy "$lab_root/public/a.pub" "$vm_b:/tmp/ipe-implicit-cred/peer.pub"

limactl shell "$vm_a" -- sudo sh -c '
    socat TUN:10.80.0.1/32,tun-name=ipe0,tun-type=tun,iff-up \
        UDP4-DATAGRAM:127.0.0.1:46000,bind=127.0.0.1:46001 \
        >/tmp/ipe-socat.log 2>&1 &
    echo $! >/tmp/ipe-socat.pid
'
limactl shell "$vm_b" -- sudo sh -c '
    socat TUN:10.80.0.2/32,tun-name=ipe0,tun-type=tun,iff-up \
        UDP4-DATAGRAM:127.0.0.1:46000,bind=127.0.0.1:46001 \
        >/tmp/ipe-socat.log 2>&1 &
    echo $! >/tmp/ipe-socat.pid
'
for vm in "$vm_a" "$vm_b"; do
    limactl shell "$vm" -- sh -c 'for n in 1 2 3 4 5; do ip link show ipe0 >/dev/null 2>&1 && exit 0; sleep .2; done; exit 1'
done
limactl shell "$vm_a" -- sudo ip route add 10.80.0.2/32 dev ipe0
limactl shell "$vm_b" -- sudo ip route add 10.80.0.1/32 dev ipe0

limactl shell "$vm_b" -- sudo sh -c '
    ( /tmp/ike_two_node run-tun responder "$1" "$2" /tmp/ipe-implicit-cred \
        >/tmp/ipe-responder.log 2>&1 &
      child=$!
      echo "$child" >/tmp/ipe-responder.pid
      wait "$child"
      echo $? >/tmp/ipe-responder.status ) \
        >/dev/null 2>&1 </dev/null &
' sh "$ip_b" "$ip_a"
initiator_status=0
limactl shell "$vm_a" -- sudo sh -c '
    /tmp/ike_two_node run-tun initiator "$1" "$2" /tmp/ipe-implicit-cred \
        >/tmp/ipe-initiator.log 2>&1
' sh "$ip_a" "$ip_b" || initiator_status=$?
responder_status=$(limactl shell "$vm_b" -- sudo sh -c '
    for n in $(seq 1 100); do test -f /tmp/ipe-responder.status && break; sleep .1; done
    cat /tmp/ipe-responder.status
')
limactl copy "$vm_a:/tmp/ipe-initiator.log" "$output/two-vm-implicit-initiator.txt"
limactl copy "$vm_b:/tmp/ipe-responder.log" "$output/two-vm-implicit-responder.txt"

{
    echo "source_head=$(git -C "$root" rev-parse HEAD)"
    echo "source_tree=$(git -C "$root" rev-parse HEAD^{tree})"
    echo "host_source_sha256=$(shasum -a 256 "$root/examples/ike_two_node.rs" | awk '{print $1}')"
    echo "runner_source_sha256=$(shasum -a 256 "$root/ci/two-vm-implicit.sh" | awk '{print $1}')"
    echo "binary_sha256=$binary_hash"
    echo "binary_file=$(file "$retained")"
    echo "rust_image=$(podman image inspect "$rust_image" --format '{{.Digest}}')"
    echo "vm_a_boot_id=$boot_a"
    echo "vm_b_boot_id=$boot_b"
    echo "vm_a_address=$ip_a"
    echo "vm_b_address=$ip_b"
    echo "vm_a_inner_route=$(limactl shell "$vm_a" -- ip route get 10.80.0.2 from 10.80.0.1 | head -1)"
    echo "vm_b_inner_route=$(limactl shell "$vm_b" -- ip route get 10.80.0.1 from 10.80.0.2 | head -1)"
    echo "vm_a_elf_sha256=$hash_a"
    echo "vm_b_elf_sha256=$hash_b"
    echo "initiator_exit=$initiator_status"
    echo "responder_exit=$responder_status"
} >"$output/two-vm-implicit-build.txt"

if [[ "$initiator_status" -ne 0 || "$responder_status" -ne 0 ]] ||
    ! grep -Fq two_vm_routed_implicit_iv_pass "$output/two-vm-implicit-initiator.txt" ||
    ! grep -Fq two_vm_routed_responder_pass "$output/two-vm-implicit-responder.txt"; then
    echo "two-VM routed Implicit IV test failed; see $output" >&2
    exit 1
fi
echo "two-VM routed Implicit IV test passed; evidence in $output"
