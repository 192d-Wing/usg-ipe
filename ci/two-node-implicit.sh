#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
    echo "usage: ci/two-node-implicit.sh OUTPUT_DIR [INITIATOR_MODE] [RESPONDER_MODE]" >&2
    exit 2
fi

mode=${2:-run}
responder_mode=${3:-$mode}
valid_mode() {
    [[ "$1" == run || "$1" == run-separate || "$1" == run-separate-udp || "$1" == run-separate-tcp-hybrid || "$1" == run-no-echo || "$1" == run-separate-fallback || "$1" == run-separate-direct || "$1" == run-separate-direct-udp || "$1" == run-separate-direct-both || "$1" == run-separate-direct-race || "$1" == run-separate-direct-oneway || "$1" == run-combined ]]
}
if ! valid_mode "$mode" || ! valid_mode "$responder_mode"; then
    echo "unsupported two-node mode" >&2
    exit 2
fi
tag=two-node-implicit
marker=two_node_implicit_iv_pass
if [[ "$mode" == run-separate ]]; then
    tag=two-node-private-transport
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-udp ]]; then
    tag=two-node-private-transport-udp
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-tcp-hybrid ]]; then
    tag=two-node-private-transport-tcp-hybrid
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-no-echo ]]; then
    tag=two-node-private-transport-no-echo
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-fallback ]]; then
    tag=two-node-private-transport-fallback
    marker=two_node_combined_tcp_pass
elif [[ "$mode" == run-separate-direct ]]; then
    tag=two-node-private-transport-direct
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-direct-udp ]]; then
    tag=two-node-private-transport-direct-udp
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-direct-both ]]; then
    tag=two-node-private-transport-direct-both
    marker=two_node_combined_tcp_pass
elif [[ "$mode" == run-separate-direct-race ]]; then
    tag=two-node-private-transport-direct-race
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-separate-direct-oneway ]]; then
    tag=two-node-private-transport-direct-oneway
    marker=two_node_private_transport_pass
elif [[ "$mode" == run-combined ]]; then
    tag=two-node-combined-tcp
    marker=two_node_combined_tcp_pass
fi

root=$(cd "$(dirname "$0")/.." && pwd)
output=$(mkdir -p "$1" && cd "$1" && pwd)
registry_dir="${CARGO_HOME:-$HOME/.cargo}/registry"
if [[ ! -d "$registry_dir" ]]; then
    echo "offline Cargo registry is missing" >&2
    exit 2
fi

lab_root=$(mktemp -d "${TMPDIR:-/tmp}/ipe-two-node.XXXXXXXX")
suffix=$RANDOM$RANDOM
network="ipe-implicit-$suffix"
responder="ipe-responder-$suffix"
initiator="ipe-initiator-$suffix"
prefix="${IPE_LAB_PREFIX:-10.89.252}"
rust_image="${IPE_RUST_IMAGE:-docker.io/library/rust:alpine}"
node_image="${IPE_NODE_IMAGE:-docker.io/library/alpine:3}"
raw_cap=(--cap-drop=all --cap-add=NET_BIND_SERVICE)
if [[ "$mode" == run-separate* || "$responder_mode" == run-separate* ]]; then
    raw_cap+=(--cap-add=NET_RAW)
fi

cleanup() {
    podman rm -f "$initiator" "$responder" >/dev/null 2>&1 || true
    podman network rm "$network" >/dev/null 2>&1 || true
    rm -rf "$lab_root"
}
trap cleanup EXIT

mkdir -m 700 -p "$lab_root/build" "$lab_root/initiator" "$lab_root/responder"
podman run --rm --pull=never \
    -v "$root:/src:ro" -v "$lab_root/build:/work" \
    -v "$registry_dir:/usr/local/cargo/registry:ro" \
    -e CARGO_TARGET_DIR=/work/target -w /src "$rust_image" \
    cargo build --locked --offline --release --example ike_two_node

binary="$lab_root/build/target/release/examples/ike_two_node"
retained_binary="$output/ike_two_node-linux-arm64.elf"
cp "$binary" "$retained_binary"
podman run --rm --pull=never -v "$lab_root:/work" "$node_image" \
    /work/build/target/release/examples/ike_two_node keygen /work/initiator
podman run --rm --pull=never -v "$lab_root:/work" "$node_image" \
    /work/build/target/release/examples/ike_two_node keygen /work/responder
cp "$lab_root/responder/local.pub" "$lab_root/initiator/peer.pub"
cp "$lab_root/initiator/local.pub" "$lab_root/responder/peer.pub"

podman network create --subnet "$prefix.0/24" "$network" >/dev/null
podman run -d --pull=never --name "$responder" --network "$network" \
    --ip "$prefix.3" "${raw_cap[@]}" --read-only \
    -v "$binary:/usr/local/bin/ike_two_node:ro" \
    -v "$lab_root/responder:/creds:ro" "$node_image" \
    /usr/local/bin/ike_two_node "$responder_mode" responder "$prefix.3" "$prefix.2" /creds >/dev/null

status=0
podman run --rm --pull=never --name "$initiator" --network "$network" \
    --ip "$prefix.2" "${raw_cap[@]}" --read-only \
    -v "$binary:/usr/local/bin/ike_two_node:ro" \
    -v "$lab_root/initiator:/creds:ro" "$node_image" \
    /usr/local/bin/ike_two_node "$mode" initiator "$prefix.2" "$prefix.3" /creds \
    >"$output/$tag-initiator.txt" 2>&1 || status=$?
responder_status=$(podman wait "$responder")
podman logs "$responder" >"$output/$tag-responder.txt" 2>&1

if [[ $status -ne 0 || $responder_status -ne 0 ]]; then
    echo "node failure: initiator=$status responder=$responder_status" >&2
    exit 1
fi
if ! grep -Fq "$marker" "$output/$tag-initiator.txt" ||
    ! grep -Fq two_node_responder_pass "$output/$tag-responder.txt"; then
    echo "node success markers missing" >&2
    exit 1
fi
if [[ "$mode" == run-separate-udp ]]; then
    grep -Fq init_transport=udp "$output/$tag-initiator.txt"
    grep -Fq ike_tcp_connected "$output/$tag-initiator.txt"
    grep -Fq ike_tcp_accepted "$output/$tag-responder.txt"
elif [[ "$mode" == run-separate || "$mode" == run-separate-tcp-hybrid || "$mode" == run-no-echo || "$mode" == run-separate-fallback || "$mode" == run-separate-direct || "$mode" == run-separate-direct-udp || "$mode" == run-separate-direct-both || "$mode" == run-separate-direct-race || "$mode" == run-separate-direct-oneway ]]; then
    grep -Fq init_transport=tcp "$output/$tag-initiator.txt"
    grep -Fq ike_tcp_accepted "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-no-echo ]]; then
    grep -Fq esp_transport=tcp "$output/$tag-initiator.txt"
    grep -Fq esp_transport=tcp "$output/$tag-responder.txt"
    grep -Fq udp_esp_discarded "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-fallback ]]; then
    grep -Fq esp_udp_probe_blocked "$output/$tag-initiator.txt"
    grep -Fq fallback_delete_complete "$output/$tag-initiator.txt"
    grep -Fq fallback_responder_closed "$output/$tag-responder.txt"
    grep -Fq esp_transport=tcp "$output/$tag-initiator.txt"
    grep -Fq esp_transport=tcp "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-direct ]]; then
    grep -Fq esp_path_selected=DirectIp "$output/$tag-initiator.txt"
    grep -Fq esp_transport=direct "$output/$tag-initiator.txt"
    grep -Fq esp_transport=direct "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-direct-udp ]]; then
    grep -Fq esp_direct_probe_blocked "$output/$tag-initiator.txt"
    grep -Fq esp_direct_head_start_expired "$output/$tag-initiator.txt"
    grep -Fq esp_path_selected=Udp4500 "$output/$tag-initiator.txt"
    grep -Fq esp_transport=udp "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-direct-both ]]; then
    grep -Fq esp_direct_probe_blocked "$output/$tag-initiator.txt"
    grep -Fq esp_direct_head_start_expired "$output/$tag-initiator.txt"
    grep -Fq esp_udp_probe_blocked "$output/$tag-initiator.txt"
    grep -Fq fallback_delete_complete "$output/$tag-initiator.txt"
    grep -Fq fallback_responder_closed "$output/$tag-responder.txt"
    grep -Fq esp_transport=tcp "$output/$tag-initiator.txt"
    grep -Fq esp_transport=tcp "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-direct-race ]]; then
    grep -Fq esp_direct_head_start_expired "$output/$tag-initiator.txt"
    grep -Fq esp_path_selected=Udp4500 "$output/$tag-initiator.txt"
    grep -Fq esp_late_authenticated_echo_discarded "$output/$tag-initiator.txt"
    grep -Fq esp_direct_echo_delayed "$output/$tag-responder.txt"
    grep -Fq esp_direct_echo_released "$output/$tag-responder.txt"
    grep -Fq esp_race_probe_echo=Udp4500 "$output/$tag-responder.txt"
fi
if [[ "$mode" == run-separate-direct-oneway ]]; then
    grep -Fq esp_direct_head_start_expired "$output/$tag-initiator.txt"
    grep -Fq esp_path_selected=Udp4500 "$output/$tag-initiator.txt"
    grep -Fq 'esp_received marker=1' "$output/$tag-responder.txt"
    grep -Fq esp_direct_probe_blocked "$output/$tag-responder.txt"
    grep -Fq esp_race_probe_echo=Udp4500 "$output/$tag-responder.txt"
fi

{
    echo "source_head=$(git -C "$root" rev-parse HEAD)"
    echo "source_tree=$(git -C "$root" rev-parse HEAD^{tree})"
    if [[ -n "$(git -C "$root" status --porcelain)" ]]; then
        echo "source_worktree_dirty=yes"
    else
        echo "source_worktree_dirty=no"
    fi
    echo "protocol_source_sha256=$(shasum -a 256 "$root/src/ike_fsm.rs" | cut -d ' ' -f 1)"
    echo "host_source_sha256=$(shasum -a 256 "$root/examples/ike_two_node.rs" | cut -d ' ' -f 1)"
    echo "runner_source_sha256=$(shasum -a 256 "$root/ci/two-node-implicit.sh" | cut -d ' ' -f 1)"
    echo "binary_sha256=$(shasum -a 256 "$retained_binary" | cut -d ' ' -f 1)"
    echo "binary_file=$(file "$retained_binary")"
    echo "rust_image=$(podman image inspect "$rust_image" --format '{{.Digest}}')"
    echo "node_image=$(podman image inspect "$node_image" --format '{{.Digest}}')"
    echo "isolation=two Linux containers with separate network namespaces on one Podman VM"
    echo "mode=$mode"
    echo "responder_mode=$responder_mode"
} >"$output/two-node-implicit-build.txt"
echo "two-node $mode test passed; logs in $output"
