#!/bin/sh
set -eu
sudo -n unshare --mount --net --fork --propagation private sh -eu -c '
mount -t tmpfs -o mode=755,size=2m,nosuid,nodev,noexec tmpfs /run
ip netns add right
ip link add left type veth peer name right netns right
ip addr add 192.0.2.1/24 dev left
ip link set left up
ip -n right addr add 192.0.2.2/24 dev right
ip -n right link set right up
ip link set lo up
ip -n right link set lo up
install -d -o "$1" -m 700 /run/lab
exe=$PWD/app-tests
cd /run/lab
for path in plain nat;do
  if test "$path" = nat; then
    ip addr add 192.0.2.3/32 dev left
    nft add table ip lab
    nft "add chain ip lab post { type nat hook postrouting priority srcnat; }"
    nft add rule ip lab post ip saddr 192.0.2.1 snat to 192.0.2.3
  fi
  install -d -o "$1" -m 700 "$path"
  cd "$path"
  export IPE_PATH="$path"
  IPE_SIDE=right ip netns exec right setpriv --reuid="$1" --regid="$2" --clear-groups --inh-caps=+net_raw,+net_bind_service --ambient-caps=+net_raw,+net_bind_service timeout 16 "$exe" namespace_outer --ignored --nocapture &
  child=$!
  status=0
  IPE_SIDE=left setpriv --reuid="$1" --regid="$2" --clear-groups --inh-caps=+net_raw,+net_bind_service --ambient-caps=+net_raw,+net_bind_service timeout 16 "$exe" namespace_outer --ignored --nocapture || status=1
  wait "$child" || status=1
  test "$status" = 0
  cd ..
done
' sh "$(id -u)" "$(id -g)"
