#!/bin/sh
# Disposable guest only. Namespace PID 1 exiting also terminates any leftover lab children.
set -eu
case ${1:-KILL} in KILL|ABRT) ;; *) exit 2;; esac
sudo -n unshare --mount --net --pid --fork --mount-proc --propagation private sh -eu -c '
exe=$PWD/supervised
user=$1
group=$2
forced_signal=$3
mount -t tmpfs -o mode=755,size=4m,nosuid,nodev,noexec tmpfs /run
install -d -o "$user" -m 700 /run/credentials/usg-iped /run/ipe-cores
as_user() { setpriv --reuid="$user" --regid="$group" --clear-groups "$@"; }
as_user "$exe" lab-keys
as_user touch /run/ipe-cores/write-control
rm /run/ipe-cores/write-control
mount --bind /run/credentials /run/credentials
mount -o remount,bind,ro,nosuid,nodev,noexec /run/credentials
ip netns add left
ip netns add right
ip link add name vleft type veth peer name vright
ip link set dev vleft netns left
ip link set dev vright netns right
setup() {
    ns=$1
    ip -n "$ns" addr add "192.0.2.$3/24" dev "$2"
    ip -n "$ns" link set "$2" up
    ip -n "$ns" link set lo up
    ip netns exec "$ns" ip tuntap add dev tun0 mode tun user "$user"
    ip -n "$ns" link set tun0 mtu 1400 up
    ip -n "$ns" addr add "10.$4.0.1/24" dev tun0
    ip -n "$ns" -6 addr add "2001:db8:$4::1/64" dev tun0 nodad
    ip -n "$ns" route add "10.$5.0.0/24" dev tun0
    ip -n "$ns" -6 route add "2001:db8:$5::/64" dev tun0
    ip -n "$ns" route add blackhole 10.0.0.0/8
    ip -n "$ns" -6 route add blackhole 2001:db8::/32
    ip netns exec "$ns" nft add table inet guard
    ip netns exec "$ns" nft "add chain inet guard out { type filter hook output priority 0; }"
    ip netns exec "$ns" nft add rule inet guard out oifname "$2" ip daddr 10.0.0.0/8 counter drop
    ip netns exec "$ns" nft add rule inet guard out oifname "$2" ip6 daddr 2001:db8::/32 counter drop
}
setup left vleft 1 0 1
setup right vright 2 1 0
node() {
    cd "$1"
    exec ip netns exec "$1" setpriv --reuid="$user" --regid="$group" --clear-groups timeout 30 "$exe" "lab-${2:-$1}"
}
traffic() {
    ip netns exec left ping -q -c1 -W1 10.1.0.1 >/dev/null
    ip netns exec right ping -q -c1 -W1 10.0.0.1 >/dev/null
    ip netns exec left ping -6 -q -c1 -W1 2001:db8:1::1 >/dev/null
    ip netns exec right ping -6 -q -c1 -W1 2001:db8::1 >/dev/null
}
for phase in crash restart expiry; do
    mkdir "/run/$phase"
    cd "/run/$phase"
    install -d -o "$user" -m 700 left right
    if test "$phase" = crash; then touch right/recover; fi
    if test "$phase" = expiry; then touch left/expire right/expire; fi
    node right &
    r=$!
    for i in $(seq 1 100);do test -f right/ready && break; sleep .02;done
    test -f right/ready
    node left &
    l=$!
    sleep 1
    traffic
    if test "$phase" = crash; then
        pid=$(cat left/pid)
        awk "/^Max core file size/ {good=(\$5==0 && \$6==0)} END {exit !good}" /proc/"$pid"/limits
        grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/"$pid"/status
        mask=$(awk "/^SigBlk:/ {print \$2}" /proc/"$pid"/status)
        test "$((0x$mask & 0x4202))" -eq 16898
        as_user /bin/kill -USR1 "$pid"
        traffic
        as_user /bin/kill "-$forced_signal" "$pid"
        if wait "$l"; then exit 1; fi
        case "$forced_signal" in KILL) expected_signal=9;; ABRT) expected_signal=6;; esac
        grep -Fxq "signal=$expected_signal core=false" left/termination
        core_file=$(find /run/ipe-cores -name "core.*" -print -quit)
        test -z "$core_file"
        if grep -q "category=session direction=local outcome=erased" left/events; then exit 1; fi
        echo "PASS $forced_signal wait status, no core, no graceful erasure claim; live daemon denied core limits and blocked SIGUSR1"
        for target in 10.1.0.1 2001:db8:1::1;do
            if ip netns exec left ping -q -c1 -W1 "$target" >/dev/null; then exit 1; fi
        done
        for target in 10.0.0.1 2001:db8::1;do
            if ip netns exec right ping -q -c1 -W1 "$target" >/dev/null; then exit 1; fi
        done
        echo "PASS process death blocks both IP families in both directions"
        mv left failed
        install -d -o "$user" -m 700 left
        cp failed/port left/old-port
        node left &
        l=$!
        sleep 1
        traffic
        as_user /bin/kill -TERM "$(cat right/pid)"
        wait "$r"
        test "$(grep -c "category=child direction=local outcome=active" right/events)" -ge 4
        as_user /bin/kill -TERM "$(cat left/pid)"
        wait "$l"
        echo "PASS replacement connection, fresh authentication and both tunnels"
    elif test "$phase" = expiry; then
        expired() {
            test -f right/events-live &&
                test "$(grep -c "category=lifetime direction=local outcome=erased overwritten=0 export_lost=0" right/events-live)" -ge 2
        }
        for i in $(seq 1 100); do expired && break; sleep .1; done
        expired
        if ip netns exec right ping -q -c1 -W1 10.0.0.1 >/dev/null; then exit 1; fi
        if ip netns exec right ping -6 -q -c1 -W1 2001:db8::1 >/dev/null; then exit 1; fi
        as_user /bin/kill -TERM "$(cat left/pid)"
        wait "$l"
        as_user /bin/kill -TERM "$(cat right/pid)"
        wait "$r"
        test "$(grep -c "category=lifetime direction=local outcome=erased overwritten=0 export_lost=0" right/events)" -ge 2
        echo "PASS hard expiry erased both Child SAs before forwarding stopped"
    else
        sleep 4
        traffic
        as_user /bin/kill -TERM "$(cat left/pid)"
        wait "$l"
        grep -q "category=service direction=local outcome=stopped" left/events
        grep -q "category=session direction=local outcome=erased overwritten=0 export_lost=0" left/events
        test "$(grep -c "category=child direction=local outcome=active" left/events)" -ge 4
        as_user /bin/kill -TERM "$(cat right/pid)"
        wait "$r"
        echo "PASS restart, two bidirectional tunnels over one interface, rekey and graceful stop"
    fi
    for ns in left right; do
        grep -q "category=service direction=local outcome=stopped" "$ns/events"
        if grep -Ev "^utc=[0-9]+ id=[0-9a-f]{16} category=(authentication|child|keymat|rekey-inputs|state|fragment|lifetime|ike|binding|session|service|replacement|admission) direction=(in|local|out) outcome=(active|rotated|missing|expired|queued|draining|stopped|retired|detached|resumed|erased|failed|rejected) overwritten=[0-9]+ export_lost=[0-9]+$" "$ns/events" >/dev/null;then exit 1; fi
        test "$(ip netns exec "$ns" nft list chain inet guard out | grep -c "counter packets 0 bytes 0 drop")" -eq 2
    done
done
ip netns add third
ip link add name vhub type veth peer name vthird
ip link set dev vhub netns left
ip link set dev vthird netns third
ip -n left addr add 198.51.100.1/24 dev vhub
ip -n left link set vhub up
ip -n left route add 10.2.0.0/24 dev tun0
ip -n left -6 route add 2001:db8:2::/64 dev tun0
ip netns exec left nft add rule inet guard out oifname vhub ip daddr 10.0.0.0/8 counter drop
ip netns exec left nft add rule inet guard out oifname vhub ip6 daddr 2001:db8::/32 counter drop
setup third vthird 3 2 0
ip -n third addr del 192.0.2.3/24 dev vthird
ip -n third addr add 198.51.100.2/24 dev vthird
third_traffic() {
    ip netns exec left ping -q -c1 -W1 10.2.0.1 >/dev/null
    ip netns exec third ping -q -c1 -W1 10.0.0.1 >/dev/null
    ip netns exec left ping -6 -q -c1 -W1 2001:db8:2::1 >/dev/null
    ip netns exec third ping -6 -q -c1 -W1 2001:db8::1 >/dev/null
}
for phase in pure mixed; do
    mkdir "/run/$phase"
    cd "/run/$phase"
    install -d -o "$user" -m 700 left right third
    touch left/recover
    if test "$phase" = mixed;then touch left/mixed third/mixed;fi
    node right branch &
    r=$!
    for i in $(seq 1 100);do test -f right/ready && break; sleep .02;done
    node left hub &
    l=$!
    for i in $(seq 1 100);do test -f left/ready && break; sleep .02;done
    node third &
    t=$!
    sleep 1
    traffic
    third_traffic
    sleep 4
    traffic
    third_traffic
    as_user /bin/kill -KILL "$(cat third/pid)"
    if wait "$t";then exit 1;fi
    grep -Fxq "signal=9 core=false" third/termination
    if grep -q "category=session direction=local outcome=erased" third/events; then exit 1; fi
    traffic
    test "$(grep -c "category=child direction=local outcome=active" third/events)" -ge 4
    test "$(grep -c "category=child direction=local outcome=erased" third/events)" -ge 2
    echo "PASS $phase Child rekey cleared both fixed key slots and salts on the third daemon"
    grep -q "category=ike direction=local outcome=rotated overwritten=0 export_lost=0" third/events
    echo "PASS $phase IKE retirement erased the old and staged key slots"
    test "$(grep -c "category=keymat direction=local outcome=erased overwritten=0 export_lost=0" third/events)" -ge 4
    grep -q "category=rekey-inputs direction=local outcome=erased overwritten=0 export_lost=0" third/events
    echo "PASS $phase borrowed KEYMAT and IKE rekey input owners were erased"
    mv third failed
    install -d -o "$user" -m 700 third
    cp failed/port third/old-port
    if test "$phase" = mixed;then touch third/mixed;fi
    node third &
    t=$!
    traffic
    sleep 1
    third_traffic
    as_user /bin/kill -TERM "$(cat right/pid)"
    wait "$r"
    third_traffic
    as_user /bin/kill -TERM "$(cat third/pid)"
    wait "$t"
    grep -q "category=session direction=local outcome=erased overwritten=0 export_lost=0" third/events
    echo "PASS $phase graceful teardown erased IKE and Child keys and fixed credentials"
    as_user /bin/kill -TERM "$(cat left/pid)"
    wait "$l"
    test "$(grep -c "category=child direction=local outcome=active" left/events)" -ge 10
    for ns in left right third;do
        expected=2
        if test "$ns" = left;then expected=4;fi
        test "$(ip netns exec "$ns" nft list chain inet guard out | grep -c "counter packets 0 bytes 0 drop")" -eq "$expected"
    done
    echo "PASS $phase, mixed roles, four native TUN tunnels, rekeys and live sibling"
done
' sh "$(id -u)" "$(id -g)" "${1:-KILL}"
