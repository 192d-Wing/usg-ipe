#!/usr/bin/env bash
set -euo pipefail

# This fixture temporarily changes global core routing. Only the dedicated,
# disposable GitHub-hosted runner may run it.
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "$(uname -s)" = Linux
test "$(id -u)" -ne 0
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host=
if [[ $# -gt 0 ]]; then
    host="$(realpath "$1")"
    test -x "$host"
fi
work="$(mktemp -d)"
pattern=
restore_pattern=false
cleanup() {
    local result=$?
    if "$restore_pattern"; then
        if printf '%s\n' "$pattern" | sudo -n tee /proc/sys/kernel/core_pattern >/dev/null &&
            [[ $(cat /proc/sys/kernel/core_pattern) == "$pattern" ]]; then
            echo 'crash: original runner core routing restored'
        else
            echo 'could not restore original runner core routing' >&2
            result=1
        fi
    fi
    rm -rf -- "$work"
    return "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cc -std=c11 -O2 -Wall -Wextra -Werror "$root/ci/os-context-check.c" -o "$work/os-context-check"
cd "$work"
uname -smr
lscpu | awk -F: '/^Model name:/ { print "CPU:" $2 }'
env -i PATH=/usr/bin:/bin ./os-context-check --check-cpu
if [[ -r /proc/sys/kernel/yama/ptrace_scope ]]; then
    printf 'runner ptrace_scope=%s\n' "$(cat /proc/sys/kernel/yama/ptrace_scope)"
fi
printf 'fixture SHA-256: '
sha256sum ./os-context-check
env -i PATH=/usr/bin:/bin ./os-context-check --signals-debugger

# Send no synthetic process state to the runner's pre-existing collector.
pattern="$(cat /proc/sys/kernel/core_pattern)"
restore_pattern=true
printf '%s\n' 'core.%p' | sudo -n tee /proc/sys/kernel/core_pattern >/dev/null
test "$(cat /proc/sys/kernel/core_pattern)" = 'core.%p'
env -i PATH=/usr/bin:/bin ./os-context-check --crash
if [[ -n "$host" ]]; then
    env -i PATH=/usr/bin:/bin timeout --kill-after=5s 45s \
        python3 -I "$root/ci/check-host-context.py" "$host"
fi
test -z "$(find . -maxdepth 1 -name 'core.*' -print -quit)"
