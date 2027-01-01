#!/bin/sh
# Each stack scenario needs a fresh process. Do not retain core images.
set -eu
ulimit -c 0
run_one() {
    output=$(cargo test --quiet --locked --offline --release "$@" -- --ignored --exact --nocapture --test-threads=1) || {
        printf '%s\n' "$output" >&2
        exit 1
    }
    printf '%s\n' "$output"
    printf '%s\n' "$output" | grep -Fq 'test result: ok. 1 passed'
}

run_one -p usg-iped --bin usg-iped config::session::tests::acceptance::maximum_reservation
for profile in pure hybrid; do
    echo "profile=$profile"
    export IKE_STACK_PROFILE="$profile"
    run_one -p usg-ipe --test tunnel stack_budget::resident_stack
    for check in hybrid:640 child:256 ike:192; do
        export IKE_STACK_PHASE="${check%:*}"
        export IKE_STACK_BYTES=$((${check#*:} * 1024))
        run_one -p usg-ipe --test tunnel stack_budget::guarded_stack_budget
    done
done
