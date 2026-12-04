#!/bin/bash

# Successful inspections finish without signalling another process.
ciip_bounded_check() (
    local seconds="$1" child start
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout -s KILL "$seconds" "$@"
        return $?
    fi

    # This subshell owns one job, identified by Bash even without a tty.
    set -m
    "$@" &
    child=$!
    start=$SECONDS
    while kill -0 "$child" 2>/dev/null; do
        if (( SECONDS - start >= seconds )); then
            kill -KILL %+ 2>/dev/null || :
            wait "$child" 2>/dev/null || :
            return 137
        fi
        sleep 0.1 2>/dev/null || sleep 1
    done
    wait "$child"
)
