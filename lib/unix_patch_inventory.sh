#!/bin/bash

append_unix_patch_evidence() {
    local query="$*" output
    command_executed+="; $query"
    command_result+=$'\n'"[$query]"$'\n'
    if output=$(LC_ALL=C "$@" 2>/dev/null); then
        if [[ -n "$output" ]]; then
            command_result+="$(printf '%s\n' "$output" | sed -n '1,20p')"
        else
            command_result+="출력 없음"
        fi
    else
        command_result+="조회 불가"
    fi
}
