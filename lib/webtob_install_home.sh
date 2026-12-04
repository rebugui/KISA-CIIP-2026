#!/bin/bash
# Select one WebtoB installation before collecting installation-scoped evidence.

webtob_install_home() {
    local home="" candidate
    for candidate in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}" "${WEBTOBDIR:-}"; do
        [[ -n "$candidate" ]] || continue
        candidate="${candidate%/}"
        candidate="${candidate:-/}"
        if [[ -n "$home" && "$home" != "$candidate" ]]; then
            return 1
        fi
        home="$candidate"
    done
    printf '%s' "$home"
}
