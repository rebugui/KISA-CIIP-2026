#!/bin/bash
# Inspect a path and its lexical and resolved parent directories.
# Caller provides the trusted Oracle owner, path list and counters.

check_path_mode() {
    local path="$1" metadata mode owner prior key
    key="$(realpath "$path" 2>/dev/null)" || key="$path"
    for prior in ${checked_paths[@]+"${checked_paths[@]}"}; do
        [[ "$prior" != "$key" ]] || return 0
    done
    checked_paths+=("$key")
    if ! metadata="$(stat -Lc '%a %u' -- "$path" 2>/dev/null ||
                     stat -Lf '%Op %u' "$path" 2>/dev/null)" ||
       [[ ! "$metadata" =~ ^([0-7]{1,6})[[:blank:]]([0-9]+)$ ]]; then
        uncertain=$((uncertain + 1))
        return
    fi
    mode=$((8#${BASH_REMATCH[1]} & 07777))
    owner="${BASH_REMATCH[2]}"
    checked=$((checked + 1))
    # Directory entries require both write and search access to modify.
    if { [[ -d "$path" ]] && (( (mode & 01003) == 0003 )); } ||
       { [[ ! -d "$path" ]] && (( mode & 0002 )); }; then
        writable=$((writable + 1))
    elif (( mode & 0022 )) || [[ "$owner" != 0 && "$owner" != "$oracle_owner" ]]; then
        uncertain=$((uncertain + 1))
    fi
}

check_path() {
    local path="$1" resolved parent
    if [[ "$path" != /* || "$path" =~ [[:cntrl:]] ]] ||
       ! resolved="$(realpath "$path" 2>/dev/null)" || [[ ! -e "$resolved" ]]; then
        uncertain=$((uncertain + 1))
        return
    fi
    check_path_mode "$resolved"
    for parent in "${path%/*}" "${resolved%/*}"; do
        while [[ -n "$parent" ]]; do
            check_path_mode "$parent"
            parent="${parent%/*}"
        done
    done
}
