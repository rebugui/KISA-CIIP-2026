#!/bin/bash
# Count candidate directives in the files reported by Apache.

apache_inspection_executable() {
    local command
    # Debian's wrapper loads its environment. RPM-based apachectl may only manage the service.
    for command in apache2ctl httpd apachectl; do
        command -v "$command" && return 0
    done
    return 1
}

count_apache_directives() {
    local files="$1" directive="$2" line path count total=0 found=0
    local entry='^[[:blank:]]+\(([0-9]+|\*)\)[[:blank:]]+(/[^[:cntrl:]]+)$'
    [[ "${files%%$'\n'*}" == "Included configuration files:" ]] || return 1
    while IFS= read -r line; do
        [[ "$line" == "Included configuration files:" ]] && continue
        [[ "$line" =~ $entry ]] || return 1
        path="${BASH_REMATCH[2]}"
        [[ -f "$path" && -r "$path" ]] || return 1
        count="$(awk -v directive="$directive" 'tolower($0) ~ directive {n++}
                     END {print n+0}' "$path")" || return 1
        total=$((total + count))
        found=1
    done <<< "$files"
    (( found )) || return 1
    printf '%s\n' "$total"
}

scan_apache_directives() {
    local directive="$1" config="${CIIP_APACHE_CONFIG:-}" executable files
    local -a options=(-t -D DUMP_INCLUDES)
    if [[ -n "$config" ]]; then
        [[ "$config" == /* && -f "$config" && -r "$config" ]] && options+=(-f "$config") || options=()
    fi
    if (( ${#options[@]} )); then
        executable="$(apache_inspection_executable)" &&
            files="$(LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" || return 1
        count_apache_directives "$files" "$directive"
    else
        return 1
    fi
}
