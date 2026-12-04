#!/bin/bash
web_resolve_directory() {
    local path="$1" install="$2"
    [[ -n "$path" && "$path" != *'$'* && "$path" != *'%'* && "$path" != *[[:cntrl:]]* ]] || return 1
    if [[ "$path" != /* ]]; then [[ -n "$install" ]] || return 1; path="$install/$path"; fi
    (cd -P -- "$path" && pwd) 2>/dev/null
}

web_service_roots() (
    local product="$1" install="" tmp file root path checked=0 violations=0 partial=0 verdict=MANUAL
    local -a configs=() approved=()
    shift
    while (( $# )); do
        case "$1" in
            --install-root) (( $#>=2 )) || return 1; install="$2"; shift 2 ;;
            --approved-root) (( $#>=2 )) || return 1; approved+=("$2"); shift 2 ;;
            --*) return 1 ;;
            *) configs+=("$1"); shift ;;
        esac
    done
    if [[ -z "$install" && "$product" == JEUS ]]; then
        install="${JEUS_WSDIR:-${JEUS_HOME:+$JEUS_HOME/webserver}}"
    elif [[ -z "$install" ]]; then
        for path in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}" "${WEBTOBDIR:-}"; do
            [[ -n "$path" ]] || continue
            if [[ -n "$install" && "$install" != "$path" ]]; then echo 'MANUAL 0 0 1'; return; fi
            install="$path"
        done
    fi
    if [[ -n "$install" ]]; then install=$(web_resolve_directory "$install" "") || { echo 'MANUAL 0 0 1'; return; }; fi
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    : > "$tmp/approved"
    for path in ${approved[@]+"${approved[@]}"}; do
        web_resolve_directory "$path" "" >> "$tmp/approved" || { echo 'MANUAL 0 0 1'; return; }
    done
    for file in ${configs[@]+"${configs[@]}"}; do
        if ! webtob_snapshot "$file" "$tmp/config"; then partial=$((partial+1)); continue; fi
        if declare -F webtob_format >/dev/null && [[ "$(webtob_format "$file" "$tmp/config")" != text ]]; then
            webtob_query roots "$(webtob_format "$file" "$tmp/config")" "$tmp/config" > "$tmp/roots" || { partial=$((partial+1)); continue; }
        elif ! LC_ALL=C awk -v keys=DOCROOT -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" ||
           ! awk -F '\t' -v product="$product" '
                $1=="NODE" && $3=="@" { nodes[$2]=1 }
                $1=="NODE" && $3=="DOCROOT" { roots[$2]=$4 }
                $1=="VHOST" && $3=="DOCROOT" { print $4 }
                END {
                    if (!length(nodes)) exit 1
                    for (n in nodes) print (n in roots ? roots[n] : (product=="WebtoB"?"docs":""))
                }' "$tmp/rows" > "$tmp/roots"; then partial=$((partial+1)); continue; fi
        while IFS= read -r root; do
            path=$(web_resolve_directory "$root" "$install") || { partial=$((partial+1)); continue; }
            checked=$((checked+1))
            if [[ "$path" == / || ( -n "$install" && ( "$path" == "$install/docs" || "$path" == "$install/docs/"* ) ) ]]; then
                violations=$((violations+1))
            elif [[ -z "$install" || ! -s "$tmp/approved" ]]; then partial=$((partial+1))
            elif ! grep -Fxq -- "$path" "$tmp/approved"; then violations=$((violations+1)); fi
        done < "$tmp/roots"
    done
    if ((violations)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d\n' "$verdict" "$checked" "$violations" "$partial"
)
