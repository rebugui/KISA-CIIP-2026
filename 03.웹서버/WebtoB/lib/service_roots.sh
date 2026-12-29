#!/bin/bash
web_resolve_directory() {
    local path="$1" install="$2"
    [[ -n "$path" && "$path" != *'$'* && "$path" != *'%'* && "$path" != *[[:cntrl:]]* ]] || return 1
    if [[ "$path" != /* ]]; then [[ -n "$install" ]] || return 1; path="$install/$path"; fi
    (
        if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
            source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
            ciip_web_directory "$path" physical
        else
            cd -P -- "$path" && pwd
        fi
    ) 2>/dev/null
}

web_service_roots() (
    local product="$1" install="" tmp file root path allowed match checked=0 violations=0 partial=0 verdict=MANUAL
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
        : > "$tmp/aliases"
        if declare -F webtob_format >/dev/null && [[ "$(webtob_format "$file" "$tmp/config")" != text ]]; then
            webtob_query roots "$(webtob_format "$file" "$tmp/config")" "$tmp/config" > "$tmp/roots" || { partial=$((partial+1)); continue; }
            if ! grep -q '"\{0,1\}alias' "$tmp/config"; then : > "$tmp/aliases"
            elif [[ -f "$SCRIPT_DIR/lib/webtob_policy.awk" ]] &&
                LC_ALL=C awk -v mode="$(webtob_format "$file" "$tmp/config")" -v query=aliases -v external_policy=1 \
                    -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$SCRIPT_DIR/lib/webtob_fields.awk" \
                    -f "$SCRIPT_DIR/lib/webtob_policy.awk" "$tmp/config" > "$tmp/rows"; then
                cut -f3 "$tmp/rows" > "$tmp/aliases"
            else partial=$((partial+1)); fi
        elif ! LC_ALL=C awk -v keys=DOCROOT,REALPATH -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" ||
           ! awk -F '\t' -v product="$product" -v aliases="$tmp/aliases" '
                $1=="NODE" && $3=="@" { nodes[$2]=1 }
                $1=="NODE" && $3=="DOCROOT" { roots[$2]=$4 }
                $1=="VHOST" && $3=="DOCROOT" { print $4 }
                $1=="ALIAS" && $3=="REALPATH" { print $4 > aliases }
                END {
                    if (!length(nodes)) exit 1
                    for (n in nodes) print (n in roots ? roots[n] : (product=="WebtoB"?"docs":""))
                }' "$tmp/rows" > "$tmp/roots"; then partial=$((partial+1)); continue; fi
        while IFS= read -r root; do
            path=$(web_resolve_directory "$root" "$install") || { partial=$((partial+1)); continue; }
            checked=$((checked+1))
            [[ -z "${CIIP_ROOT_LIST:-}" ]] || printf '%s\n' "$path" >> "$CIIP_ROOT_LIST"
            if [[ "$path" == / || ( -n "$install" && ( "$path" == "$install/docs" || "$path" == "$install/docs/"* ) ) ]]; then
                violations=$((violations+1))
            elif [[ -z "$install" || ! -s "$tmp/approved" ]]; then partial=$((partial+1))
            elif ! grep -Fxq -- "$path" "$tmp/approved"; then violations=$((violations+1)); fi
        done < "$tmp/roots"
        # An alias outside the approved roots needs review of whether it is needed.
        while IFS= read -r root; do
            path=$(web_resolve_directory "$root" "$install") || { partial=$((partial+1)); continue; }
            match=0
            while IFS= read -r allowed; do
                if [[ "$path" == "$allowed" || "$path" == "${allowed%/}/"* ]]; then match=1; fi
            done < "$tmp/approved"
            ((match)) || partial=$((partial+1))
        done < "$tmp/aliases"
    done
    if ((violations)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d\n' "$verdict" "$checked" "$violations" "$partial"
)
