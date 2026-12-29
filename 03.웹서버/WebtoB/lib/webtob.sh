#!/bin/bash
source "$SCRIPT_DIR/lib/webtob_native.sh" || return 1

webtob_index_text() {
    LC_ALL=C awk -v keys=OPTIONS -f "$SCRIPT_DIR/lib/webtob_text.awk" "$1" > "$2" || return 1
    LC_ALL=C awk -F '\t' '
        $1=="NODE" && $3=="@" { nodes++ }
        $3=="OPTIONS" && $1 ~ /^(NODE|VHOST|URI|URL|DIRECTORY)$/ {
            if (!$5 || $4 ~ /[^a-zA-Z0-9_,+ \t-]/) exit 1
            n=split(toupper($4),pieces,/[,[:space:]]+/); yes=no=0
            for (i=1;i<=n;i++) {
                token=pieces[i]; sub(/^[-+]/,"",token)
                if (token!="INDEX" && token!="INDEXES" &&
                    !(token=="ALL" && ($1=="NODE" || $1=="VHOST"))) continue
                if (substr(pieces[i],1,1)=="-") no=1; else yes=1
            }
            if (yes && no) exit 1
            if (yes) enabled=1
        }
        END { if (!nodes) exit 1; print enabled+0,0 }
    ' "$2"
}

webtob_limit_text() {
    LC_ALL=C awk -v keys=LIMITREQUESTBODY,MAXDECHUNKSIZE -v section_filter=NODE \
        -f "$SCRIPT_DIR/lib/webtob_text.awk" "$1" > "$2" || return 1
    awk -F '\t' '
        $3=="@" { nodes[$2]=1; next }
        $4 !~ /^[0-9]+$/ || length($4)>19 { exit 1 }
        $3=="LIMITREQUESTBODY" { body[$2]=$4 }
        $3=="MAXDECHUNKSIZE" { chunk[$2]=$4 }
        END {
            if (!length(nodes)) exit 1
            for (node in nodes) print (body[node]+0==0?"UNLIMITED":chunk[node]+0>0?"LIMITED":"UNKNOWN")
        }
    ' "$2"
}

webtob_file_facts() {
    local mode="$1" file="$2" tmp="$3" format
    webtob_snapshot "$file" "$tmp/config" || return 1
    format=$(webtob_format "$file" "$tmp/config") || return 1
    if [[ "$format" != text ]]; then webtob_query "$mode" "$format" "$tmp/config"; return; fi
    case "$mode" in
        index) webtob_index_text "$tmp/config" "$tmp/rows" ;;
        limit) webtob_limit_text "$tmp/config" "$tmp/rows" ;;
        *) return 1 ;;
    esac
}

webtob_policy_query() {
    local -a runner=(env LC_ALL=C)
    if [[ "$1" == hosts || "$1" == logs ]] && declare -F command_exec >/dev/null; then
        runner=(command_exec LC_ALL=C)
    fi
    "${runner[@]}" awk -v mode="$2" -v query="$1" -v external_policy=1 \
        -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$SCRIPT_DIR/lib/webtob_fields.awk" \
        -f "$SCRIPT_DIR/lib/webtob_policy.awk" "$3"
}
webtob_alias_facts() {
    local mode="$1" path="$2" tmp="$3" format
    webtob_snapshot "$path" "$tmp/config" || return 1
    format=$(webtob_format "$path" "$tmp/config")
    if [[ "$format" != text ]]; then webtob_policy_query "$mode" "$format" "$tmp/config"; return; fi
    LC_ALL=C awk -v keys=URI,REALPATH -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" &&
        LC_ALL=C awk -F '\t' -v mode="$mode" '
            $1=="NODE" && $3=="@" {nodes++}
            $1=="ALIAS" && $3=="@" {if (seen[$2]++) exit 1}
            $1=="ALIAS" && $3=="URI" {uri[$2]=$4}
            $1=="ALIAS" && $3=="REALPATH" {paths[$2]=$4}
            END {
                if (!nodes) exit 1
                for (n in seen) {
                    if (uri[n] !~ /^\// || !length(paths[n])) exit 1
                    if (mode=="aliases") print n "\t" uri[n] "\t" paths[n]
                    active=1
                }
                if (mode=="active_alias") print active+0
            }' "$tmp/rows"
}

webtob_handler_facts() {
    local kind="$1" path="$2" tmp="$3" format
    webtob_snapshot "$path" "$tmp/config" || return 1
    format=$(webtob_format "$path" "$tmp/config")
    if [[ "$format" != text ]]; then
        [[ "$kind" == CGI ]] && webtob_policy_query CGI "$format" "$tmp/config"
        return
    fi
    LC_ALL=C awk -v keys=OPTIONS,SVRTYPE,SVGNAME,MAXPROC,FORCEMIMETYPE -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" &&
        LC_ALL=C awk -F '\t' -v kind="$kind" '
          $1=="NODE" && $3=="@" {nodes++}
          ($1=="NODE" || $1=="VHOST") && $3=="@" {scopes++}
          ($1=="NODE" || $1=="VHOST") && $3=="OPTIONS" {
            n=split(toupper($4),values,/[,[:space:]]+/); yes=no=0
            for (i=1;i<=n;i++) {
                name=values[i]; sub(/^[-+]/,"",name)
                if (name==kind || name=="ALL") {if (values[i]~/^-/) no=1; else yes=1}
            }
            if (yes && no) exit 1
            disabled+=no; candidate+=yes; if ($1=="NODE" && no) node_disabled=1
          }
          $1=="SVRGROUP" && $3=="@" {if (groups[$2]++) exit 1}
          $1=="SVRGROUP" && $3=="SVRTYPE" && toupper($4)==kind {handlers[$2]=1; candidate++}
          $1=="SERVER" && $3=="SVGNAME" {servers[$2]=$4}
          $1=="SERVER" && $3=="MAXPROC" {maxproc[$2]=$4}
          ($1=="URI" || $1=="EXT") && $3=="SVRTYPE" && toupper($4)==kind {candidate++}
          $1=="DIRECTORY" && $3=="FORCEMIMETYPE" && kind=="CGI" && toupper($4)==kind {candidate++}
          END {
            if (!nodes) exit 1
            for (s in servers) if (servers[s] in handlers) {
                if (s in maxproc && (maxproc[s] !~ /^[0-9]+$/ || length(maxproc[s])>10)) exit 1
                if (!(s in maxproc) || maxproc[s]+0>0) active=1
            }
            if (kind=="SSI" && disabled) {
              # -SSI on some VHOSTs does not disable the handler for the other scopes.
              if (node_disabled || disabled==scopes) active=0
              if (disabled==scopes) candidate=0
            }
            print active+0,(candidate?1:0)
          }' "$tmp/rows"
}
webtob_handler() (
    local kind="$1" file facts a c checked=0 active=0 candidates=0 partial=0 verdict=MANUAL tmp
    shift 2
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for file in "$@"; do
        if facts=$(webtob_handler_facts "$kind" "$file" "$tmp"); then
            read -r a c <<< "$facts"
            checked=$((checked+1)); active=$((active+a)); candidates=$((candidates+c))
        else partial=$((partial+1)); fi
    done
    if [[ "$kind" == SSI ]] && ((active)); then verdict=VULNERABLE
    elif ((checked && !partial && !candidates)); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "$checked" "$active" "$candidates" "$partial"
)

webtob_route_facts() {
    local mode="$1" path="$2" tmp="$3" format
    webtob_snapshot "$path" "$tmp/config" || return 1
    format=$(webtob_format "$path" "$tmp/config")
    if [[ "$format" != text ]]; then webtob_policy_query routes "$format" "$tmp/config"; return; fi
    LC_ALL=C awk -v keys=PATHPREFIX,SERVERADDRESS -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" &&
        LC_ALL=C awk -F '\t' '
            $1=="NODE" && $3=="@" {nodes++}
            $1=="REVERSE_PROXY" && $3=="@" {if (names[$2]++) exit 1}
            $1=="REVERSE_PROXY" && $3=="PATHPREFIX" {urls[$2]=$4}
            $1=="REVERSE_PROXY" && $3=="SERVERADDRESS" {servers[$2]=$4}
            END {
                if (!nodes) exit 1
                for (n in names) {
                    if (!length(urls[n]) || !length(servers[n]) || (n urls[n] servers[n]) ~ /\|/) exit 1
                    print n "|" urls[n] "|" servers[n]
                }
            }' "$tmp/rows"
}


webtob_methods() (
    local file format states state disabled=0 enabled=0 unknown=0 verdict=MANUAL tmp
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for file in "$@"; do
        if ! webtob_snapshot "$file" "$tmp/config"; then unknown=$((unknown+1)); continue; fi
        format=$(webtob_format "$file" "$tmp/config")
        if [[ "$format" == text ]]; then
            if ! LC_ALL=C awk -v keys=METHOD,METHODEXCEPT,ACCESSNAME -f "$SCRIPT_DIR/lib/webtob_text.awk" "$tmp/config" > "$tmp/rows" ||
               ! states=$(LC_ALL=C awk -F '\t' -f "$SCRIPT_DIR/lib/webtob_methods.awk" "$tmp/rows"); then unknown=$((unknown+1)); continue; fi
        elif ! states=$(webtob_policy_query methods "$format" "$tmp/config"); then unknown=$((unknown+1)); continue; fi
        while IFS= read -r state; do
            case "$state" in
                DISABLED) disabled=$((disabled+1));;
                ENABLED) enabled=$((enabled+1));;
                *) unknown=$((unknown+1));;
            esac
        done <<< "$states"
    done
    if ((enabled)); then verdict=VULNERABLE; elif ((disabled && !unknown)); then verdict=GOOD; fi
    printf '%s %d %d %d\n' "$verdict" "$disabled" "$enabled" "$unknown"
)

# Existence checks only: what else is served that the reviewed evidence does not cover.
webtob_collect() {
    if declare -F command_exec >/dev/null; then
        command_exec LC_ALL=C "$@"
    else
        LC_ALL=C "$@"
    fi
}

webtob_running_present() {
    local processes pattern='^(([^[:blank:]]*/)?(wsm|htl|hth[0-9]*|webtob)([[:blank:]]|$)|WebtoB[[:blank:]]+Engine-[0-9]+)'
    source "$SCRIPT_DIR/lib/web_service_state.sh" || return 0
    processes="$(ciip_web_ps WebtoB presence "$pattern" 2>/dev/null)" || return 0
    grep -Eq "$pattern" <<< "$processes"
}

# 0 when CIIP_WEBTOB_CONFIG has several virtual hosts, or they cannot be checked.
webtob_other_hosts() {
    local config="${CIIP_WEBTOB_CONFIG:-}" supplied="${1:-1}" rows count
    # A declared instance is the operator's statement of the reviewed scope.
    [[ -z "${CIIP_WEB_INSTANCE:-}" ]] || return 1
    if [[ -z "$config" ]]; then webtob_running_present; return; fi
    local format
    format="$(webtob_format "$config" "$config" 2>/dev/null)" || return 0
    if [[ "$format" != text ]]; then
        count="$(webtob_policy_query hosts "$format" "$config" 2>/dev/null)" && [[ "$count" =~ ^[0-9]+$ ]] || return 0
        (( count > 1 && count > supplied ))
        return
    fi
    rows="$(webtob_collect awk -v keys=HOSTNAME -v section_filter=VHOST -f "$SCRIPT_DIR/lib/webtob_text.awk" "$config" 2>/dev/null)" || return 0
    count="$(awk -F '\t' '$3=="@" {n++} END {print n+0}' <<< "$rows")"
    (( count > 1 && count > supplied ))
}

web_main_config_missing() {
    local config="${CIIP_WEBTOB_CONFIG:-}" path other found
    for path in "$@"; do
        other="$config"
        [[ -n "$other" ]] || other="${path%/*}/http.m"
        [[ -e "$other" ]] || continue
        found=0
        for path in "$@"; do [[ "$path" -ef "$other" ]] && found=1; done
        (( found )) || return 0
    done
    return 1
}

webtob_log_directory() (
    source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
    ciip_web_directory "$1" logical 2>/dev/null
)

web_log_other_targets() {
    local config="${CIIP_WEBTOB_CONFIG:-}" rows value parent known
    if [[ -z "$config" ]]; then webtob_running_present; return; fi
    local format
    format="$(webtob_format "$config" "$config" 2>/dev/null)" || return 0
    if [[ "$format" != text ]]; then
        ! webtob_policy_query logs "$format" "$config" >/dev/null 2>&1
        return
    fi
    rows="$(webtob_collect awk -v keys=FILENAME -v section_filter=LOGGING -f "$SCRIPT_DIR/lib/webtob_text.awk" "$config" 2>/dev/null)" || return 0
    while IFS= read -r value; do
        [[ -n "$value" ]] || continue
        [[ "$value" == /* ]] || return 0
        value="$(webtob_log_directory "${value%/*}")" || return 0
        known=0
        for parent in "$@"; do
            parent="$(webtob_log_directory "$parent")" || continue
            [[ "$value" == "$parent" || "$value" == "$parent/"* ]] && known=1
        done
        (( known )) || return 0
    done < <(awk -F '\t' '$3=="FILENAME" {print $4}' <<< "$rows")
    return 1
}
