#!/bin/bash
source "$SCRIPT_DIR/lib/webtob_native.sh" || return 1

webtob_index_text() {
    webtob_text OPTIONS "" "$1" > "$2" || return 1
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
    webtob_text LIMITREQUESTBODY,MAXDECHUNKSIZE NODE "$1" > "$2" || return 1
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
    "${runner[@]}" awk -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$SCRIPT_DIR/lib/webtob_fields.awk" \
        -f "$SCRIPT_DIR/lib/webtob_policy.awk" "mode=$2" "query=$1" external_policy=1 "$3"
}
webtob_alias_facts() {
    local mode="$1" path="$2" tmp="$3" format
    webtob_snapshot "$path" "$tmp/config" || return 1
    format=$(webtob_format "$path" "$tmp/config")
    if [[ "$format" != text ]]; then webtob_policy_query "$mode" "$format" "$tmp/config"; return; fi
    webtob_text URI,REALPATH "" "$tmp/config" > "$tmp/rows" &&
        LC_ALL=C CIIP_ALIAS_MODE="$mode" awk -F '\t' '
            BEGIN { mode=ENVIRON["CIIP_ALIAS_MODE"] }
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
    webtob_text OPTIONS,SVRTYPE,SVGNAME,MAXPROC,FORCEMIMETYPE "" "$tmp/config" > "$tmp/rows" &&
        LC_ALL=C CIIP_HANDLER_KIND="$kind" awk -F '\t' '
            BEGIN { kind=ENVIRON["CIIP_HANDLER_KIND"] }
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
# Read only the snapshot and selected fields already used by the check.
webtob_config_details() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local kind="$1" path="$2" dir="$3" format lines line
    format=$(webtob_format "$path" "$dir/config") || format=""
    if [[ "$format" == text ]]; then
        lines=$(LC_ALL=C awk -F '\t' '
            $1=="NODE" && $3=="@" { nodes[++nn]=$2 }
            $1=="NODE" && $3=="LIMITREQUESTBODY" { body[$2]=$4 }
            $1=="NODE" && $3=="MAXDECHUNKSIZE" { chunk[$2]=$4 }
            $1=="ALIAS" && $3=="@" { aliases[++na]=$2 }
            $1=="ALIAS" && $3=="URI" { uri[$2]=$4 }
            $1=="ALIAS" && $3=="REALPATH" { path[$2]=$4 }
            $1=="SVRGROUP" && $3=="SVRTYPE" && toupper($4)==kind { groups[++ng]=$2 }
            $1=="SERVER" && $3=="SVGNAME" { servers[$4]=servers[$4] (length(servers[$4])?", ":"") $2 }
            kind=="CGI" || kind=="SSI" {
                if (($1=="URI" || $1=="EXT") && $3=="SVRTYPE" && toupper($4)==kind)
                    print $1 " " $2 ", SvrType=" $4
                if ($1=="DIRECTORY" && kind=="CGI" && $3=="FORCEMIMETYPE" && toupper($4)==kind)
                    print $1 " " $2 ", ForceMimeType=" $4
                if (($1=="NODE" || $1=="VHOST") && $3=="OPTIONS") {
                    size=split(toupper($4),opts,/[,[:space:]]+/)
                    for (i=1;i<=size;i++) {
                        sub(/^[-+]/,"",opts[i])
                        if (opts[i]==kind || opts[i]=="ALL") { print $1 " " $2 ", Options=" $4; break }
                    }
                }
            }
            kind=="methods" && $1~/^(NODE|VHOST|ACCESS)$/ && $3~/^(METHOD|METHODEXCEPT)$/ {
                print $1 " " $2 ", " ($3=="METHOD"?"Method":"MethodExcept") "=" $4
            }
            END {
                if (kind=="limit") for (i=1;i<=nn;i++) {
                    n=nodes[i]
                    print "NODE " n ", LimitRequestBody=" ((n in body)?body[n]:"미지정") ", MaxDechunkSize=" ((n in chunk)?chunk[n]:"미지정")
                }
                if (kind=="alias") for (i=1;i<=na;i++) {
                    n=aliases[i]; print "별칭 " n ": " uri[n] " → 실제 경로: " path[n]
                }
                for (i=1;i<=ng;i++) {
                    n=groups[i]; print kind " 그룹 " n ", 서버: " ((n in servers)?servers[n]:"연결 없음")
                }
            }' "kind=$kind" "$dir/rows") || lines="설정 상세 확인 불가"
    elif [[ "$format" == json || "$format" == yaml ]]; then
        lines=$(webtob_policy_query "display_$kind" "$format" "$dir/config") || lines="설정 상세 확인 불가"
    else
        lines="설정 상세 확인 불가"
    fi
    [[ -n "$lines" ]] || return 0
    while IFS= read -r line; do
        webtob_input_note "$path" "${line//[[:cntrl:]]/?}"
    done <<< "$lines"
}

webtob_handler() (
    local details="" connection declaration
    local kind="$1" file facts a c checked=0 active=0 candidates=0 partial=0 verdict=MANUAL tmp
    shift 2
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for file in "$@"; do
        if facts=$(webtob_handler_facts "$kind" "$file" "$tmp"); then
            read -r a c <<< "$facts"
            checked=$((checked+1)); active=$((active+a)); candidates=$((candidates+c))
            connection=없음; declaration=없음
            if (( a )); then connection=있음; fi
            if (( c )); then declaration=있음; fi
            webtob_input_note "$file" "$kind 처리 서버 연결 $connection, 관련 선언 $declaration"
            webtob_config_details "$kind" "$file" "$tmp"
        else
            partial=$((partial+1)); webtob_input_note "$file" ""
        fi
    done
    if [[ "$kind" == SSI ]] && ((active)); then verdict=VULNERABLE
    elif ((checked && !partial && !candidates)); then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$checked" "$active" "$candidates" "$partial" "$details"
)

webtob_route_facts() {
    local mode="$1" path="$2" tmp="$3" format
    webtob_snapshot "$path" "$tmp/config" || return 1
    format=$(webtob_format "$path" "$tmp/config")
    if [[ "$format" != text ]]; then webtob_policy_query routes "$format" "$tmp/config"; return; fi
    webtob_text PATHPREFIX,SERVERADDRESS "" "$tmp/config" > "$tmp/rows" &&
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
    local details=""
    local file format states state disabled=0 enabled=0 unknown=0 verdict=MANUAL tmp
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for file in "$@"; do
        if ! webtob_snapshot "$file" "$tmp/config"; then
            unknown=$((unknown+1)); webtob_input_note "$file" ""; continue
        fi
        format=$(webtob_format "$file" "$tmp/config")
        if [[ "$format" == text ]]; then
            if ! webtob_text METHOD,METHODEXCEPT,ACCESSNAME "" "$tmp/config" > "$tmp/rows" ||
               ! states=$(LC_ALL=C awk -F '\t' -f "$SCRIPT_DIR/lib/webtob_methods.awk" "$tmp/rows"); then
                unknown=$((unknown+1)); webtob_input_note "$file" "메서드 해석 불가"; continue
            fi
        elif ! states=$(webtob_policy_query methods "$format" "$tmp/config"); then
            unknown=$((unknown+1)); webtob_input_note "$file" "메서드 해석 불가"; continue
        fi
        webtob_config_details methods "$file" "$tmp"
        while IFS= read -r state; do
            case "$state" in
                DISABLED) disabled=$((disabled+1));;
                ENABLED) enabled=$((enabled+1)); webtob_input_note "$file" "WebDAV 메서드 허용" ;;
                *) unknown=$((unknown+1)); webtob_input_note "$file" "WebDAV 설정 확인 불가" ;;
            esac
        done <<< "$states"
    done
    if ((enabled)); then verdict=VULNERABLE; elif ((disabled && !unknown)); then verdict=GOOD; fi
    printf '%s %d %d %d%s\n' "$verdict" "$disabled" "$enabled" "$unknown" "$details"
)

# Existence checks only: what else is served that the reviewed evidence does not cover.
webtob_collect() {
    if declare -F command_exec >/dev/null; then
        command_exec LC_ALL=C "$@"
    else
        env LC_ALL=C "$@"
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
    rows="$(webtob_collect CIIP_WEBTOB_KEYS=HOSTNAME CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$config" 2>/dev/null)" || return 0
    count="$(awk -F '\t' '($1=="NODE" || $1=="VHOST") && $3=="@" {n++} END {print n+0}' <<< "$rows")"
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

# True when the reviewed http.m is the one WebtoB 5 reads from WEBTOBDIR, not a copy.
webtob_installed_config() {
    local base="${WEBTOBDIR:-}" other
    base="${base%/}"
    [[ "$base" == /* && -f "$base/config/http.m" && "${CIIP_WEBTOB_CONFIG:-}" -ef "$base/config/http.m" ]] || return 1
    for other in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}"; do
        [[ -z "$other" || "$other" -ef "$base" ]] || return 1
    done
}

# True when a NODE names another installation folder than WEBTOBDIR. Its relative paths start there.
webtob_other_install() {
    local dir
    while IFS= read -r dir; do
        [[ -z "$dir" || "$dir" -ef "${WEBTOBDIR%/}" ]] || return 0
    done < <(awk -F '\t' '$1=="NODE" && $3=="WEBTOBDIR" {print $4}' <<< "$1")
    return 1
}

# Prints every DOCROOT of the installed http.m as an absolute path. Returns 2 with several NODEs.
webtob_installed_roots() {
    local base="${WEBTOBDIR%/}" rows
    rows="$(webtob_collect CIIP_WEBTOB_KEYS=DOCROOT,WEBTOBDIR CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$base/config/http.m" 2>/dev/null)" || return 1
    ! webtob_other_install "$rows" || return 1
    LC_ALL=C CIIP_WEB_ROOT="$base" awk -F '\t' '
        BEGIN { base=ENVIRON["CIIP_WEB_ROOT"] }
        function add(path) {
            if (path !~ /^\//) path=base "/" path
            while (path ~ /.\/[.]?$/) sub(/\/[.]?$/,"",path)
            if (!seen[path]++) print path
        }
        $1=="NODE" && $3=="@" { if (!nodes[$2]++) total++ }
        ($1=="NODE" || $1=="VHOST") && $3=="DOCROOT" { if ($1=="NODE") set[$2]=1; add($4) }
        END { for (n in nodes) if (!(n in set)) add("docs"); exit !total ? 1 : total>1 ? 2 : 0 }' <<< "$rows"
}

# Lists settings that can serve folders outside DOCROOT. An ALIAS is judged on its own.
webtob_linked_paths() {
    webtob_text USERDIR,SCRIPTLOC,ICONDIR,REALPATH "" "$1" | LC_ALL=C awk -F '\t' '
        $1=="DIRECTORY" && $3=="@" { print $6 "행: DIRECTORY " $2 }
        $1!="ALIAS" && $3!="@" { print $6 "행: " $1 " " $2 ", " $3 "=" $4 }'
}

webtob_physical_directory() (
    source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
    ciip_web_directory "$1" physical 2>/dev/null
)

# Sets webtob_log_dirs from the installed http.m. Only log folders inside WEBTOBDIR are
# scanned, because a shared folder such as /var/log also holds logs of other services.
webtob_find_logs() {
    local base="${WEBTOBDIR%/}" root rows value path rest known dir shown found="" excluded=""
    local log_name='(^|[^A-Za-z])[Ll][Oo][Gg]([Ss]|[Ff][Ii][Ll][Ee][Ss]?)?([^A-Za-z]|$)'
    webtob_log_dirs=()
    [[ ! -d "$base/log" ]] || webtob_log_dirs+=("$base/log")
    root="$(webtob_physical_directory "$base")" || root=""
    if [[ "$(webtob_format "$base/config/http.m" "$base/config/http.m" 2>/dev/null)" == text ]] &&
        rows="$(webtob_collect CIIP_WEBTOB_KEYS=FILENAME,WEBTOBDIR CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$base/config/http.m" 2>/dev/null)"; then
        rest="$(awk -F '\t' '
            $1=="NODE" && $3=="@" {nodes++}
            $1=="LOGGING" && $3=="@" {logs++}
            $1=="LOGGING" && $3=="FILENAME" && $4!="" {files++}
            END {
                if (!logs) print "  - LOGGING 설정 없음: 로그 경로 확인 불가"
                else if (logs!=files) print "  - FILENAME이 없는 LOGGING 설정: 로그 경로 확인 불가"
                if (nodes>1) print "  - 여러 NODE: 다른 서버의 로그는 그 서버에서 확인해야 함"
            }' <<< "$rows")"
        if [[ -n "$rest" ]]; then
            web_log_config_incomplete=1
            excluded+=$'\n'"$rest"
        fi
        if webtob_other_install "$rows"; then
            web_log_config_incomplete=1
            excluded+=$'\n  - NODE의 WEBTOBDIR이 환경 변수와 다름: 그 설치 폴더의 로그는 확인 불가'
        fi
        while IFS= read -r value; do
            [[ -n "$value" ]] || continue
            path="$value"
            [[ "$path" == /* ]] || path="$base/$path"
            path="${path%/*}"
            rest=""
            if [[ -n "$root" ]] && dir="$(webtob_physical_directory "$path")"; then rest="${dir#"$root"/}"; fi
            # Names such as blog, catalog or login are not log folders.
            if [[ -z "$rest" || "$rest" == "$dir" || ! "${rest%%/*}" =~ $log_name ]]; then
                web_log_config_incomplete=1
                ciip_display_name shown "$value"
                excluded+=$'\n'"  - $shown"
                continue
            fi
            known=0
            for dir in ${webtob_log_dirs[@]+"${webtob_log_dirs[@]}"}; do
                [[ "$path" != "$dir" && "$path" != "$dir/"* ]] || known=1
            done
            (( known )) || webtob_log_dirs+=("$path")
        done < <(awk -F '\t' '$1=="LOGGING" && $3=="FILENAME" {print $4}' <<< "$rows")
    else
        web_log_config_incomplete=1
        excluded+=$'\n  - http.m의 로그 설정: 확인 불가'
    fi
    for dir in ${webtob_log_dirs[@]+"${webtob_log_dirs[@]}"}; do
        ciip_display_name shown "$dir"
        found+=$'\n'"  - $shown"
    done
    [[ -z "$found" ]] || web_log_config_evidence="- 자동으로 찾은 로그 폴더:$found"
    [[ -z "$excluded" ]] ||
        web_log_config_evidence+="${web_log_config_evidence:+$'\n'}- 자동으로 점검하지 않은 http.m 로그 대상:$excluded"
}

webtob_log_directory() (
    source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
    ciip_web_directory "$1" logical 2>/dev/null
)

web_log_other_targets() {
    local config="${CIIP_WEBTOB_CONFIG:-}" rows value target parent known missing=1
    if [[ -z "$config" ]]; then
        webtob_running_present || return 1
        web_log_review_note "실행 중인 WebtoB의 로그 설정 확인 불가" "http.m 미지정"
        return 0
    fi
    local format
    if ! format="$(webtob_format "$config" "$config" 2>/dev/null)"; then
        web_log_review_note "로그 설정 확인 불가" "$config"
        return 0
    fi
    if [[ "$format" != text ]]; then
        ! webtob_policy_query logs "$format" "$config" >/dev/null 2>&1 || return 1
        web_log_review_note "로그 설정 확인 불가" "$config"
        return 0
    fi
    if ! rows="$(webtob_collect CIIP_WEBTOB_KEYS=FILENAME CIIP_WEBTOB_SECTION=LOGGING awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$config" 2>/dev/null)"; then
        web_log_review_note "로그 설정 확인 불가" "$config"
        return 0
    fi
    while IFS= read -r target; do
        [[ -n "$target" ]] || continue
        if [[ "$target" != /* ]]; then
            missing=0; web_log_review_note "절대 경로가 아닌 로그 대상" "$target"
            continue
        fi
        if ! value="$(webtob_log_directory "${target%/*}")"; then
            missing=0; web_log_missing_note "$target"
            continue
        fi
        known=0
        for parent in "$@"; do
            parent="$(webtob_log_directory "$parent")" || continue
            [[ "$value" == "$parent" || "$value" == "$parent/"* ]] && known=1
        done
        (( known )) || { missing=0; web_log_missing_note "$target"; }
    done < <(awk -F '\t' '$3=="FILENAME" {print $4}' <<< "$rows")
    return "$missing"
}

webtob_rewrite_states() {
    local rows="$1" base="$2" value path state seen=$'\n'
    while IFS= read -r value; do
        [[ -n "$value" && "$seen" != *$'\n'"$value"$'\n'* ]] || continue
        seen+="$value"$'\n'; state=unknown; path="$value"
        [[ "$path" == /* ]] || path="${base%/}/$path"
        if [[ "$path" == /* && -f "$path" && -r "$path" ]]; then
            state="$(webtob_collect awk -f "$SCRIPT_DIR/lib/webtob_rewrite.awk" "$path" 2>/dev/null)" || state=unknown
        fi
        printf '%s=%s\n' "$state" "$value"
    done < <(awk -F '\t' '$3=="URLREWRITECONFIG" {print $4}' <<< "$rows")
}

# Sets host_verdict and host_details from the NODE and VHOST settings of CIIP_WEBTOB_CONFIG.
webtob_host_setting() {
    local shown_config
    local scope="$1" codes="${2:-404 500}" config="${CIIP_WEBTOB_CONFIG:-}" format rows base states="" scan
    host_verdict=MANUAL host_details=""
    if [[ -z "$config" ]]; then host_details=$'\n- http.m 설정: 미지정 (CIIP_WEBTOB_CONFIG 또는 WEBTOBDIR)'; return; fi
    format="$(webtob_format "$config" "$config" 2>/dev/null)" || format=""
    ciip_display_name shown_config "$config"
    if [[ "$format" != text ]]; then
        host_details=$'\n'"- $shown_config: 읽을 수 없거나 http.m 형식이 아님"; return
    fi
    if ! rows="$(webtob_collect CIIP_WEBTOB_KEYS=SERVERTOKENS,ERRORDOCUMENT,STATUS,URL,SSLFLAG,URLREWRITE,URLREWRITECONFIG,WEBTOBDIR,PORT,LISTEN \
        CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$config" 2>/dev/null)"; then
        host_details=$'\n'"- $shown_config: 설정 해석 불가"; return
    fi
    if [[ "$scope" == redirect ]]; then
        # Relative paths belong to one NODE. Several installations cannot be told apart here.
        base="$(awk -F '\t' '$1=="NODE" && $3=="@" {n++} $1=="NODE" && $3=="WEBTOBDIR" {d=$4} END {if (n==1) print d}' <<< "$rows")"
        states="$(webtob_rewrite_states "$rows" "$base")"
    fi
    if ! scan="$(LC_ALL=C CIIP_WEBTOB_SCOPE="$scope" CIIP_WEBTOB_CODES="$codes" CIIP_WEBTOB_STATES="$states" \
        awk -f "$SCRIPT_DIR/lib/webtob_hosts.awk" <<< "$rows")"; then
        host_details=$'\n'"- $shown_config: NODE 설정 확인 불가"; return
    fi
    host_verdict="${scan##*$'\t'}"
    host_details=$'\n'"- 설정 파일: $shown_config"$'\n'"${scan%$'\n'*}"
}

# Combine the file settings with a judged response, as the other web servers do.
# host_basis: file when the settings decide the result, conflict when the response disagrees.
webtob_with_response() {
    local response="$1" supplied="$2"
    host_basis=""
    if [[ "$response" == VULNERABLE ]]; then result=VULNERABLE
    elif [[ "$host_verdict" == VULNERABLE && "$response" == GOOD ]]; then result=MANUAL host_basis=conflict
    elif [[ "$host_verdict" == VULNERABLE ]]; then result=VULNERABLE host_basis="file"
    elif [[ "$host_verdict" == GOOD && -z "$supplied" ]]; then result=GOOD host_basis="file"
    else result="$response"; fi
    case "$result" in GOOD) status="양호" ;; VULNERABLE) status="취약" ;; *) result=MANUAL status="수동진단" ;; esac
}

# True when a NODE sets LimitRequestBody to 0. An absent setting is not a decision to allow any size.
webtob_upload_unlimited() {
    local file
    for file in "$@"; do
        [[ -f "$file" && -r "$file" && "$(webtob_format "$file" "$file" 2>/dev/null)" == text ]] || continue
        webtob_text LIMITREQUESTBODY NODE "$file" 2>/dev/null |
            awk -F '\t' '$3=="LIMITREQUESTBODY" && $4 ~ /^0+$/ {found=1} END {exit !found}' && return 0
    done
    return 1
}
