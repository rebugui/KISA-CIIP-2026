#!/bin/bash
source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || return 1
source "$SCRIPT_DIR/lib/account_sources.sh" || return 1

# Only retain build paths. Never log the contents of a configuration or -g.
nginx_paths() {
    local shown=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        shown="nginx -V 2>&1 | LC_ALL=C awk $(command_quote "$nginx_build_filter")"
    fi
    ciip_web_output "$shown" nginx_print_build
}
nginx_build_filter='/^configure arguments:/ {for(i=1;i<=NF;i++) if ($i ~ /^--(prefix|conf-path|http-log-path|error-log-path)=/) print $i}'
nginx_print_build() {
    nginx -V 2>&1 | LC_ALL=C awk "$nginx_build_filter"
}

nginx_note() {
    ng_details+="$ng_sep$1"
    ng_sep=$'\n'
}

# Check metadata before invoking the configuration loader. No argv[0] taken
# from a process listing is ever executed.
# $2 is set for a directory above: a sticky bit there keeps the trusted entry in place.
nginx_trusted() {
    local path="$1" above="${2:-}" uid mode
    ng_refused=""
    [[ "$path" == /* && ! "$path" =~ [[:cntrl:]] ]] || return 1
    # Only root may own or change a link, its original and every directory on the way. A group
    # without members is accepted above the directory of the original, as below.
    if [[ -L "$path" ]]; then
        if ! ciip_web_link_origin "$path" 0 nginx_root_group; then ng_refused="링크 원본 확인 불가"
        elif [[ -z "$web_link_unsafe" ]]; then
            path="$web_link_original"
            uid="$path"
            if [[ ! -d "$path" ]]; then uid="${path%/*}"; fi
            if ! nginx_trusted "$path" || ! nginx_trusted "${uid:-/}"; then
                ng_refused="${ng_refused:-링크 원본의 소유자·쓰기 권한 확인 필요: $path}"
            fi
        elif [[ -n "$web_link_unsafe" ]]; then ng_refused="링크 경로의 소유자·쓰기 권한 확인 필요: $web_link_unsafe"; fi
        [[ -z "$ng_refused" ]]
        return
    fi
    [[ -z "$above" || $'\n'"${ng_above:-}" != *$'\n'"$path"$'\n'* ]] || return 0
    uid="$(read_web_log_owner "$path" 2>/dev/null)" || return 1
    mode="$(read_web_log_mode "$path" 2>/dev/null)" || return 1
    # Debian used to ship /usr/local with a group that has no members. Such a group changes nothing.
    if [[ -n "$above" ]] && (( (8#$mode & 01022) == 0020 )) && nginx_root_group "$path"; then mode=0; fi
    if [[ "$uid" == 0 && ( "${ITEM_ID:-}" == WEB-04 || "${ITEM_ID:-}" == WEB-16 ) ]] &&
       (( (8#$mode & 01022) == 0020 )) && nginx_readonly_acl "$path" "$mode"; then mode=0; fi
    [[ "$uid" =~ ^[0-9]+$ ]] && (( !(8#$mode & 0022) || (${above:-0} && 8#$mode & 01000) )) || return 1
    if [[ "$uid" != 0 && "$uid" != "$EUID" ]]; then
        if [[ "$ng_workers" == pending ]]; then
            ng_workers="$(ciip_web_worker_uids Nginx 2>/dev/null)" || ng_workers=""
        fi
        [[ $'\n'"$ng_workers"$'\n' == *$'\n'"$uid"$'\n'* ]] || return 1
    fi
    if [[ "$path" != / ]]; then
        uid="${path%/*}"
        if ! nginx_trusted "${uid:-/}" 1; then
            ng_refused="${ng_refused:-상위 폴더의 소유자·쓰기 권한 확인 필요: ${uid:-/}}"
            return 1
        fi
    fi
    if [[ -n "$above" ]]; then ng_above+="$path"$'\n'; fi
}

# A writable Linux ACL mask need not grant write access to any group or named user.
nginx_readonly_acl() {
    local listing permissions
    [[ "$OSTYPE" == linux* && ( -f "$1" || -d "$1" ) ]] || return 1
    listing="$(command_value LC_ALL=C ls -ld "$1" 2>/dev/null)" || return 1
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ ]] || return 1
    listing="$(command_value LC_ALL=C getfacl -cnp "$1" 2>/dev/null)" || return 1
    LC_ALL=C awk -F: -v mode="$2" '
        function bits(p) { return 4*(p ~ /^r/) + 2*(p ~ /^.w/) + (p ~ /x$/) }
        NF != 3 || $3 !~ /^[r-][w-][x-]$/ || seen[$1,$2]++ { bad=1; next }
        $1 == "user" && $2 == "" { owner=bits($3); next }
        $1 == "mask" && $2 == "" { mask=bits($3); next }
        $3 ~ /w/ { bad=1; next }
        $1 == "other" && $2 == "" { other=bits($3); next }
        $1 == "group" && $2 == "" { group=1; next }
        $1 ~ /^(user|group)$/ && $2 ~ /^[0-9]+$/ { named=1; next }
        { bad=1 }
        END { exit !(!bad && named && group && length(owner mask other)==3 && (owner mask other)==substr(mode,length(mode)-2)) }
    ' <<< "$listing"
}

# Succeeds when root is the only account in the group of a directory and no ACL
# gives another account access.
nginx_root_group() {
    local approved_uid=0 gid ls_flags=""
    case "$(command_exec LC_ALL=C ls --version 2>/dev/null)" in
        "ls (GNU coreutils)"*|"ls (uutils coreutils)"*) ls_flags="-ld" ;;
    esac
    ! web_log_path_needs_acl_review "$1" || return 1
    gid="$(command_value stat -c '%g' "$1" 2>/dev/null || command_value stat -f '%g' "$1" 2>/dev/null)" || return 1
    [[ "$gid" =~ ^[0-9]+$ ]] && web_log_group_member_state "$gid" && ! nginx_group_running "$gid"
}

# Succeeds when a process of an account other than root runs with the group $1, or when this
# cannot be read. "user nginx <group>;" gives the workers a group without members.
nginx_group_running() {
    local state=0 filter='/^Uid:/ { rows++; other=($2 != 0 || $3 != 0) }
        /^(Gid|Groups):/ { if (other) for (i=2; i<=NF; i++) if ($i == gid) found=1 }
        END { exit found ? 0 : rows ? 1 : 2 }'
    local -a web_source=(cat /proc/[0-9]*/status)
    # ps does not show every group. The first process is hidden when others are.
    [[ -r /proc/1/status ]] || return 0
    # A process can end while its file is read, so only the result of the filter counts.
    ciip_web_output "cat /proc/[0-9]*/status | LC_ALL=C awk $(command_quote "$filter") gid=$1 -" \
        nginx_group_filter "$filter" "gid=$1" 2>/dev/null || state=$?
    (( state != 1 ))
}
nginx_group_filter() {
    { "${web_source[@]}" 2>/dev/null || :; } | LC_ALL=C awk "$1" "$2" -
}

# Follow includes without evaluating file contents or loading modules. Keep the
# paths even on refusal so WEB-14 can report unsafe configuration metadata.
nginx_preflight() {
    local file="$1" dir="${1%/*}" children kind pattern match
    local -a web_source=(cat "$file")
    [[ "$ng_checked" != *$'\n'"$file"$'\n'* ]] || return 0
    ng_checked+=$'\n'"$file"$'\n'
    ng_records+="${ng_records:+$'\n'}$file"
    if ! nginx_trusted "$file" || [[ ! -f "$file" ]] || ! nginx_trusted "${dir:-/}"; then
        nginx_note "- 설정 검사 생략: $file (${ng_refused:-파일 또는 디렉터리 소유자·쓰기 권한 확인 필요})"
        return 1
    fi
    children="$(ciip_web_filter awk -f "$SCRIPT_DIR/lib/nginx_config.awk" scope=includes 2>/dev/null)" || return 1
    while IFS=$'\t' read -r kind pattern; do
        [[ "$kind" == include ]] || continue
        [[ "$pattern" == /* ]] || pattern="${ng_main%/*}/$pattern"
        dir=${pattern%/*}
        ng_refused=""
        if [[ "$dir" == *[\*\?\[]* ]] || ! nginx_trusted "${dir:-/}"; then
            ng_records+=$'\n'"${dir:-/}"
            nginx_note "- include 디렉터리: $dir (${ng_refused:-권한 또는 범위 확인 필요})"
            return 1
        fi
        if [[ "$pattern" == *[\*\?\[]* ]]; then
            # The functions called below split words as usual.
            local IFS="" matches
            matches=($pattern)
            IFS=$' \t\n'
            for match in "${matches[@]}"; do
                [[ -e "$match" || -L "$match" ]] || continue
                nginx_preflight "$match" || return 1
            done
        else
            nginx_preflight "$pattern" || return 1
        fi
    done <<< "$children"
}

nginx_select() {
    local standard masters line owner binary arg value config="" prefix="" requested="${CIIP_NGINX_CONFIG:-}"
    local ng_checked="" ng_above="" ng_refused="" i main="" options="" multiple=0
    local -a argv
    ng_prefix="" ng_main="" ng_options=()
    [[ -z "$requested" ]] || nginx_note "- 지정 설정: ${requested//[[:cntrl:]]/?}"
    if ! standard="$(command -v nginx)"; then nginx_note "- nginx: 명령 없음"; return 1; fi
    if ! masters="$(ciip_web_owned_masters Nginx 2>/dev/null)"; then
        nginx_note "- 실행 인스턴스: 확인 불가 (프로세스 조회 실패)"
        return 1
    fi
    if [[ -z "$masters" ]]; then
        nginx_note "- Nginx: 실행 중이 아님"
        config="$requested"
    else
        while read -r owner binary line; do
            nginx_note "- 마스터 UID $owner: $binary $line"
            if [[ "$owner" != 0 && "$owner" != "$EUID" ]]; then
                nginx_note "- 다른 계정의 인자: 설정 실행 생략"
                multiple=1
                continue
            fi
            if [[ "$binary" != nginx && ( "$binary" != /* || ! "$binary" -ef "$standard" ) ]]; then
                nginx_note "- 실행 파일: 표준 nginx와 일치 여부 확인 불가"
                return 1
            fi
            if [[ -n "$main" ]]; then multiple=1; continue; fi
            main="$binary"
            [[ -n "$line" ]] || continue
            read -r -a argv <<< "$line"
            for ((i=0;i<${#argv[@]};i++)); do
                arg=${argv[i]}
                case "$arg" in
                    -c*|-p*)
                        value=${arg:2}
                        if [[ -z "$value" ]]; then i=$((i+1)); value=${argv[i]:-}; fi
                        [[ -n "$value" ]] || return 1
                        if [[ "$arg" == -c* ]]; then config="$value"; else prefix="$value"; fi ;;
                    *) return 1 ;;
                esac
            done
        done <<< "$masters"
        if (( multiple )); then nginx_note "- 인스턴스 범위: 단일 대상 확인 불가"; return 1; fi
    fi
    ng_build_ok=0
    if options="$(nginx_paths 2>/dev/null)"; then ng_build_ok=1; else options=""; fi
    while IFS= read -r line; do
        case "$line" in
            --prefix=*) ng_prefix=${line#*=} ;;
            --conf-path=*) ng_main=${line#*=} ;;
            --http-log-path=*) ng_access=${line#*=} ;;
            --error-log-path=*) ng_error=${line#*=} ;;
        esac
    done <<< "$options"
    if [[ -n "$prefix" ]]; then
        nginx_trusted "${prefix%/}" || { nginx_note "- prefix: 소유자·권한 확인 필요"; return 1; }
        ng_prefix="$prefix"; ng_options+=(-p "$prefix")
    fi
    if [[ -n "$config" ]]; then
        if [[ "$config" != /* ]]; then
            [[ -n "$main" && "$ng_prefix" == /* ]] || return 1
            config="${ng_prefix%/}/$config"
        fi
        ng_main="$config"; ng_options+=(-c "$config")
    fi
    if [[ -n "$requested" && ( "$requested" != /* || ! "$requested" -ef "$ng_main" ) ]]; then
        nginx_note "- 지정 설정: 읽기 불가 또는 실행 설정과 불일치"; return 1
    fi
    if [[ -n "$ng_main" ]]; then
        nginx_note "- 주 설정 파일: $ng_main"
        if [[ ! -f "$ng_main" || ! -r "$ng_main" ]]; then
            nginx_note "- 주 설정 파일: 없음 또는 읽기 불가"; return 1
        fi
        if (( EUID==0 )); then nginx_preflight "$ng_main" || return 1; fi
    fi
}

nginx_collect() {
    local scope="$1" dump kind value rest
    local -a web_source=(nginx -T) ng_options=()
    ng_build_ok=0
    ng_details="" ng_sep="" ng_records="" ng_result=MANUAL ng_complete=0 ng_bad="" ng_count=""
    ng_workers=pending ng_local_http=0
    ng_main="" ng_access="" ng_error="" ng_prefix=""
    if ! nginx_select; then nginx_note "- Nginx 설정: 확인 불가 (대상 또는 권한 확인 필요)"; return 1; fi
    ng_records=""
    web_source+=(${ng_options[@]+"${ng_options[@]}"})
    if [[ "$scope" == config_files ]]; then
        if dump="$(ciip_web_filter awk '/^# configuration file .*:$/ {print substr($0,22,length($0)-22)}' 2>/dev/null)" &&
            [[ -n "$dump" ]]; then ng_records=$dump; ng_complete=1; return 0; fi
    elif dump="$(ciip_web_filter awk -f "$SCRIPT_DIR/lib/nginx_config.awk" "scope=$scope" "required_list=${2:-}" 2>/dev/null)"; then
        while IFS=$'\t' read -r kind value rest; do
            case "$kind" in
                loopback_http) ng_local_http=1 ;;
                result) ng_result="$value"; read -r ng_count ng_bad <<< "$rest"; ng_complete=1 ;;
                '- '*) nginx_note "$kind" ;;
                *) ng_records+="${ng_records:+$'\n'}$kind"$'\t'"$value" ;;
            esac
        done <<< "$dump"
        if (( ng_complete )); then return 0; fi
    fi
    nginx_note "- Nginx 설정: 확인 불가 (nginx -T 또는 분석 실패)"
    return 1
}

nginx_config_unknown() {
    local masters
    command -v nginx >/dev/null 2>&1 && return 0
    masters="$(ciip_web_owned_masters Nginx 2>/dev/null)" || return 0
    [[ -n "$masters" ]]
}

nginx_with_response() {
    local response="$1" supplied="${2:-1}"
    if [[ "$response" == VULNERABLE ]]; then
        result=VULNERABLE
    elif [[ "$response" == GOOD ]]; then
        # A single path cannot establish redirects for a local status listener.
        if [[ "$ng_local_http" == 1 ]]; then result=MANUAL
        elif [[ "$ng_result" == GOOD ]]; then result=GOOD
        elif [[ "$ng_result" == VULNERABLE ]]; then result=MANUAL
        elif (( ng_complete && ng_count > 0 && ng_count <= supplied )); then result=GOOD
        elif (( !ng_complete )) && ! nginx_config_unknown; then result=GOOD
        else result=MANUAL; fi
    elif [[ "$ng_result" != VULNERABLE ]]; then result=MANUAL
    else result=VULNERABLE; fi
}

nginx_status() {
    case "$result" in
        GOOD) status="양호" ;;
        VULNERABLE) status="취약" ;;
        *) result=MANUAL; status="수동진단" ;;
    esac
}

diagnose_nginx_feature() {
    local directive="$1" response status result evidence summary
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then command_log_start; fi
    nginx_collect "$directive" || :
    result="$ng_result"; evidence="$ng_details"
    summary="Nginx 설정을 자동 수집하지 못했습니다. 전체 설정과 적용 범위를 확인하세요."
    if [[ "$ng_details" == *"HTTP server 블록: 확인 불가"* ]]; then
        summary="HTTP 서버를 식별할 수 없습니다. 대상 설정과 리스너를 확인하세요."
    elif (( ng_complete )); then
        case "$directive" in
            cgi_gateway|proxy_pass|alias|mapping)
                evidence+=$'\n'"- $directive 후보: $ng_count건"
                summary="표시된 설정의 실행 범위와 업무상 필요 여부를 확인하세요."
                if [[ "$result" == GOOD ]]; then summary="확인한 HTTP 구성에 $directive 설정이 없습니다."; fi ;;
            auth_basic) evidence+=$'\n'"- 기본 인증 설정: $ng_count건"; summary="기본 인증 설정과 별도로 상위 경로 접근 통제를 확인하세요." ;;
            http_tls)
                case "$result" in
                    GOOD) summary="모든 서비스에 TLS 리스너 또는 HTTPS 전환이 적용됩니다." ;;
                    VULNERABLE) summary="HTTP 서비스에 TLS 리스너가 없습니다." ;;
                    *) summary="호스트별 TLS 적용과 앞단의 암호화 종료 여부를 확인하세요." ;;
                esac ;;
            *)
                case "$result" in
                    VULNERABLE) summary="서비스 구역에서 허용된 기능을 확인했습니다. $directive 설정을 확인하세요." ;;
                    GOOD) summary="확인한 HTTP 구역에서 $directive 설정으로 해당 기능이 차단되어 있습니다." ;;
                esac ;;
        esac
    fi
    if [[ "$directive" == autoindex ]] && (( $# >= 4 )); then
        if response="$(web_index "${@:3}" 2>/dev/null)" && [[ "$response" == VULNERABLE ]]; then
            result=VULNERABLE
            summary="수집한 HTTP 응답에서 디렉터리 목록에 테스트 파일이 노출됩니다."
            evidence+=$'\n- 제출 응답의 파일 목록 노출: HTTP 200 응답에서 테스트 파일 목록 확인'
        else
            evidence+=$'\n- 제출 응답의 파일 목록 노출: 확인 불가'
        fi
    fi
    if [[ "$directive" == dav_methods && -n "${CIIP_NGINX_DAV_HOST:-}" && -n "${CIIP_NGINX_DAV_PATH:-}" ]]; then
        if response="$(web_dav "$CIIP_NGINX_DAV_HOST" "${CIIP_NGINX_DAV_PORT:-80}" "$CIIP_NGINX_DAV_PATH" "${CIIP_HTTP_LOOPBACK:-127.0.0.1}" 2>/dev/null)" && [[ "$response" == DAV ]]; then
            result=VULNERABLE
            summary="선택한 로컬 경로의 HTTP OPTIONS 응답에서 WebDAV가 확인됐습니다."
            evidence+=$'\n- HTTP OPTIONS 응답: DAV 헤더 확인'
        elif ! command -v curl >/dev/null; then evidence+=$'\n- curl: 명령 없음'
        else evidence+=$'\n- HTTP OPTIONS 응답: DAV 헤더 미확인'; fi
    fi
    nginx_status
    if [[ "$directive" == http_tls ]]; then
        local ref_tls
        if ciip_reference_begin; then
            if ref_tls=$(nginx_collect tls_notes && awk '
                /^- 참고 .* 참조: / {
                    label=$0; sub(/ 참조: .*/, "", label)
                    if (++count[label] == 21) order[++labels]=label
                    if (count[label] > 20) next
                }
                /^- 참고 /
                END { for (i=1; i<=labels; i++) print order[i] " 참조: 총 " count[order[i]] "건 (앞 20건만 표시, 나머지 생략)" }
            ' <<< "$ng_details"); then
                if [[ -n "$ref_tls" ]]; then evidence+=$'\n'"$ref_tls"; fi
            else
                evidence+=$'\n- 참고 TLS 설정: 확인 불가'
            fi
            ciip_reference_end
        else
            evidence+=$'\n- 참고 TLS 설정: 확인 불가 (임시 저장 실패)'
        fi
    fi
    case "$ITEM_ID" in
        WEB-04|WEB-05|WEB-06|WEB-10|WEB-12|WEB-17|WEB-18)
            if source "$SCRIPT_DIR/lib/web_notes.sh"; then web_notes wn_config Nginx; fi ;;
    esac
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

nginx_other_hosts() {
    nginx_collect "${1:-hosts}" || return 0
    (( ng_count > ${2:-1} ))
}

web_main_config_missing() {
    local file path matched
    nginx_collect config_files || return 0
    while IFS= read -r file; do
        matched=0
        for path in "$@"; do
            if [[ "$path" -ef "$file" ]]; then matched=1; break; fi
        done
        (( matched )) || return 0
    done <<< "$ng_records"
    return 1
}
