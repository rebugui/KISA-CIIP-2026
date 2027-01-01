#!/bin/bash
# Apache 설정 및 모듈 조회.

declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

declare -F command_value >/dev/null || command_value() { command_exec "$@"; }

source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1

apache_inspection_executable() {
    local command
    # Debian's wrapper loads its environment. RPM-based apachectl may only manage the service.
    for command in apache2ctl httpd apachectl; do
        command -v "$command" && return 0
    done
    return 1
}

# ap_* variables hold what one item collected:
#   ap_details  "- ..." evidence lines      ap_result    GOOD, VULNERABLE or MANUAL
#   ap_paths    "kind<TAB>path" rows        ap_complete  1 when everything was read
apache_note() { ap_details+="${ap_details:+$'\n'}$1"; }
apache_partial() { ap_unsure=1; [[ -z "${1:-}" ]] || apache_note "$1"; }

apache_path_state() {
    local uid mode
    uid="$(command_value stat -c '%u' "$1" 2>/dev/null || command_value stat -f '%u' "$1" 2>/dev/null)" &&
        mode="$(command_value stat -c '%a' "$1" 2>/dev/null || command_value stat -f '%OLp' "$1" 2>/dev/null)" &&
        [[ "$uid" =~ ^[0-9]+$ && "$mode" =~ ^[0-7]+$ ]] && printf '%s %s' "$uid" "$mode"
}

# "httpd -t" loads the modules named in the configuration, so an account that can
# change the file or its directory could run code as the inspecting account.
# strict: the path came from a process argument, which any user can choose.
apache_config_safe() {
    local config="$1" strict="$2" path uid mode
    for path in "$config" "${config%/*}/"; do
        read -r uid mode <<< "$(apache_path_state "$path")"
        [[ -n "${mode:-}" ]] || return 1
        (( (8#$mode & 0002) == 0 )) || return 1
        (( strict )) || continue
        (( (8#$mode & 0020) == 0 )) || return 1
        [[ "$uid" == 0 || "$uid" == "$EUID" ]] ||
            grep -Fqx -- "$uid" <<< "${ap_worker_uids:-}" || return 1
    done
}

# Fill ap_instances with "config<TAB>root<TAB>names from -D".
apache_select() {
    local masters line owner binary arg value standard config root names requested="${CIIP_APACHE_CONFIG:-}"
    local version i found=0
    local -a argv
    ap_instances=() ap_root="" ap_default="" ap_version=""
    if ! ap_executable="$(apache_inspection_executable)"; then
        apache_partial "- Apache 설정: 확인 불가 (조회 명령 apache2ctl·httpd·apachectl 없음)"
        return 1
    fi
    if [[ -n "$requested" && ( "$requested" != /* || ! -f "$requested" || ! -r "$requested" ) ]]; then
        apache_partial "- Apache 설정 파일: 확인 불가 (절대 경로 또는 읽기 권한 확인 필요)"
        return 1
    fi
    local -a web_source=("$ap_executable" -V)
    version="$(ciip_web_filter awk '/^Server version:/ { v=$3; sub(/^[^\/]*\//,"",v); print "version " v } / HTTPD_ROOT=| SERVER_CONFIG_FILE=/ { v=$0; sub(/^[^"]*"/,"",v); sub(/".*/,"",v); print ($0 ~ /HTTPD_ROOT=/ ? "root " : "config ") v }' 2>/dev/null)" || version=""
    while read -r arg value; do
        case "$arg" in
            version) ap_version="$value" ;;
            root) ap_root="${value%/}" ;;
            config) ap_default="$value" ;;
        esac
    done <<< "$version"
    if [[ -n "$ap_default" && "$ap_default" != /* && -n "$ap_root" ]]; then ap_default="$ap_root/$ap_default"; fi
    case "${ap_executable##*/}" in
        apache2ctl) standard="${ap_executable%/*}/apache2" ;;
        *) standard="${ap_executable%/*}/httpd" ;;
    esac
    if ! masters="$(ciip_web_owned_masters Apache 2>/dev/null)"; then
        [[ -n "$requested" ]] || apache_partial "- 실행 중인 Apache: 확인 불가 (프로세스 조회 실패)"
        masters=""
    elif [[ -z "$masters" ]]; then
        apache_note "- 실행 중인 Apache: 없음 (설치된 설정으로 확인)"
    fi
    ap_worker_uids=""
    if [[ -n "$masters" ]]; then ap_worker_uids="$(ciip_web_worker_uids Apache 2>/dev/null)" || ap_worker_uids=""; fi
    while read -r owner binary line; do
        [[ -n "$owner" ]] || continue
        found=1
        if [[ -z "$requested" ]]; then apache_note "- 실행 중인 Apache: UID $owner, $binary${line:+ $line}"; fi
        config="" root="" names="" value=""
        if [[ "$owner" != 0 && "$owner" != "$EUID" ]]; then
            [[ -n "$requested" ]] || apache_partial "- 확인하지 못한 인스턴스: 다른 계정(UID $owner)의 실행 인자는 사용하지 않음"
            continue
        fi
        if [[ "$binary" == /* && ! "${binary%:}" -ef "$standard" ]]; then
            [[ -n "$requested" ]] || apache_partial "- 확인하지 못한 인스턴스: 조회 도구와 다른 실행 파일 $binary"
            continue
        fi
        read -r -a argv <<< "$line"
        for (( i=0; i<${#argv[@]}; i++ )); do
            arg="${argv[i]}" value="${arg:2}"
            if [[ -z "$value" && "$arg" == -[dfD] ]]; then i=$((i+1)); value="${argv[i]:-}"; fi
            case "$arg" in
                -d*) root="${value%/}" ;;
                -f*) config="$value" ;;
                -D*) if [[ "$value" =~ ^[A-Za-z0-9_.:-]+$ ]]; then names+=" $value"; else config="?"; fi ;;
                *) config="?" ;;
            esac
        done
        if [[ "$config" != "?" && -n "$config" && "$config" != /* ]]; then
            if [[ -n "${root:-$ap_root}" ]]; then config="${root:-$ap_root}/$config"; else config="?"; fi
        fi
        if [[ -n "$requested" ]]; then
            [[ "${config:-$ap_default}" -ef "$requested" ]] || continue
            config="$requested"
        elif [[ "$config" == "?" || ( -n "$root" && "$root" != /* ) ]]; then
            apache_partial "- 확인하지 못한 인스턴스: 실행 인자를 해석하지 못함"
            continue
        fi
        value="$config"$'\t'"$root"$'\t'"${names# }"
        for line in ${ap_instances[@]+"${ap_instances[@]}"}; do [[ "$line" != "$value" ]] || continue 2; done
        ap_instances+=("$value")
    done <<< "$masters"
    if (( ! ${#ap_instances[@]} )); then
        if [[ -n "$requested" ]]; then ap_instances=("$requested"$'\t\t')
        elif (( found )); then return 1
        else ap_instances=($'\t\t'); fi
    fi
}

# Read one instance. Sets one_result and appends to ap_details and ap_paths.
apache_read_instance() {
    local scope="$1" required="$2" config="$3" root="$4" names="$5"
    local target name output line kind rest modules strict=0 files="" dir top tops="" access="" list
    local logdir=""
    local -a options=() web_source=()
    one_result=""
    target="${config:-${root:+$root/${ap_default#"$ap_root"/}}}"
    target="${target:-$ap_default}"
    if [[ -z "${CIIP_APACHE_CONFIG:-}" && -n "$config$root" ]]; then strict=1; fi
    if [[ -n "$target" && -e "$target" ]]; then
        if (( EUID == 0 || strict )) && ! apache_config_safe "$target" "$strict"; then
            apache_note "- 주 설정 파일: $target"
            apache_partial "- 설정 검사 생략: 다른 계정이 설정 파일이나 디렉터리를 바꿀 수 있어 httpd로 읽지 않음"
            ap_paths+="config"$'\t'"$target"$'\n'
            return 1
        fi
    fi
    [[ -z "$root" ]] || options+=(-d "$root")
    for name in $names; do options+=(-D "$name"); done
    [[ -z "$config" ]] || options+=(-f "$config")
    web_source=("$ap_executable" -M ${options[@]+"${options[@]}"})
    if ! modules="$(ciip_web_filter awk '$1 ~ /_module$/ { printf " %s", $1; if ($1=="core_module") ok=1 } END { print " "; exit !ok }' 2>/dev/null)"; then
        apache_partial "- Apache 모듈 목록: 확인 불가 (조회 실패 또는 출력 형식 불일치)"
        [[ -z "$target" ]] || ap_paths+="config"$'\t'"$target"$'\n'
        return 1
    fi
    if [[ "${ap_executable##*/}" == apache2ctl ]]; then logdir=/var/log/apache2; fi
    web_source=("$ap_executable" -t -D DUMP_INCLUDES ${options[@]+"${options[@]}"})
    while :; do
        if ! output="$(ciip_web_filter env "CIIP_APACHE_ACCESS_FILES=$files" awk -f "$SCRIPT_DIR/lib/apache_config.awk" \
            "scope=$scope" "modules=$modules" "defines=$names" "root=${root:-$ap_root}" \
            "version=$ap_version" "required=$required" "logdir=$logdir" - 2>/dev/null)"; then
            apache_partial "- Apache 설정: 확인 불가 (설정 검사 또는 분석 실패)"
            [[ -z "$target" ]] || ap_paths+="config"$'\t'"$target"$'\n'
            return 1
        fi
        if [[ "$scope" == reference_* ]]; then
            if [[ -n "$output" ]]; then apache_note "$output"; fi
            return 0
        fi
        [[ -z "$files" && "$output" == *override$'\t'* ]] || break
        case "$scope" in aliases|dav|files|roots|logs|tls) break ;; esac
        # AllowOverride permits access files somewhere, so find and read them too.
        access=""
        while IFS=$'\t' read -r kind name rest; do
            [[ "$kind" == path ]] || continue
            case "$name" in
                accessfile) access+="${access:+$'\n'}$rest" ;;
                override)
                    [[ -d "$rest" ]] || continue
                    while IFS= read -r top; do
                        [[ -z "$top" || ( "$rest" != "$top" && "$rest" != "${top%/}/"* ) ]] || continue 2
                    done <<< "$tops"
                    tops+="${tops:+$'\n'}$rest" ;;
            esac
        done <<< "$output"
        [[ -n "$access" ]] || access=.htaccess
        while IFS= read -r dir; do
            [[ -n "$dir" ]] || continue
            while IFS= read -r name; do
                if [[ "$name" == */* ]] ||
                    ! list="$(command_exec find "$dir" \( -type l -o -name "$name" \) -print 2>/dev/null)"; then
                    apache_partial "- 재정의 파일($name): $dir 확인 불가"
                    continue
                fi
                while IFS= read -r line; do
                    [[ -n "$line" ]] || continue
                    if [[ "${line##*/}" == $name && -f "$line" ]]; then files+="${files:+$'\n'}$line"
                    else apache_partial "- 재정의 파일 확인 범위: 링크 $line 너머는 확인하지 않음"; fi
                done <<< "$list"
            done <<< "$access"
        done <<< "$tops"
        [[ -n "$files" ]] || break
        files="$(LC_ALL=C sort -u <<< "$files")"
        while IFS= read -r line; do apache_note "- 읽은 재정의 파일: $line"; done <<< "$files"
    done
    while IFS=$'\t' read -r kind name rest; do
        case "$kind" in
            result) one_result="$name" ;;
            path) ap_paths+="$name"$'\t'"$rest"$'\n' ;;
            '- '*)
                [[ "$kind" != '- 설정 전체 확인: 확인 불가'* ]] || ap_unsure=1
                apache_note "$kind" ;;
        esac
    done <<< "$output"
    [[ -n "$one_result" ]]
}

# Collect one scope (see apache_config.awk) from every running instance, or from
# the installed or requested configuration. A setting found in one instance is
# VULNERABLE; GOOD needs every instance to be read completely.
apache_collect() {
    local scope="$1" required="${2:-}" instance config root names one_result vulnerable=0 good=1
    local -a ap_instances=()
    ap_details="" ap_paths="" ap_result=MANUAL ap_complete=0 ap_unsure=0
    apache_select || good=0
    if (( ${#ap_instances[@]} > 1 )); then apache_note "- 실행 중인 설정: ${#ap_instances[@]}개를 차례로 확인"; fi
    for instance in ${ap_instances[@]+"${ap_instances[@]}"}; do
        config="${instance%%$'\t'*}" names="${instance##*$'\t'}"
        root="${instance#*$'\t'}" root="${root%$'\t'*}"
        if ! apache_read_instance "$scope" "$required" "$config" "$root" "$names"; then good=0; continue; fi
        case "$one_result" in
            VULNERABLE) vulnerable=1 ;;
            GOOD) ;;
            *) good=0 ;;
        esac
    done
    (( ap_unsure )) || ap_complete=1
    (( ${#ap_instances[@]} )) || ap_complete=0
    if (( vulnerable )); then ap_result=VULNERABLE
    elif (( good && ap_complete )); then ap_result=GOOD; fi
}

# 0 when a server may be here although its configuration was not collected.
apache_config_unknown() {
    local masters
    apache_inspection_executable >/dev/null 2>&1 && return 0
    masters="$(ciip_web_owned_masters Apache 2>/dev/null)" || return 0
    [[ -n "$masters" ]]
}

# Set result, summary and evidence from the collected configuration.
apache_judge() {
    result="$ap_result" evidence="$ap_details"
    case "$result" in
        GOOD) summary="$1" ;;
        VULNERABLE) summary="$2" ;;
        *) summary="$3"
           (( ap_complete )) || summary="Apache 설정의 일부 또는 전체를 자동 수집하지 못했습니다. $3" ;;
    esac
}

# Combine the configuration with a response the inspector supplied or requested.
# $1: response result, $2: number of supplied hosts. The response covers one host
# and some paths, so it cannot make up for a setting that is missing elsewhere.
apache_with_response() {
    local response="$1" supplied="${2:-1}" hosts="" kind value local_http=0
    # Every instance reports its own number of hosts.
    while IFS=$'\t' read -r kind value; do
        if [[ "$kind" == loopback_http ]]; then local_http=1; fi
        if [[ "$kind" == hosts ]]; then hosts=$(( ${hosts:-0} + value )); fi
    done <<< "$ap_paths"
    if [[ "$response" == VULNERABLE ]]; then
        result=VULNERABLE
    elif [[ "$response" == GOOD ]]; then
        # One redirect does not establish coverage of a local-only HTTP host.
        if [[ "$local_http" == 1 ]]; then result=MANUAL
        elif [[ "$ap_result" == GOOD ]]; then result=GOOD
        elif [[ "$ap_result" == VULNERABLE ]]; then result=MANUAL
        elif [[ "$hosts" =~ ^[0-9]+$ ]] && (( ap_complete && hosts <= supplied )); then result=GOOD
        elif [[ -z "$hosts" ]] && ! apache_config_unknown; then result=GOOD
        else result=MANUAL; fi
    elif [[ "$ap_result" != VULNERABLE ]]; then result=MANUAL; fi
}

# Unique paths of one kind, in the order found.
apache_paths() {
    local kind value seen=$'\n'
    while IFS=$'\t' read -r kind value; do
        [[ "$kind" == "$1" && "$seen" != *$'\n'"$value"$'\n'* ]] || continue
        seen+="$value"$'\n'
        printf '%s\n' "$value"
    done <<< "$ap_paths"
}

# 판정용 설정 출력은 그대로 두고 참고 행만 별도 기록으로 수집한다.
apache_reference_details() {
    local ref_scope="$1" ref_lines
    if ! ciip_reference_begin; then
        evidence+=$'\n- 참고 Apache 설정: 확인 불가 (임시 저장 실패)'
        return 0
    fi
    if ref_lines=$(apache_collect "reference_$ref_scope" &&
            awk '/^- 참고 / {
                # The raw output keeps the rows after the first 20 of each host.
                if (match($0, / #[0-9]+: /) && substr($0, RSTART+2, RLENGTH-4)+0 > 20) next
                print
            }' <<< "$ap_details" 2>/dev/null); then
        if [[ -n "$ref_lines" ]]; then evidence+=$'\n'"$ref_lines"; fi
    else
        evidence+=$'\n- 참고 Apache 설정: 확인 불가'
    fi
    ciip_reference_end
}

# Save the result held in result, summary and evidence.
apache_save() {
    local status="수동진단"
    case "$result" in GOOD) status="양호" ;; VULNERABLE) status="취약" ;; *) result=MANUAL ;; esac
    case "$ITEM_ID" in
        WEB-17) apache_reference_details aliases ;;
        WEB-20) apache_reference_details tls ;;
        WEB-21) apache_reference_details redirect ;;
    esac
    case "$ITEM_ID" in
        WEB-04|WEB-05|WEB-06|WEB-08|WEB-10|WEB-11|WEB-12|WEB-16|WEB-18|WEB-19|WEB-20|WEB-21|WEB-22)
            if source "$SCRIPT_DIR/lib/web_notes.sh"; then web_notes wn_config Apache; fi ;;
    esac
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
