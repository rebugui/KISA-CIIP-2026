#!/bin/bash
# nginx -T 전체 설정에서 항목별 증적 수집.

scan_nginx_config() {
    local directive="$1" config_path="${CIIP_NGINX_CONFIG:-}"
    local -a dump_args=(-T)
    if [[ -n "$config_path" ]]; then
        [[ "$config_path" == /* && -f "$config_path" && -r "$config_path" ]] || return 1
        dump_args+=(-c "$config_path")
    fi
    ! type command_ran >/dev/null 2>&1 || command_ran "nginx ${dump_args[*]}"
    LC_ALL=C nginx "${dump_args[@]}" 2>/dev/null |
        LC_ALL=C awk -v scope="$directive" -f "$SCRIPT_DIR/lib/nginx_config.awk" 2>/dev/null
}

diagnose_nginx_feature() {
    local directive="$1" review="${2:-}" review_label="$1"
    [[ "$directive" != proxy_pass ]] || review_label="proxy_pass/grpc_pass"
    local counts enabled disabled partial response
    ! type command_log_start >/dev/null 2>&1 || command_log_start
    local config_path="${CIIP_NGINX_CONFIG:-}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Nginx의 전체 구성과 include 파일을 확인할 수 없습니다. nginx -T를 실행할 수 있는 권한과 설정 경로를 확인하세요."

    if [[ -n "$config_path" && ( "$config_path" != /* || ! -f "$config_path" || ! -r "$config_path" ) ]]; then
        summary="CIIP_NGINX_CONFIG에 Nginx 서비스가 사용하는 읽을 수 있는 설정 파일의 절대 경로를 지정하세요."
    elif counts="$(scan_nginx_config "$directive")"; then
        if [[ "$directive" != disable_symlinks && "$counts" != NO_HTTP_SERVER && "$counts" != LISTING_SCOPE_UNKNOWN ]]; then
            read -r enabled disabled partial <<< "$counts"
            evidence="$directive 활성화 ${enabled}건, 비활성화 ${disabled}건"
        fi
        if [[ "$counts" == NO_HTTP_SERVER ]]; then
            summary="점검 대상 HTTP 가상 서버를 설정에서 식별할 수 없습니다. 실제 서비스의 구성 파일과 리스너를 확인하세요."
            evidence="nginx -T에서 점검 대상 HTTP server 블록을 확인하지 못했습니다."
        elif [[ "$counts" == LISTING_SCOPE_UNKNOWN ]]; then
            summary="디렉터리 목록 설정이 범위별로 다릅니다. 대상 경로에 적용된 설정과 실제 디렉터리 응답을 확인하세요."
            evidence="nginx -T에서 autoindex on과 off를 모두 확인했습니다."
        elif [[ "$directive" == disable_symlinks ]]; then
            read -r result enabled disabled partial <<< "$counts"
            evidence="링크 허용 설정 ${enabled}건, 전면 차단 지시자 ${disabled}건, 범위 제한 ${partial}건"
            case "$result" in
                GOOD) status="양호"; summary="HTTP 전역에 disable_symlinks on이 설정되어 있으며 완화 설정이 확인되지 않았습니다." ;;
                VULNERABLE) status="취약"; summary="심볼릭 링크를 허용하는 설정 또는 기본값이 적용되어 있습니다." ;;
                *) summary="서비스 경로별 disable_symlinks의 실제 적용 범위를 확인하세요." ;;
            esac
        elif [[ "$directive" == http_tls ]]; then
            evidence="TLS를 지정한 설정 ${enabled}건"
            if (( disabled )); then
                summary="HTTP 서비스의 TLS 설정 범위를 확인할 수 없습니다. 대상 리스너와 실제 TLS 연결을 확인하세요."
            elif (( enabled )); then
                result="GOOD" status="양호"
                summary="Nginx HTTP 구성에서 TLS가 활성화되어 있습니다."
            else
                result="VULNERABLE" status="취약"
                summary="Nginx HTTP 구성에서 TLS 활성화 설정을 찾지 못했습니다."
            fi
        elif [[ "$directive" == auth_basic ]]; then
            evidence="기본 인증 설정 ${enabled}건, 해제 ${disabled}건, 사용자 파일 설정 ${partial}건"
            summary="보호 대상 경로별 기본 인증 또는 다른 접근 정책과 실제 비인증 응답을 확인하세요."
        elif [[ "$directive" == cgi_gateway ]]; then
            evidence="CGI 계열 게이트웨이 전달 설정 ${enabled}건"
            if (( enabled )); then
                summary="CGI 계열 전달 설정이 있습니다. 실제 백엔드의 스크립트 실행 디렉터리와 허용 경로를 확인하세요."
            else
                result="GOOD" status="양호"
                summary="읽어들인 Nginx 구성에 CGI 계열 게이트웨이 전달 설정이 없습니다."
            fi
        elif [[ "$review" == review ]]; then
            evidence="$review_label 지시자 ${enabled}건"
            if (( enabled )); then
                summary="$review_label 지시자가 확인되었습니다. 각 설정이 업무에 필요한지 승인 내역과 대조하세요."
            else
                result="GOOD" status="양호"
                summary="읽어들인 Nginx 구성에서 $review_label 지시자가 발견되지 않았습니다."
            fi
        elif (( enabled )); then
            result="VULNERABLE" status="취약"
            summary="Nginx 구성에서 $directive 지시자가 기능을 활성화하는 값으로 설정되어 있습니다."
        elif [[ ( "$directive" == dav_methods || "$directive" == autoindex || "$directive" == ssi ) &&
                "${partial:-0}" != 0 ]]; then
            evidence+=", 백엔드 전달 설정 ${partial}건"
            case "$directive" in
                autoindex) summary="프록시·게이트웨이 경로에서 백엔드가 제공하는 디렉터리 목록을 확인하세요." ;;
                dav_methods) summary="프록시·게이트웨이 경로에서 백엔드가 제공하는 WebDAV를 확인하세요." ;;
                ssi) summary="프록시·게이트웨이 경로에서 백엔드가 SSI를 처리하는지 확인하세요." ;;
            esac
        else
            result="GOOD" status="양호"
            if [[ "$directive" == autoindex ]]; then
                summary="확인한 HTTP 서비스 구성에서 디렉터리 목록 표시가 비활성화되어 있습니다."
            else
                summary="읽어들인 Nginx 구성에서 $directive 지시자로 기능을 활성화한 설정이 없습니다. 기본값은 off입니다."
            fi
        fi
    fi


    if [[ "$directive" == autoindex ]] && (( $# >= 4 )); then
        if response="$(web_index "${@:3}" 2>/dev/null)" &&
            [[ "$response" == VULNERABLE ]]; then
            result="VULNERABLE" status="취약"
            summary="수집한 HTTP 응답에서 디렉터리 목록에 테스트 파일이 노출됩니다."
            evidence="HTTP 200 응답에서 테스트 파일 목록 확인"
        fi
    fi

    if [[ "$directive" == dav_methods && -n "${CIIP_NGINX_DAV_HOST:-}" && -n "${CIIP_NGINX_DAV_PATH:-}" ]]; then
        if response="$(web_dav "$CIIP_NGINX_DAV_HOST" \
            "${CIIP_NGINX_DAV_PORT:-80}" "$CIIP_NGINX_DAV_PATH" "${CIIP_HTTP_LOOPBACK:-127.0.0.1}" 2>/dev/null)" &&
            [[ "$response" == DAV ]]; then
            result="VULNERABLE" status="취약"
            summary="선택한 로컬 경로의 HTTP OPTIONS 응답에서 WebDAV가 확인됐습니다."
            evidence="HTTP OPTIONS 응답에서 DAV 헤더 확인"
        fi
    fi

    if [[ "$result" == GOOD ]] && nginx_other_instance; then
        result="MANUAL" status="수동진단"
        summary="실행 중이거나 구성된 다른 Nginx 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_NGINX_CONFIG로 지정해 점검하세요."
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "$(command_report 'CIIP_NGINX_CONFIG 경로 오류 또는 설정 조회 불가')" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

# Existence checks only: what else is served that the inspected configuration does not cover.
nginx_process_args() {
    ! type command_ran >/dev/null 2>&1 || command_ran "ps -e -ww -o args="
    LC_ALL=C ps -e -ww -o args= 2>/dev/null && return 0
    local entry line found=1
    for entry in /proc/[0-9]*/cmdline; do
        [[ -r "$entry" ]] || continue
        ! type command_ran >/dev/null 2>&1 || command_ran "tr (프로세스 인수) /proc/*/cmdline"
        line="$(tr '\0' ' ' < "$entry" 2>/dev/null)" || continue
        found=0
        [[ -z "$line" ]] || printf '%s\n' "$line"
    done
    return "$found"
}

nginx_dump() {
    local -a arguments=(-T)
    [[ -z "${CIIP_NGINX_CONFIG:-}" ]] || arguments+=(-c "$CIIP_NGINX_CONFIG")
    ! type command_ran >/dev/null 2>&1 || command_ran "nginx ${arguments[*]}"
    LC_ALL=C nginx "${arguments[@]}" 2>/dev/null
}

nginx_server_present() {
    local processes
    processes="$(nginx_process_args)" || return 0
    grep -Eq '^(nginx:|([^[:blank:]]*/)?nginx([[:blank:]]|$))' <<< "$processes"
}

nginx_config_unknown() {
    command -v nginx >/dev/null 2>&1 || nginx_server_present
}

nginx_main_config() {
    local dump line
    dump="$(nginx_dump)" || return 1
    line="${dump%%$'\n'*}"
    [[ "$line" == "# configuration file "*: ]] || return 1
    line="${line#\# configuration file }"
    printf '%s\n' "${line%:}"
}

# 0 when a running instance uses another binary or configuration, or ps fails.
nginx_other_instance() {
    [[ -z "${CIIP_NGINX_CONFIG:-}" ]] || return 1
    local processes standard main="" value i
    local -a argv
    processes="$(nginx_process_args)" || return 0
    while read -r -a argv; do
        [[ "${argv[0]:-} ${argv[1]:-} ${argv[2]:-}" == "nginx: master process" ]] || continue
        if [[ "${argv[3]:-}" == /* ]]; then
            standard="$(command -v nginx)" || return 0
            [[ "${argv[3]}" -ef "$standard" ]] || return 0
        fi
        for (( i=4; i<${#argv[@]}; i++ )); do
            case "${argv[i]}" in
                -p*) return 0 ;;
                -c*)
                    value="${argv[i]#-c}"
                    [[ -n "$value" ]] || value="${argv[i+1]:-}"
                    [[ -n "$main" ]] || main="$(nginx_main_config)" || return 0
                    [[ "$value" -ef "$main" ]] || return 0 ;;
            esac
        done
    done <<< "$processes"
    return 1
}

# 0 when more than one named host is configured ("plain_hosts": HTTP hosts only), or unknown.
nginx_other_hosts() {
    local scope="${1:-hosts}" supplied="${2:-1}" names count
    if ! names="$(nginx_dump | LC_ALL=C awk -v scope="$scope" -f "$SCRIPT_DIR/lib/nginx_config.awk" 2>/dev/null)"; then
        nginx_config_unknown
        return
    fi
    count="$(grep -c . <<< "$names" || :)"
    (( count > 1 && count > supplied ))
}

# 0 when a loaded configuration file is not among the reviewed paths, or unknown.
web_main_config_missing() {
    local dump line file path found seen=0
    if ! dump="$(nginx_dump)"; then nginx_config_unknown; return; fi
    while IFS= read -r line; do
        [[ "$line" == "# configuration file "*: ]] || continue
        file="${line#\# configuration file }"; file="${file%:}"
        seen=1 found=0
        for path in "$@"; do [[ "$path" -ef "$file" ]] && found=1; done
        (( found )) || return 0
    done <<< "$dump"
    (( ! seen ))
}

web_log_other_targets() {
    local values value directory parent known prefix
    if ! values="$(nginx_dump | LC_ALL=C awk -v scope=logs -f "$SCRIPT_DIR/lib/nginx_config.awk" 2>/dev/null)"; then
        nginx_config_unknown
        return
    fi
    while IFS= read -r value; do
        case "$value" in ''|off|stderr|syslog:*|memory:*|/dev/*) continue ;; esac
        ! type command_ran >/dev/null 2>&1 || command_ran "nginx -V"
        if [[ "$value" != /* && "$value" != *'$'* ]] && prefix="$(nginx -V 2>&1)" &&
            [[ "$prefix" =~ --prefix=([^[:space:]]+) ]]; then
            value="${BASH_REMATCH[1]%/}/$value"
        fi
        [[ "$value" == /* && "${value%/*}" != *'$'* ]] || return 0
        directory="$(cd -- "${value%/*}" 2>/dev/null && pwd -P)" || return 0
        known=0
        for parent in "$@"; do
            parent="$(cd -- "$parent" 2>/dev/null && pwd -P)" || continue
            [[ "$directory" == "$parent" || "$directory" == "$parent/"* ]] && known=1
        done
        (( known )) || return 0
    done <<< "$values"
    return 1
}
