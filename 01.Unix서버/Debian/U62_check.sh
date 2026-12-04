#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-62
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 로그인 시 경고 메시지 설정
# @Description : /etc/issue, /etc/issue.net 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local available_mb=$(df -m . | tail -1 | awk '{print $4}')

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF

    echo "${result_path}.txt"
}

save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

audit_linux_inet_services() {
    local names="$1" port_pattern="$2" daemon_pattern="$3"
    shift 3
    local services=("$@")
    diagnosis_result="GOOD"
    status="양호"
    inspection_summary="확인한 기본 설정과 서비스 상태에서 대상 서비스가 활성화되어 있지 않습니다."
    command_executed="inetd·xinetd 설정, systemd 서비스·소켓 상태, 데몬 이름, 로컬 수신 포트 조회"
    local service file config listeners
    local enabled=0 unresolved=0
    local inetd_enabled=0 inetd_numeric=0 xinetd_scope=0

    if [[ -e /etc/inetd.conf ]]; then
        if config="$(awk -v names="$names" -v ports="$port_pattern" '
            /^[[:space:]]*#/ { next }
            {
                service = $1
                sub(/^.+:/, "", service)
                if (service ~ ("^(" names ")(/(tcp|udp)6?)?$")) n++
                else if (NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/ &&
                         service ~ /^[0-9]+$/ && (service + 0) ~ ("^(" ports ")$")) numeric++
            }
            END { print n+0, numeric+0 }
        ' /etc/inetd.conf 2>/dev/null)"; then
            read -r inetd_enabled inetd_numeric <<< "$config"
            enabled=$((enabled + inetd_enabled))
            unresolved=$((unresolved + inetd_numeric))
        else
            unresolved=$((unresolved + 1))
        fi
    fi
    if [[ -e /etc/xinetd.conf || -L /etc/xinetd.conf ]]; then
        if [[ ! -f /etc/xinetd.conf ]] || ! xinetd_scope="$(awk -v names="$names" -v standard="/etc/xinetd.d" '
            { sub(/#.*/, "") }
            $1 == "include" { n++ }
            $1 == "includedir" {
                sub(/\/+$/, "", $2)
                if ($2 != standard) n++
            }
            $1 == "service" {
                sub(/\{$/, "", $2)
                if ($2 ~ ("^(" names ")$")) n++
            }
            END { print n+0 }
        ' /etc/xinetd.conf 2>/dev/null)"; then
            xinetd_scope=1
        fi
        unresolved=$((unresolved + xinetd_scope))
    fi
    for service in "${services[@]}"; do
        file="/etc/xinetd.d/$service"
        if [[ -e "$file" ]]; then
            if config="$(awk -F= '
                { sub(/#.*/, "") }
                tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ {
                    gsub(/[[:space:]]/, "", $2)
                    value = tolower($2)
                    if (!seen[value]++) print value
                }
            ' "$file" 2>/dev/null)"; then
                case "$config" in
                    yes) ;;
                    no) enabled=$((enabled + 1)) ;;
                    *) unresolved=$((unresolved + 1)) ;;
                esac
            else
                unresolved=$((unresolved + 1))
            fi
        fi
        if systemctl is-active --quiet "$service.service" "$service.socket" 2>/dev/null; then
            enabled=$((enabled + 1))
        fi
    done

    local process_file process_name
    if [[ -n "$daemon_pattern" && -r /proc/self/comm ]]; then
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" =~ $daemon_pattern ]]; then
                enabled=$((enabled + 1))
            fi
        done
    fi

    local ports=0
    if listeners="$(ss -H -tuln 2>/dev/null)"; then
        ports="$(awk -v ports="$port_pattern" '$5 ~ (":(" ports ")$") { n++ } END { print n+0 }' <<< "$listeners")"
    elif [[ -r /proc/net/tcp && -r /proc/net/udp ]]; then
        local -a tables=(/proc/net/tcp /proc/net/udp)
        for file in /proc/net/tcp6 /proc/net/udp6; do
            [[ ! -r "$file" ]] || tables+=("$file")
        done
        if ! ports="$(awk -v ports="$port_pattern" '
            function hex_to_dec(value,    i, digit, sum) {
                value=toupper(value)
                for (i=1; i<=length(value); i++) {
                    digit=index("0123456789ABCDEF", substr(value,i,1))-1
                    if (digit < 0) return -1
                    sum=sum*16+digit
                }
                return sum
            }
            FNR > 1 && ($4 == "0A" || (FILENAME ~ /udp6?$/ && $3 ~ /^0+:0000$/)) {
                split($2, address, ":")
                if (hex_to_dec(address[2]) ~ ("^(" ports ")$")) n++
            }
            END { print n+0 }
        ' "${tables[@]}" 2>/dev/null)"; then
            ports=0
            unresolved=$((unresolved + 1))
        fi
    else
        unresolved=$((unresolved + 1))
    fi
    command_result="대상 서비스 활성 근거 ${enabled}건, 설정 확인 필요 ${unresolved}건, 해당 기본 포트 수신 ${ports}건"
    if (( inetd_numeric > 0 )); then
        command_result+=" / inetd 숫자 포트의 서비스 확인 필요"
    fi
    if (( xinetd_scope > 0 )); then
        command_result+=" / xinetd 추가 설정 범위 확인 필요"
    fi
    if (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="대상 서비스가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( unresolved > 0 || ports > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="대상 서비스의 실제 설정 또는 기본 포트를 사용 중인 서비스를 확인하세요."
    fi

}



ITEM_ID="U-62"
ITEM_NAME="로그인 시 경고 메시지 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자들에게 서버에 대한 불필요한 정보를 제공하지 않고, 서버 접속 시 관계자만 접속해야한다는 경각심을 심어 주기 위함"
GUIDELINE_THREAT="로그온 시 경고 메시지가 설정되어 있지 않을 경우, 기본 설정 값엔 서버 OS 버전 및 서비스 버전이 비인가자에게 노출되어 해당 정보를 통해 서비스의 취약점을 이용하여 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정된 경우"
GUIDELINE_CRITERIA_BAD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그 온 시 경고 메시지가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="Telnet,FTP,SMTP,DNS 서비스를 사용하는 경우 설정 파일을 통해 로그온 시 경고 메시지 설정"


BANNER_WARNING_PATTERN='warning|unauthori[sz]ed|authorized (users|personnel) only|prohibited|경고|무단|접속.?금지'

# Classify file evidence without exposing the message in the report.
banner_file_status() {
    local file="$1" result
    if [[ ! -e "$file" ]]; then
        printf '%s' '없음'
    elif [[ ! -f "$file" ]]; then
        printf '%s' '일반 파일 아님'
    else
        grep -qiE "$BANNER_WARNING_PATTERN" "$file" 2>/dev/null
        result=$?
        case "$result" in
            0) printf '%s' '경고 문구 확인' ;;
            1) printf '%s' '경고 문구 확인 필요' ;;
            *) printf '%s' '조회 불가' ;;
        esac
    fi
}

audit_banner_service() {
    local label="$1"
    shift
    audit_linux_inet_services "$@"
    if [[ "$diagnosis_result" != GOOD ]]; then
        service_checks=$((service_checks + 1))
    fi
    service_evidence+=$'\n'"${label} ${command_result}"
}

# GNU inetutils-telnetd does not use /etc/issue.net for its built-in greeting.
telnet_banner_evidence() {
    local config=/etc/inetd.conf package modes mode
    [[ -e "$config" ]] || return 0
    package=$(dpkg-query -W -f='${db:Status-Status}' inetutils-telnetd 2>/dev/null)
    if [[ ! -f "$config" ]] || ! modes=$(awk -v gnu="$package" '
        /^[[:space:]]*#/ { next }
        {
            service = $1
            sub(/^.+:/, "", service)
            if (service !~ /^telnet(\/tcp6?)?$/) next
            if (gnu != "installed" || !($6 == "/usr/sbin/telnetd" ||
                 ($6 == "/usr/sbin/tcpd" && $7 == "/usr/sbin/telnetd"))) {
                print "unknown"
                next
            }
            hide=custom=other=0
            for (i=8; i<=NF; i++) {
                if ($i ~ /^#/) break
                if ($i == "-h" || $i == "--no-hostinfo") hide=1
                else if ($i ~ /^(-E|--exec-login)/) custom=1
                else other=1
            }
            if (custom) print "custom"
            else if (other) print "unknown"
            else if (hide) print "hidden"
            else print "default"
        }
    ' "$config" 2>/dev/null); then
        printf '\nTelnet inetd 배너 설정 조회 불가'
        return
    fi
    while IFS= read -r mode; do
        case "$mode" in
            default) printf '\nTelnet inetd GNU 기본 호스트 인사말' ;;
            hidden) printf '\nTelnet inetd GNU 호스트 인사말 숨김 및 실제 경고 문구 검토 필요' ;;
            custom) printf '\nTelnet inetd GNU 사용자 지정 로그인 프로그램의 경고 문구 검토 필요' ;;
            unknown) printf '\nTelnet inetd 실제 배너 검토 필요' ;;
        esac
    done <<< "$modes"
}

# Use each running BIND instance's configuration and report counts only.
bind_banner_evidence() {
    local comm name config versions arg
    local -a args=()
    local count=0 warnings=0 missing=0 other=0 unresolved=0 index
    for comm in /proc/[0-9]*/comm; do
        if ! { IFS= read -r name < "$comm"; } 2>/dev/null || [[ "$name" != named ]]; then
            continue
        fi
        count=$((count + 1))
        args=()
        config=/etc/bind/named.conf
        if ! { mapfile -d '' -t args < "${comm%/comm}/cmdline"; } 2>/dev/null || (( ${#args[@]} == 0 )); then
            unresolved=$((unresolved + 1))
            continue
        fi
        for ((index=1; index<${#args[@]}; index++)); do
            arg=${args[index]}
            case "$arg" in
                -t|-t?*) config=""; break ;;
                -c) config=${args[index+1]-}; index=$((index + 1)) ;;
                -c?*) config=${arg#-c} ;;
            esac
        done
        if [[ "$config" != /* || ! -f "$config" ]] ||
           ! versions=$(set -o pipefail; timeout 10 named-checkconf -p -x "$config" 2>/dev/null |
               awk '$1 == "version" { print }' 2>/dev/null); then
            unresolved=$((unresolved + 1))
        elif [[ -z "$versions" ]]; then
            missing=$((missing + 1))
        elif ! grep -viE "$BANNER_WARNING_PATTERN" <<< "$versions" >/dev/null; then
            warnings=$((warnings + 1))
        else
            other=$((other + 1))
        fi
    done
    printf 'BIND 실행 %d개, 경고 문구 %d개, version 설정 없음 %d개, 문구 검토 필요 %d개, 조회 불가 %d개' \
        "$count" "$warnings" "$missing" "$other" "$unresolved"
}


# Read a standalone vsftpd instance's selected config without emitting banner text.
vsftpd_banner_status() {
    local config="$1" settings banner_file banner
    if [[ "$config" != /* || ! -f "$config" ]] ||
       ! settings=$(awk '
           /^banner_file=/ { file=substr($0, index($0, "=")+1) }
           /^ftpd_banner=/ { banner=substr($0, index($0, "=")+1) }
           END { print file; printf "%s", banner }
       ' "$config" 2>/dev/null); then
        printf '%s' '조회 불가'
        return
    fi

    if [[ "$settings" != *$'\n'* ]]; then
        banner_file="$settings"
        banner=""
    else
        banner_file=${settings%%$'\n'*}
        banner=${settings#*$'\n'}
    fi
    if [[ -n "$banner_file" ]]; then
        if [[ "$banner_file" == /* ]]; then
            printf '파일 배너 %s' "$(banner_file_status "$banner_file")"
        else
            printf '%s' '상대 경로 배너 파일 검토 필요'
        fi
    elif [[ -z "$banner" ]]; then
        printf '%s' '기본 인사말'
    elif grep -qiE "$BANNER_WARNING_PATTERN" <<< "$banner"; then
        printf '%s' '인라인 경고 문구 확인'
    else
        printf '%s' '인라인 문구 검토 필요'
    fi
}

vsftpd_banner_evidence() {
    local comm name result
    local -a args=()
    for comm in /proc/[0-9]*/comm; do
        if ! { IFS= read -r name < "$comm"; } 2>/dev/null || [[ "$name" != vsftpd ]]; then
            continue
        fi
        args=()
        if ! { mapfile -d '' -t args < "${comm%/comm}/cmdline"; } 2>/dev/null || (( ${#args[@]} == 0 )); then
            result="조회 불가"
        elif (( ${#args[@]} == 1 )); then
            result=$(vsftpd_banner_status /etc/vsftpd.conf)
        elif (( ${#args[@]} == 2 )) && [[ "${args[1]}" == /* ]]; then
            result=$(vsftpd_banner_status "${args[1]}")
        else
            result="사용자 지정 기동 인자 검토 필요"
        fi
        printf '\nvsftpd 설정 FTP 배너 %s' "$result"
    done
}

# DisplayLogin paths can depend on the user and configuration context.
proftpd_banner_evidence() {
    local config directives directive path result
    local includes=0 configured=0
    for config in /etc/proftpd/proftpd.conf /etc/proftpd.conf; do
        [[ -e "$config" ]] || continue
        if [[ ! -f "$config" ]] || ! directives=$(awk '
            tolower($1) == "include" { print "include"; next }
            tolower($1) == "displaylogin" {
                sub(/^[[:space:]]*[^[:space:]]+/, "")
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
                print "display " $0
            }
        ' "$config" 2>/dev/null); then
            printf '\nProFTPD 표준 설정 조회 불가'
            continue
        fi
        includes=0
        configured=0
        while IFS= read -r directive; do
            case "$directive" in
                include) includes=$((includes + 1)) ;;
                'display '*)
                    configured=$((configured + 1))
                    path=${directive#display }
                    if [[ "$path" == \"*\" ]]; then
                        path=${path:1:${#path}-2}
                    elif [[ "$path" == *[[:space:]]* ]]; then
                        path=""
                    fi
                    result="사용자 또는 설정 문맥 검토 필요"
                    if [[ "$path" == /* && "$path" != *%* ]]; then
                        result=$(banner_file_status "$path")
                    fi
                    printf '\nProFTPD 표준 설정 DisplayLogin 파일 %s' "$result"
                    ;;
            esac
        done <<< "$directives"
        printf '\nProFTPD 표준 설정 DisplayLogin 선언 %d개, Include 선언 %d개' "$configured" "$includes"
    done
}

sendmail_banner_evidence() {
    local config="/etc/mail/sendmail.cf" banner result
    local debian_default='=$j Sendmail $v/$Z; $b; (No UCE/UBE) $?{client_addr}logging access from: ${client_name}(${client_resolve})-$_$.'
    [[ -e "$config" ]] || return 0
    if [[ ! -f "$config" ]] || ! banner=$(awk '
        /^O[[:space:]]+SmtpGreetingMessage[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, "")
            count++
            value=$0
        }
        /^De/ { legacy=1 }
        END {
            if (legacy || count > 1) exit 2
            if (count == 1) print "=" value
        }
    ' "$config" 2>/dev/null); then
        result="설정 조회 불가 또는 중복·레거시 설정 검토 필요"
    elif [[ -z "$banner" || "$banner" == '=$j Sendmail $v ready at $b' ||
            "$banner" == '=$j Sendmail $v/$Z; $b' || "$banner" == "$debian_default" ]]; then
        result="기본 인사말"
    elif [[ "$banner" != *'$'* ]] && grep -qiE "$BANNER_WARNING_PATTERN" <<< "${banner#=}"; then
        result="경고 문구 확인"
    else
        result="문구 검토 필요"
    fi
    printf '\nSendmail 표준 설정 SMTP 배너 %s' "$result"
}

# Query standard SMTP configurations without recording banner text or host names.
smtp_banner_evidence() {
    local label="$1" banner defaults overrides
    local result="조회 불가"

    case "$label" in
        Postfix)
            command -v postconf >/dev/null 2>&1 || return 0
            if banner=$(timeout 10 postconf -h smtpd_banner 2>/dev/null) &&
               defaults=$(timeout 10 postconf -d -h smtpd_banner 2>/dev/null) &&
               overrides=$(timeout 10 postconf -P 2>/dev/null); then
                if grep -qE '/smtpd_banner[[:space:]]*=' <<< "$overrides"; then
                    printf '%s' 'Postfix 서비스별 smtpd_banner 재정의 검토 필요'
                    return 0
                fi
                result="문구 검토 필요"
            fi
            ;;
        Exim)
            command -v exim4 >/dev/null 2>&1 || return 0
            defaults='$smtp_active_hostname ESMTP Exim $version_number $tod_full'
            if banner=$(timeout 10 exim4 -bP smtp_banner 2>/dev/null) && [[ "$banner" == 'smtp_banner = '* ]]; then
                banner=${banner#smtp_banner = }
                result="문구 검토 필요"
            fi
            ;;
    esac
    if [[ "$result" == '문구 검토 필요' ]]; then
        if [[ "$banner" == "$defaults" || ( "$label" == Postfix && "$banner" == '$myhostname ESMTP $mail_name (Debian/GNU)' ) ]]; then
            result="기본 인사말"
        elif [[ "$banner" != *'$'* ]] && grep -qiE "$BANNER_WARNING_PATTERN" <<< "$banner"; then
            result="경고 문구 확인"
        fi
    fi
    printf '%s 표준 설정 SMTP 배너 %s' "$label" "$result"
}


diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    local service_evidence="" service_checks=0
    local issue motd issue_net ssh_banner ssh_config ssh
    issue=$(banner_file_status /etc/issue)
    motd=$(banner_file_status /etc/motd)
    issue_net=$(banner_file_status /etc/issue.net)
    ssh="설정 조회 불가 또는 미설치"
    if command -v sshd >/dev/null 2>&1 && ssh_config=$(sshd -T 2>/dev/null); then
        ssh_banner=$(awk '$1 == "banner" { sub(/^[^[:space:]]+[[:space:]]+/, ""); print; exit }' <<< "$ssh_config")
        ssh="배너 미설정"
        if [[ -n "$ssh_banner" && "$ssh_banner" != none ]]; then
            ssh=$(banner_file_status "$ssh_banner")
        fi
    fi

    audit_banner_service Telnet 'telnet' '23' '^(telnetd|in[.]telnetd)$' telnet telnetd
    service_evidence+="$(telnet_banner_evidence)"
    audit_banner_service FTP 'ftp' '21|990' '^(vsftpd|proftpd|pure-ftpd|in[.]ftpd|ftpd)$' ftp vsftpd proftpd pure-ftpd
    service_evidence+="$(vsftpd_banner_evidence)$(proftpd_banner_evidence)"
    audit_banner_service SMTP 'smtp|submission|smtps' '25|465|587' '^(master|sendmail|exim|exim4)$' smtp postfix exim4 sendmail
    local smtp_product smtp_evidence
    for smtp_product in Postfix Exim; do
        smtp_evidence=$(smtp_banner_evidence "$smtp_product")
        if [[ -n "$smtp_evidence" ]]; then
            service_evidence+=$'\n'"$smtp_evidence"
        fi
    done
    service_evidence+="$(sendmail_banner_evidence)"
    audit_banner_service DNS 'domain' '53' '^(named|unbound|dnsmasq|knotd|pdns_server)$' bind9 named unbound dnsmasq knot pdns

    service_evidence+=$'\n'"$(bind_banner_evidence)"
    command_executed="표준 배너 파일 확인, sshd -T, inetd·xinetd 설정 및 로컬 서비스 상태 조회, FTP 배너 설정, named-checkconf -p -x, postconf, exim4 -bP smtp_banner, Sendmail 설정"
    command_result="/etc/issue ${issue}, /etc/motd ${motd}, SSH ${ssh}, Telnet 후보 파일 /etc/issue.net ${issue_net}${service_evidence}"
    local ssh_requires_review=0 ssh_scoped_config
    if [[ -e /etc/ssh/sshd_config ]] || command -v sshd >/dev/null 2>&1; then
        if [[ "$ssh" != '경고 문구 확인' ]]; then
            ssh_requires_review=1
        elif ! ssh_scoped_config=$(awk '
            tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ { scoped=1 }
            END { print scoped+0 }
        ' /etc/ssh/sshd_config 2>/dev/null) || [[ "$ssh_scoped_config" != 0 ]]; then
            ssh_requires_review=1
            command_result+=$'\n'"SSH Include·Match 적용 범위 및 접속 조건별 배너 확인 필요"
        fi
    fi

    if [[ "$issue" == '경고 문구 확인' && "$motd" == '경고 문구 확인' ]] &&
       (( service_checks == 0 && ssh_requires_review == 0 )) &&
       command -v ss >/dev/null 2>&1 && ss -H -tuln >/dev/null 2>&1; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="표준 서버 경고 문구를 확인했습니다. 확인 범위에서 추가 서비스 경고 문구 검토 대상이 발견되지 않았습니다."
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="서버 및 사용 중인 서비스에 실제로 적용되는 경고 메시지를 항목별 증거와 함께 확인하세요."
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
