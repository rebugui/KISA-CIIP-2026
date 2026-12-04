#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-54
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 중
# @Title       : 암호화되지 않은 FTP 서비스 비활성화
# @Description : 암호화되지 않은 FTP 서비스 실행 여부 확인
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



ITEM_ID="U-54"
ITEM_NAME="암호화되지 않은 FTP 서비스 비활성화"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="암호화되지 않은 FTP 서비스를 비활성화함으로써 계정 및 중요 정보 유출 방지하기 위함"
GUIDELINE_THREAT="암호화되지 않은 FTP 서비스를 사용할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="암호화되지 않은 FTP 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="암호화되지 않은 FTP 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="암호화되지 않은 FTP 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_linux_inet_services 'ftp' '21|990' '^(vsftpd|proftpd|pure-ftpd|in[.]ftpd|ftpd)$' \
        ftp vsftpd proftpd pure-ftpd wu-ftpd

    local file options found=0
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] || continue
        found=1
        if options="$(awk -F= '
            /^[[:space:]]*#/ { next }
            {
                gsub(/[[:space:]]/, "", $1)
                gsub(/[[:space:]]/, "", $2)
                if ($1 ~ /^(ssl_enable|force_local_logins_ssl|force_local_data_ssl|anonymous_enable)$/ &&
                    $2 ~ /^(YES|NO)$/) values[$1]=$2
            }
            END {
                printf "TLS=%s, 로컬 로그인 TLS 강제=%s, 로컬 데이터 TLS 강제=%s, 익명 접근=%s",
                    values["ssl_enable"], values["force_local_logins_ssl"],
                    values["force_local_data_ssl"], values["anonymous_enable"]
            }
        ' "$file" 2>/dev/null)"; then
            command_result+=$'\n'"${file} ${options}"
        else
            command_result+=$'\n'"${file} 조회 불가"
        fi
    done
    if [[ "$diagnosis_result" != GOOD ]] || (( found > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 FTP 서비스의 평문 로그인과 데이터 전송 차단 여부를 확인하세요."
    fi
    command_executed+=" 및 vsftpd의 TLS 관련 옵션 확인"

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
