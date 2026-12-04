#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-15
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 관리자이외의사용자가오라클리스너의접속을통해리스너로그및trace파일에대한변경제한
# @Description : Oracle 리스너 로그 및 trace 파일 접근권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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

RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

# Run-all 모드 확인 (다중 환경 변수 지원 - PowerShell 표준화)
# 향후 표준: UNIX_RUNALL_MODE 사용 권장
# 하위 호환성: 기존 환경 변수들도 지원 (WS/PC/DBMS_RUNALL_MODE)
is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

# Escape JSON string content while preserving UTF-8 and line boundaries.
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

# JSON 내용만 생성 (T027 - mode check 없음)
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

# 결과 파일 경로 생성 (T026)
# 사용법: create_result_file_path <item_id> [<script_dir>]
# script_dir이 없으면 SCRIPT_DIR 사용 (호환성 유지)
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

# JSON 결과 생성 및 저장 (T027)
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

    echo "${result_path}.json"
}

# 텍스트 결과 생성 및 저장 (T028) - Appendix C 형식 준수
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

# 이중 결과 생성 (JSON + Text)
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

# 결과 파일 존재 확인 (FR-003: 생성 실패 시 exit 1)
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

# Inspect a path and its lexical and resolved parent directories.
# Caller provides the trusted Oracle owner, path list and counters.

check_path_mode() {
    local path="$1" metadata mode owner prior key
    key="$(realpath "$path" 2>/dev/null)" || key="$path"
    for prior in ${checked_paths[@]+"${checked_paths[@]}"}; do
        [[ "$prior" != "$key" ]] || return 0
    done
    checked_paths+=("$key")
    if ! metadata="$(stat -Lc '%a %u' -- "$path" 2>/dev/null ||
                     stat -Lf '%Op %u' "$path" 2>/dev/null)" ||
       [[ ! "$metadata" =~ ^([0-7]{1,6})[[:blank:]]([0-9]+)$ ]]; then
        uncertain=$((uncertain + 1))
        return
    fi
    mode=$((8#${BASH_REMATCH[1]} & 07777))
    owner="${BASH_REMATCH[2]}"
    checked=$((checked + 1))
    # Directory entries require both write and search access to modify.
    if { [[ -d "$path" ]] && (( (mode & 01003) == 0003 )); } ||
       { [[ ! -d "$path" ]] && (( mode & 0002 )); }; then
        writable=$((writable + 1))
    elif (( mode & 0022 )) || [[ "$owner" != 0 && "$owner" != "$oracle_owner" ]]; then
        uncertain=$((uncertain + 1))
    fi
}

check_path() {
    local path="$1" resolved parent
    if [[ "$path" != /* || "$path" =~ [[:cntrl:]] ]] ||
       ! resolved="$(realpath "$path" 2>/dev/null)" || [[ ! -e "$resolved" ]]; then
        uncertain=$((uncertain + 1))
        return
    fi
    check_path_mode "$resolved"
    for parent in "${path%/*}" "${resolved%/*}"; do
        while [[ -n "$parent" ]]; do
            check_path_mode "$parent"
            parent="${parent%/*}"
        done
    done
}

ITEM_ID="D-15"
ITEM_NAME="관리자이외의사용자가오라클리스너의접속을통해리스너로그및trace파일에대한변경제한"
SEVERITY="중"

GUIDELINE_PURPOSE="Listener 설정 파일 및 파라미터 변경 방지 옵션을 설정하여 비인가자의 Listener를 이용한 파라미터 변경을 방지하여 trace 파일 및 Listener 로그의 신뢰도를 유지하기 위함"
GUIDELINE_THREAT="비인가자가 Oracle의 LSNRCTL 유틸리티를 이용하여 Listener에 직접 접근할 경우, 명령어를 통해 Listener의 모든 파라미터를 변경할 수 있으며, 이로 인해 trace 파일이나 Listener 로그 파일을 변경할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Listener 관련 설정 파일에 대한 권한이 관리자로 설정되어 있으며, Listener로 파라미터를 변경할 수 없게 옵션이 설정된 경우"
GUIDELINE_CRITERIA_BAD="Listener 관련 설정 파일에 대한 권한이 일반 사용자로 설정되어 있고, Listener로 파라미터를 변경할 수 없게 옵션이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="주요 파일 및 로그 파일에 대한 권한을 관리자로 제한"

diagnose() {
    local -a checked_paths=()
    local listener="${CIIP_ORACLE_LISTENER:-LISTENER}"
    local output config log alias oracle_owner="" binary setting="UNKNOWN"
    local start_date start_epoch="" config_epoch="" config_age="시작 시각 비교 불가"
    local result="MANUAL" status="수동진단" evidence=""
    local checked=0 writable=0 uncertain=0 predates_start=0
    local summary="지정한 리스너의 설정 경로와 관리 변경 제한을 확인하세요."

    if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
       output="$(LC_ALL=C lsnrctl status "$listener" 2>/dev/null)"; then
        alias="$(sed -nE 's/^Alias[[:blank:]]+([^[:space:]]+)[[:space:]]*$/\1/p' <<< "$output")"
        config="$(sed -nE 's/^Listener Parameter File[[:blank:]]+(\/.*)$/\1/p' <<< "$output")"
        log="$(sed -nE 's/^Listener Log File[[:blank:]]+(\/.*)$/\1/p' <<< "$output")"
        alias="$(printf '%s' "$alias" | tr '[:lower:]' '[:upper:]')"
        if [[ "$alias" == "$(printf '%s' "$listener" | tr '[:lower:]' '[:upper:]')" &&
              "$config" == /* && ! "$config" =~ [[:cntrl:]] && -f "$config" && -r "$config" ]]; then
            if binary="$(command -v tnslsnr)" && [[ "$binary" == /* ]]; then
                oracle_owner="$(stat -Lc '%u' -- "$binary" 2>/dev/null ||
                                stat -Lf '%u' "$binary" 2>/dev/null)" || oracle_owner=""
            fi
            check_path "$config"
            if [[ "$log" == /* && -f "$log" ]]; then
                check_path "$log"
            else
                uncertain=$((uncertain + 1))
            fi
            setting="$(LC_ALL=C awk -v name="$listener" '
                BEGIN { key="ADMIN_RESTRICTIONS_" toupper(name) }
                {
                    sub(/#.*/, "")
                    line=toupper($0)
                    sub(/^[[:space:]]*/, "", line)
                    sub(/[[:space:]]*$/, "", line)
                    split(line, parts, "=")
                    field=parts[1]
                    sub(/[[:space:]]*$/, "", field)
                    if (field == "IFILE") included=1
                    if (field == key) {
                        matches++
                        value=parts[2]
                        sub(/^[[:space:]]*/, "", value)
                        if (line ~ /=.*=/ || (value != "ON" && value != "OFF")) invalid=1
                    }
                }
                END {
                    if (included || matches > 1 || invalid) print "UNKNOWN"
                    else if (matches == 1) print value
                    else print "OFF"
                }
            ' < "$config")" || setting="UNKNOWN"
            start_date="$(sed -nE 's/^Start Date[[:blank:]]+([0-9]{2}-[A-Z]{3}-[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2})[[:blank:]]*$/\1/p' <<< "$output")"
            if [[ -n "$start_date" ]]; then
                start_epoch="$(LC_ALL=C date -d "$start_date" +%s 2>/dev/null ||
                               LC_ALL=C date -j -f '%d-%b-%Y %H:%M:%S' "$start_date" +%s 2>/dev/null)" || start_epoch=""
            fi
            config_epoch="$(stat -Lc '%Y' -- "$config" 2>/dev/null ||
                            stat -Lf '%m' "$config" 2>/dev/null)" || config_epoch=""
            if [[ "$start_epoch" =~ ^[0-9]+$ && "$config_epoch" =~ ^[0-9]+$ ]]; then
                config_age="설정 파일이 리스너 시작 시각 이후 또는 같은 초에 수정됨"
                if (( config_epoch < start_epoch )); then
                    predates_start=1
                    config_age="설정 파일이 리스너 시작 전에 수정됨"
                fi
            fi
            evidence="ADMIN_RESTRICTIONS 설정값 ${setting}, ${config_age}, 권한 조회 ${checked}건, 공개 쓰기 ${writable}건, 추가 확인 ${uncertain}건"
            if [[ "$setting" == OFF ]] && (( predates_start && writable )); then
                result="VULNERABLE" status="취약"
                summary="리스너 설정의 관리 변경 제한이 꺼져 있고 관련 파일 또는 경로에 공개 쓰기 권한이 있습니다."
            elif [[ "$setting" == ON && -n "$oracle_owner" ]] &&
                 (( predates_start && ! writable && ! uncertain )); then
                result="GOOD" status="양호"
                summary="리스너 설정 파일에서 관리 변경 제한이 활성화되어 있고 설정·로그 경로의 수정 권한이 제한됩니다."
            else
                summary="리스너 관리 변경 제한과 설정·로그·trace 경로의 실제 수정 권한을 함께 확인하세요."
            fi
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "lsnrctl status, read-only listener.ora and stat" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
