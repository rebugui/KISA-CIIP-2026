#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 데이터베이스의주요설정파일,비밀번호파일등과같은주요파일들의접근권한이적절하게설정
# @Description : Oracle 주요 설정파일 및 비밀번호 파일 접근권한 확인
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

run_oracle_sql() {
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}"
    local port="${DBMS_PORT:-${ORACLE_PORT:-1521}}"
    local service="${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}"
    local user="${DBMS_USER:-${ORACLE_USER:-system}}"
    local password="${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}"
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ &&
       "$port" =~ ^[0-9]{1,5}$ && "$service" =~ ^[A-Za-z0-9_.-]+$ &&
       "$user" =~ ^[A-Za-z][A-Za-z0-9_$#]*$ && -n "$password" &&
       "$password" != *'"'* && "$password" != *$'\n'* && "$password" != *$'\r'* ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    {
        printf '%s\n' 'WHENEVER OSERROR EXIT FAILURE' 'WHENEVER SQLERROR EXIT FAILURE' \
            'SET DEFINE OFF ECHO OFF VERIFY OFF'
        printf 'CONNECT %s/"%s"@//%s:%s/%s\n' "$user" "$password" "$host" "$port" "$service"
        cat
        printf '\nEXIT SUCCESS\n'
    } | (
        unset DBMS_PASSWORD ORACLE_PASSWORD
        exec sqlplus -L -s /nolog 2>/dev/null
    )
}

query_critical_file_inventory() {
    run_oracle_sql <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH files AS (
    SELECT 'REDO' AS kind, member AS path FROM v$logfile
    UNION ALL
    SELECT 'CONTROL', name FROM v$controlfile
    UNION ALL
    SELECT 'PASSWORD', file_name FROM v$passwordfile_info WHERE file_name IS NOT NULL
    UNION ALL
    SELECT 'SPFILE', value FROM v$parameter WHERE name = 'spfile' AND value IS NOT NULL
)
SELECT 'CIIP:D14:HOST:' || SYS_CONTEXT('USERENV', 'SERVER_HOST') || ':END' FROM dual
UNION ALL
SELECT 'CIIP:D14:COUNT:' || COUNT(*) || ':END' FROM files
UNION ALL
SELECT 'CIIP:D14:FILE:' || kind || ':' || path || ':END' FROM files;
ORACLE_SQL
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

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의주요설정파일,비밀번호파일등과같은주요파일들의접근권한이적절하게설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

diagnose() {
    local -a checked_paths=()
    local home="${ORACLE_HOME:-}" admin="${TNS_ADMIN:-}" oracle_owner=""
    local result="MANUAL" status="수동진단"
    local summary="Oracle 서버에서 설치 및 네트워크 설정 경로와 파일 권한을 확인하세요."
    local checked=0 writable=0 uncertain=0
    local output line kind path host expected="" seen=0 redo=0 control=0 password=0 spfile=0

    if [[ "$home" == /* && "$home" != / && -d "$home" ]]; then
        admin="${admin:-${home%/}/network/admin}"
        oracle_owner="$(stat -Lc '%u' -- "$home/bin/oracle" 2>/dev/null ||
                        stat -Lf '%u' "$home/bin/oracle" 2>/dev/null)" || oracle_owner=""
        for path in "$home/bin/oracle" "$home/bin" "$home/lib" "$home/dbs" "$admin" "$admin/listener.ora"; do
            check_path "$path"
        done
        for path in "$admin"/*.ora "$home"/dbs/init*.ora; do
            if [[ -e "$path" || -L "$path" ]]; then
                check_path "$path"
            fi
        done
        if host="$(hostname)" && output="$(query_critical_file_inventory)" &&
           [[ -n "$host" && "$(awk '/^CIIP:D14:HOST:/{print}' <<< "$output")" == "CIIP:D14:HOST:${host}:END" ]]; then
            while IFS= read -r line; do
                if [[ "$line" =~ ^CIIP:D14:COUNT:([0-9]{1,9}):END$ && -z "$expected" ]]; then
                    expected="${BASH_REMATCH[1]}"
                elif [[ "$line" =~ ^CIIP:D14:FILE:(REDO|CONTROL|PASSWORD|SPFILE):(.+):END$ ]]; then
                    kind="${BASH_REMATCH[1]}"
                    path="${BASH_REMATCH[2]}"
                    seen=$((seen + 1))
                    case "$kind" in
                        REDO) redo=1 ;;
                        CONTROL) control=1 ;;
                        PASSWORD) password=1 ;;
                        SPFILE) spfile=1 ;;
                    esac
                    if [[ -f "$path" ]]; then
                        check_path "$path"
                    else
                        uncertain=$((uncertain + 1))
                    fi
                fi
            done <<< "$output"
        fi
        if (( writable )); then
            result="VULNERABLE" status="취약"
            summary="Oracle 주요 파일 또는 관련 디렉터리에 모든 사용자 쓰기 권한이 있습니다."
        elif [[ "$expected" == "$seen" && -n "$oracle_owner" ]] &&
             (( redo && control && password && spfile && ! uncertain )); then
            result="GOOD" status="양호"
            summary="조회한 Oracle 주요 파일 및 관련 경로에 그룹·기타 사용자 쓰기 권한이 없습니다."
        else
            summary="주요 파일 목록, 경로 또는 소유자·그룹의 수정 권한을 추가로 확인하세요."
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "권한 조회 ${checked}건, 공개 쓰기 ${writable}건, 추가 확인 ${uncertain}건, 카탈로그 파일 ${seen}개" \
        "read-only Oracle critical file inventory and stat" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
