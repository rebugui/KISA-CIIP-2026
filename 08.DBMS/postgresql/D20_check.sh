#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-20
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 하
# @Title       : 인가되지않은Object Owner의제한
# @Description : 인가되지않은Object Owner의제한 관리를 통한 DBMS 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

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

check_postgresql_tools() {
    local missing_tools=()

    if ! command -v psql &>/dev/null; then
        missing_tools+=("psql")
    fi

    if [ ${#missing_tools[@]} -gt 0 ]; then
        return 1
    fi
    return 0
}

handle_missing_tools() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local dbms_name=""
    local required_tools=""

    dbms_name="PostgreSQL"
    required_tools="psql, pg_isready (optional)"

    local inspection_summary="${dbms_name} 클라이언트 도구가 설치되지 않았습니다. ${required_tools} 설치가 필요합니다."
    local command_result="Required tools not found"
    local command_executed="command -v [required_tool]"

    # Pass through guideline variables
    save_dual_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

init_postgresql_vars() {
    DB_ADMIN_USER="${DB_ADMIN_USER:-postgres}"
    DB_ADMIN_PASS="${DB_ADMIN_PASS:-}"
    DB_HOST="${DB_HOST:-localhost}"
    DB_PORT="${DB_PORT:-5432}"
    export DB_ADMIN_USER DB_ADMIN_PASS DB_HOST DB_PORT
}

check_postgresql_service() {
    if ! command -v pg_isready &>/dev/null; then
        echo "WARNING: pg_isready not found. Skipping service check." >&2
        return 0  # Continue, but warn
    fi

    if ! PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_isready -h "${DB_HOST}" -p "${DB_PORT}" \
        -U "${DB_ADMIN_USER:-postgres}" -d postgres &>/dev/null; then
        return 1  # Service not running
    fi
    return 0  # Service running
}

prompt_postgresql_connection() {
    init_postgresql_vars

    if [ -z "${DB_ADMIN_PASS}" ]; then
        echo "[INFO] PostgreSQL 연결 정보 입력이 필요합니다."
        read -p "PostgreSQL Host [${DB_HOST}]: " input_host
        DB_HOST="${input_host:-$DB_HOST}"

        read -p "PostgreSQL Port [${DB_PORT}]: " input_port
        DB_PORT="${input_port:-$DB_PORT}"

        read -p "PostgreSQL Username [${DB_ADMIN_USER}]: " input_user
        DB_ADMIN_USER="${input_user:-$DB_ADMIN_USER}"

        read -s -p "PostgreSQL Password: " input_pass
        echo ""
        DB_ADMIN_PASS="${input_pass}"
    fi

    # 3회 재시도 로직 (FR-018)
    local retry_count=0
    local max_retries=3

    while [ $retry_count -lt $max_retries ]; do
        # PostgreSQL 연결 테스트
        if PGPASSWORD="${DB_ADMIN_PASS}" psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" -d postgres -c "SELECT 1;" &>/dev/null; then
            echo "[INFO] PostgreSQL 연결 성공"
            export DB_ADMIN_USER DB_ADMIN_PASS DB_HOST DB_PORT
            return 0
        fi

        ((retry_count++)) || true
        if [ $retry_count -lt $max_retries ]; then
            echo "[WARN] PostgreSQL 연결 실패 (${retry_count}/${max_retries}). 2초 후 재시도..."
            sleep 2
        fi
    done

    return 1
}

get_postgresql_connection_info() {
    echo "psql -h ${DB_HOST} -p ${DB_PORT} -U ${DB_ADMIN_USER} -d postgres"
}

handle_dbms_not_running() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local dbms_name=""

    dbms_name="PostgreSQL"

    local inspection_summary="${dbms_name} 서비스가 실행 중이지 않습니다. 서비스 시작 후 진단이 필요합니다."
    local command_result="${dbms_name} service not running"
    local command_executed=""

    # Get appropriate check command
    command_executed="pg_isready -h ${DB_HOST} -p ${DB_PORT} -U ${DB_ADMIN_USER:-postgres} -d postgres"

    # Pass through guideline variables
    save_dual_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

handle_dbms_connection_failed() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local dbms_name=""

    dbms_name="PostgreSQL"

    local inspection_summary="${dbms_name} 연결에 실패했습니다. 3회 재시도 후 실패. 수동으로 확인이 필요합니다."
    local command_result="Connection failed after 3 retries"
    local command_executed=$(get_postgresql_connection_info)

    # Pass through guideline variables
    save_dual_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

diagnose_postgresql_role_policy() {
    local policy_variable="$1" policy_file="$2" role_label="$3" inventory="$4"
    local database="${5:-postgres}"
    local allow_empty=0
    if [[ "$ITEM_ID" == D-20 ]]; then allow_empty=1; fi
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}"

    # FR-022: Check required tools
    if ! check_postgresql_tools; then
        handle_missing_tools "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi


    local diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # Initialize PostgreSQL connection variables
    init_postgresql_vars

    # PostgreSQL 서비스 확인
    if ! check_postgresql_service; then
        handle_dbms_not_running "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    # PostgreSQL 연결 시도 (FR-018)
    if ! prompt_postgresql_connection; then
        handle_dbms_connection_failed "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    local roles counts total excess
    local roles_query="SELECT CASE WHEN rolname IS NULL OR rolname ~ '[[:cntrl:]]' THEN '0:'
        ELSE '1:' || rolname END FROM (${inventory}) AS inventory ORDER BY rolname;"
    command_executed="psql (read-only role inventory)"
    inspection_summary="${role_label} 목록을 조회할 수 없습니다."
    if [[ ! "$database" =~ [[:cntrl:]] ]] &&
        roles=$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS}" psql -XAt -v ON_ERROR_STOP=1 \
            -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" \
            -c "$roles_query" 2>/dev/null); then
        inspection_summary="${policy_variable}에 한 줄에 하나씩 승인된 ${role_label} 목록을 지정하세요."
        if [[ -f "$policy_file" && -r "$policy_file" ]]; then
            if counts="$(awk -v allow_empty="$allow_empty" '
                FILENAME == ARGV[1] {
                    if ($0 == "" || $0 ~ /[[:cntrl:]]/) invalid=1
                    approved["1:" $0]=1
                    next
                }
                !NF && allow_empty { next }
                {
                    if ($0 !~ /^1:.+$/ || $0 ~ /[[:cntrl:]]/ || $0 in seen) invalid=1
                    seen[$0]=1
                    total++
                    if (!($0 in approved)) excess++
                }
                END {
                    if (invalid || (!total && !allow_empty)) exit 1
                    print total+0, excess+0
                }
            ' /dev/fd/3 - 3< "$policy_file" <<< "$roles")"; then
                read -r total excess <<< "$counts"
                command_result="${role_label} ${total}개, 승인 목록에 없는 역할 ${excess}개"
                if (( excess )); then
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="확인한 ${role_label} 중 일부가 승인 목록에 없습니다."
                else
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="확인한 ${role_label}이 모두 승인 목록에 포함됩니다."
                fi
            else
                inspection_summary="조회 결과와 승인 목록의 형식을 확인하고 다시 점검하세요."
            fi
        fi
    fi

    if [[ "$ITEM_ID" == D-20 ]]; then
        inspection_summary+=" 선택한 데이터베이스의 판정입니다. 다른 데이터베이스는 해당 승인 목록으로 각각 점검하세요."
    fi

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    verify_result_saved "${ITEM_ID}"

    return 0
}


ITEM_ID="D-20"
ITEM_NAME="인가되지않은Object Owner의제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"


# Inventory user relations, routines and schemas in the selected database.
object_owners="
    SELECT r.rolname
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    UNION
    SELECT r.rolname
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    UNION
    SELECT CASE WHEN r.rolname = 'pg_database_owner' THEN db_owner.rolname ELSE r.rolname END
    FROM pg_catalog.pg_namespace n
    LEFT JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
    JOIN pg_catalog.pg_database d ON d.datname = current_database()
    LEFT JOIN pg_catalog.pg_roles db_owner ON db_owner.oid = d.datdba
    WHERE left(n.nspname, 3) <> 'pg_' AND n.nspname <> 'information_schema'
    "

diagnose_postgresql_role_policy CIIP_POSTGRES_APPROVED_OBJECT_OWNERS \
    "${CIIP_POSTGRES_APPROVED_OBJECT_OWNERS:-}" "객체 소유자 역할" "$object_owners" \
    "${CIIP_POSTGRES_DATABASE:-postgres}"
