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
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : PostgreSQL의 주요 설정 파일 및 디렉터리 권한 확인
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

init_postgresql_vars() {
    DB_ADMIN_USER="${DB_ADMIN_USER:-postgres}"
    DB_ADMIN_PASS="${DB_ADMIN_PASS:-}"
    DB_HOST="${DB_HOST:-localhost}"
    DB_PORT="${DB_PORT:-5432}"
    export DB_ADMIN_USER DB_ADMIN_PASS DB_HOST DB_PORT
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


ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

read_mode() {
    local mode
    if ! mode=$(stat -c '%a' "$1" 2>/dev/null); then
        mode=$(stat -f '%Op' "$1" 2>/dev/null) || return 1
        mode=${mode: -4}
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

inspect_ancestor_modes() {
    local parent="$1" physical seen mode
    if ! physical="$(cd -P -- "$parent" 2>/dev/null && pwd -P)" || [[ "$physical" != "$parent" ]]; then
        incomplete=1
        return 0
    fi
    while :; do
        for seen in ${checked_parents[@]+"${checked_parents[@]}"}; do
            [[ "$parent" != "$seen" ]] || return 0
        done
        checked_parents+=("$parent")
        if mode="$(read_mode "$parent")"; then
            parents=$((parents + 1))
            # Other users need both write and search access to change directory entries.
            if (( (8#$mode & 01003) == 0003 )); then unsafe=$((unsafe + 1)); fi
        else
            incomplete=1
        fi
        [[ "$parent" != / ]] || return 0
        parent="${parent%/*}"
        parent="${parent:-/}"
    done
}

diagnose() {
    local diagnosis_result="MANUAL" status="수동진단"
    local inspection_summary="대상 서버와 같은 파일시스템에서 실행하고 CIIP_POSTGRES_LOCAL_FILESYSTEM=1을 지정하세요."
    local command_result="" command_executed="psql (configuration inventory), stat"
    local rows version auth_rows path mode kind parent
    local -a checked_parents=()
    local files=0 directories=0 parents=0 unsafe=0 incomplete=0
    local inventory="SELECT 'D:' || current_setting('data_directory')
        UNION ALL
        SELECT DISTINCT 'F:' || path FROM (
            SELECT setting AS path FROM pg_catalog.pg_settings
            WHERE name IN ('config_file', 'hba_file', 'ident_file')
            UNION SELECT sourcefile FROM pg_catalog.pg_file_settings
        ) AS paths WHERE path IS NOT NULL;"

    if [[ "${CIIP_POSTGRES_LOCAL_FILESYSTEM:-0}" == 1 ]]; then
        inspection_summary="서버의 활성 설정 파일 목록을 조회할 수 없습니다."
        if check_postgresql_tools && prompt_postgresql_connection &&
            rows="$(PGPASSWORD="$DB_ADMIN_PASS" psql -XAt -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c "$inventory" 2>/dev/null)" && [[ -n "$rows" ]]; then
            if ! version="$(PGPASSWORD="$DB_ADMIN_PASS" psql -XAt -w -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c 'SHOW server_version_num' </dev/null 2>/dev/null)" ||
                [[ ! "$version" =~ ^[0-9]{5,6}$ ]]; then
                incomplete=1
            elif (( 10#$version >= 160000 )); then
                if auth_rows="$(PGPASSWORD="$DB_ADMIN_PASS" psql -XAt -w -v ON_ERROR_STOP=1 \
                    -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                    -c "SELECT DISTINCT 'F:' || file_name FROM (
                            SELECT file_name FROM pg_catalog.pg_hba_file_rules
                            UNION SELECT file_name FROM pg_catalog.pg_ident_file_mappings
                        ) AS files WHERE file_name IS NOT NULL" </dev/null 2>/dev/null)"; then
                    rows="$(printf '%s\n%s\n' "$rows" "$auth_rows" | LC_ALL=C sort -u)"
                else
                    incomplete=1
                fi
            fi
            while IFS= read -r path; do
                [[ -n "$path" ]] || continue
                kind="${path%%:*}"
                path="${path#*:}"
                if [[ "$path" != /* || "$path" == / || -L "$path" || "$path" =~ [[:cntrl:]] ]] ||
                    ! mode="$(read_mode "$path")"; then
                    incomplete=1
                    continue
                fi
                case "$kind" in
                    D)
                        [[ -d "$path" ]] || { incomplete=1; continue; }
                        directories=$((directories + 1))
                        if (( (8#$mode & 0022) != 0 )); then unsafe=$((unsafe + 1)); fi
                        ;;
                    F)
                        [[ -f "$path" ]] || { incomplete=1; continue; }
                        files=$((files + 1))
                        if (( (8#$mode & 07137) != 0 )); then unsafe=$((unsafe + 1)); fi
                        ;;
                    *) incomplete=1; continue ;;
                esac
                parent=${path%/*}
                inspect_ancestor_modes "${parent:-/}"
            done <<< "$rows"
            command_result="설정 파일 ${files}개, 데이터 디렉터리 ${directories}개, 상위 디렉터리 ${parents}개, 권한 초과 ${unsafe}개"
            if (( unsafe )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="설정 파일, 데이터 디렉터리 또는 그 상위 경로에 가이드 권한 범위를 초과한 항목이 있습니다."
            elif (( incomplete || files < 3 || directories != 1 )); then
                inspection_summary="설정 파일, 데이터 디렉터리 또는 그 상위 경로의 권한 일부를 확인할 수 없습니다."
            else
                inspection_summary="활성 설정 파일의 640 이하 권한과 데이터 디렉터리의 쓰기 제한을 확인했습니다. 로그와 psql 히스토리 및 별도 설정 경로의 권한을 추가 확인하세요."
            fi
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" "$inspection_summary" \
        "$command_result" "$command_executed" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
