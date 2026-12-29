#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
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
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

pg_item_query() {
    printf '%s\n' "SELECT 'D:' || current_setting('data_directory')
        UNION ALL
        SELECT DISTINCT 'F:' || path FROM (
            SELECT setting AS path FROM pg_catalog.pg_settings
            WHERE name IN ('config_file', 'hba_file', 'ident_file')
            UNION SELECT sourcefile FROM pg_catalog.pg_file_settings
        ) AS paths WHERE path IS NOT NULL;"
}

pg_auth_paths_query() {
    printf '%s\n' "SELECT DISTINCT 'F:' || file_name FROM (
                            SELECT file_name FROM pg_catalog.pg_hba_file_rules
                            UNION SELECT file_name FROM pg_catalog.pg_ident_file_mappings
                        ) AS files WHERE file_name IS NOT NULL"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


read_mode() {
    local mode
    if ! mode=$(command_exec stat -c '%a' "$1" 2>/dev/null); then
        mode=$(command_exec stat -f '%Op' "$1" 2>/dev/null) || return 1
        mode=${mode: -4}
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

inspect_ancestor_modes() {
    local parent="$1" physical seen mode
    if ! physical="$(cd -P -- "$parent" 2>/dev/null &&
        ciip_exec_with_display "cd -P -- $(command_quote "$parent") && " "" pwd -P)" || [[ "$physical" != "$parent" ]]; then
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
    local command_result="- 대상 서버와 동일한 파일시스템 사용 여부: 미확인" command_executed=""
    local rows version auth_rows path mode kind parent
    local -a checked_parents=()
    local files=0 directories=0 parents=0 unsafe=0 incomplete=0
    local inventory="$(pg_item_query)"

    if [[ "${CIIP_POSTGRES_LOCAL_FILESYSTEM:-0}" == 1 ]]; then
        command_result="- 활성 설정 파일 목록: 확인 불가"
        inspection_summary="서버의 활성 설정 파일 목록을 조회할 수 없습니다."
        if check_postgresql_tools && prompt_postgresql_connection && require_target_filesystem &&
            rows="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c "$inventory" 2>/dev/null)" && [[ -n "$rows" ]]; then
            if ! version="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c "$(pg_version_number_query)" </dev/null 2>/dev/null)" ||
                [[ ! "$version" =~ ^[0-9]{5,6}$ ]]; then
                incomplete=1
            elif (( 10#$version >= 160000 )); then
                if auth_rows="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                    -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                    -c "$(pg_auth_paths_query)" </dev/null 2>/dev/null)"; then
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
                        if (( (8#$mode & 0022) != 0 )); then unsafe=$((unsafe + 1)); fi
                        ;;
                    *) incomplete=1; continue ;;
                esac
                parent=${path%/*}
                inspect_ancestor_modes "${parent:-/}"
            done <<< "$rows"
            command_result="- 설정 파일: ${files}개"$'\n'"- 데이터 디렉터리: ${directories}개"
            command_result+=$'\n'"- 상위 디렉터리: ${parents}개"$'\n'"- 권한 초과: ${unsafe}개"
            if (( incomplete )); then command_result+=$'\n- 확인 범위: 일부 경로 또는 권한 확인 불가'; fi
            if (( unsafe )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="설정 파일, 데이터 디렉터리 또는 그 상위 경로에 가이드 권한 범위를 초과한 항목이 있습니다."
            elif (( incomplete || files < 3 || directories != 1 )); then
                inspection_summary="설정 파일, 데이터 디렉터리 또는 그 상위 경로의 권한 일부를 확인할 수 없습니다."
            else
                inspection_summary="활성 설정 파일과 데이터 디렉터리에 그룹·기타 사용자의 수정 권한이 없음을 확인했습니다. 로그와 psql 히스토리 및 별도 설정 경로의 권한을 추가 확인하세요."
            fi
        elif ! pg_has_submission && ! command -v psql >/dev/null 2>&1; then
            command_none "psql 명령 없음"
        fi
    else
        command_none "대상 서버와 동일한 파일시스템인지 확인되지 않음"
    fi

    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" "$inspection_summary" \
        "$command_result" "$command_executed" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

source "$SCRIPT_DIR/lib/local_host.sh" || exit 1
require_target_filesystem() {
    local host="${PGHOSTADDR:-${DB_HOST:-${PGHOST:-localhost}}}"
    if [[ "$host" != /* || "$host" == *,* ]]; then
        catalog_require_server_host "$host" "주요 파일 및 상위 디렉터리의 소유자·권한과 ACL"
    fi
}
require_target_filesystem
diagnose
