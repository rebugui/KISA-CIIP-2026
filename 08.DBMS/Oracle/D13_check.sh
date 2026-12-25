#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용
# @Description : 사용하지 않는 불필요한 ODBC/OLE-DB가 설치되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

ITEM_ID="D-13"
ITEM_NAME="불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

query_database_platform() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
SELECT 'CIIP:D13:PLATFORM:' || platform_name || ':END' FROM SYS.V_$DATABASE;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-13
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_database_platform
    exit 0
fi

diagnose() {
    local result="MANUAL" status="수동진단" output platform
    local command='SELECT platform_name FROM SYS.V_$DATABASE'
    local evidence="대상 DB의 운영체제를 확인하지 못했습니다."
    local summary="대상 DB의 운영체제를 확인하고 Windows이면 ODBC 데이터 원본과 OLE-DB 공급자의 사용 근거를 대조하세요."
    local row='^CIIP:D13:PLATFORM:([a-zA-Z0-9][][a-zA-Z0-9 ()._/-]{0,95}):END$'

    if output="$(run_oracle_sql query_database_platform)"; then
        # SQL*Plus can surround the row with blank lines or a connection notice.
        output=$(printf '%s\n' "$output" | awk '{ sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") } NF && $0 != "Connected." {print}')
        if [[ "$output" =~ $row ]]; then
            platform=${BASH_REMATCH[1]}
            evidence="대상 DB 플랫폼: $platform"
            case "$platform" in
                Linux|Linux\ *|Solaris\ *|Solaris\[tm\]\ *|AIX*|HP-UX*)
                    result="N/A"; status="N/A"
                    summary="조회한 대상 DB 플랫폼은 $platform 입니다. D-13의 적용 대상은 Windows OS입니다."
                    ;;
                *Windows*)
                    summary="대상 Windows의 32·64비트 ODBC 데이터 원본과 드라이버, OLE-DB 공급자를 확인하고 업무상 사용 근거와 대조하세요."
                    ;;
            esac
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "$command" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    diagnose "$@"
fi
