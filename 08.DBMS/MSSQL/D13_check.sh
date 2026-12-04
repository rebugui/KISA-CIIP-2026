#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 중
# @Title       : 불필요한ODBC/OLE-DB데이터소스와드라이브를제거하여사용
# @Description : 불필요한ODBC/OLE-DB데이터소스와드라이브를제거하여사용 관리를 통한 DBMS 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-13"
ITEM_NAME="불필요한ODBC/OLE-DB데이터소스와드라이브를제거하여사용"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

mssql_item_sql() {
    cat <<'SQL'
SELECT CONCAT('CIIP:D13:', host_platform, ':END') FROM sys.dm_os_host_info;
SQL
}

diagnose() {
    local platform evidence=""
    local result="MANUAL" status="수동진단"
    local summary="대상 SQL Server의 호스트 OS를 확인할 수 없습니다. 대상이 Windows이면 해당 호스트에서 ODBC/OLE-DB 설치 및 사용 내역을 확인하세요."

    if platform="$(query_mssql_catalog "$(mssql_item_sql)")"; then
        case "$platform" in
            CIIP:D13:Linux:END)
                result="N/A" status="N/A" evidence="대상 SQL Server 호스트 OS: Linux"
                summary="가이드라인 D-13은 Windows OS에 적용됩니다. 별도 Windows 클라이언트는 해당 호스트에서 점검하세요."
                ;;
            CIIP:D13:Windows:END)
                evidence="대상 SQL Server 호스트 OS: Windows"
                summary="대상 Windows 호스트의 32비트 및 64비트 ODBC 관리자에서 사용자·시스템 DSN과 드라이버를 확인하고 OLE DB 공급자 목록을 승인된 사용 내역과 대조하세요."
                ;;
        esac
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server host platform query" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
