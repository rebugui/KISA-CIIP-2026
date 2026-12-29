#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용
# @Description : 대상 서버 운영체제와 Windows 데이터 원본 및 드라이버 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-13"
ITEM_NAME="불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

mysql_item_sql() {
    cat <<'SQL'
SELECT @@GLOBAL.version_compile_os;
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

result="MANUAL"
status="수동진단"
summary="대상 DB 서버의 운영체제를 확인한 뒤 Windows의 ODBC/OLE DB 데이터 원본과 드라이버를 승인 목록과 대조하세요."
evidence="- MySQL 서버 빌드 운영체제: 확인 불가"
if system=$(mysql_item_rows); then
    mysql_rows_ready=1
    case "$system" in
        Win32|Win64|Windows) evidence="- MySQL 서버 빌드 운영체제: $system" ;;
        Linux|FreeBSD|OpenBSD|NetBSD|SunOS|AIX|HP-UX|Darwin) result="N/A" ;;
        *)
            if [[ "$system" =~ ^(macos|osx|solaris|freebsd)[0-9]+(\.[0-9]+)*$ ]]; then result="N/A"; fi ;;
    esac
    if [[ "$result" == "N/A" ]]; then evidence="- MySQL 서버 빌드 운영체제: $system"; fi
fi
if ! command -v mysql >/dev/null 2>&1; then evidence+=$'\n- mysql: 명령 없음'; fi
if [[ "$result" == "N/A" ]]; then
    status="N/A"
    summary="조회한 대상 DB 서버는 Unix 계열 빌드입니다. D-13은 Windows 데이터 원본과 드라이버에 적용됩니다."
fi

catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
