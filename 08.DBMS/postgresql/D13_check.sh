#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용
# @Description : 가이드라인 제품 및 운영체제 적용 범위 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-13"
ITEM_NAME="불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용"
GUIDELINE_PURPOSE="불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
GUIDELINE_THREAT="불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음"
GUIDELINE_CRITERIA_GOOD="불필요한 ODBC/OLE-DB가 설치되지 않은 경우"
GUIDELINE_CRITERIA_BAD="불필요한 ODBC/OLE-DB가 설치된 경우"
GUIDELINE_REMEDIATION="불필요한 ODBC/OLE-DB 제거"

pg_item_query() {
    printf '%s\n' 'SELECT pg_catalog.version()'
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


result="MANUAL"
status="수동진단"
summary="대상 DB 서버의 운영체제를 확인한 뒤 Windows의 ODBC/OLE DB 데이터 원본과 드라이버를 승인 목록과 대조하세요."
evidence="대상 서버 운영체제를 확인하지 못했습니다."
query="$(pg_item_query)"
host="${DB_HOST:-${PGHOST:-localhost}}"
if version=$(PGCONNECT_TIMEOUT=5 PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" \
    pg_catalog_read postgres -XAtw -v ON_ERROR_STOP=1 -h "$host" -p "${DB_PORT:-5432}" -U "${DB_ADMIN_USER:-postgres}" \
        -d postgres -c "$query" </dev/null 2>/dev/null) && [[ "$version" != *[[:cntrl:]]* ]]; then
    # The build triplet identifies the server. Compiler and package names can mention other OSes.
    pattern='^PostgreSQL [0-9]+(\.[0-9]+)+[^,]* on ([a-zA-Z0-9_.-]+), compiled by .+, (32|64)-bit$'
    if [[ "$version" =~ $pattern ]]; then
        platform="${BASH_REMATCH[2]}"
        if [[ "$platform" =~ ^[A-Za-z0-9_]+-([A-Za-z0-9_]+-)?(linux(-(gnu[a-z0-9]*|musl[a-z0-9]*))?|darwin[0-9.]*|freebsd[0-9.]*|openbsd[0-9.]*|netbsd[0-9.]*|solaris[0-9.]*|aix[0-9.]*|hpux[0-9.]*)$ ]]; then
            result="N/A"
            evidence="PostgreSQL 서버 빌드 플랫폼: $platform"
        elif [[ "$platform" =~ -(mingw(32|64)|windows(-msvc)?)$ ]]; then
            evidence="PostgreSQL 서버 빌드 플랫폼: $platform"
        fi
    elif [[ "$version" =~ ^PostgreSQL[[:space:]][0-9.]+,[[:space:]]compiled[[:space:]]by[[:space:]]Visual[[:space:]]C\+\+[[:space:]]build[[:space:]][0-9]+,[[:space:]](32|64)-bit$ ]]; then
        evidence="PostgreSQL 서버가 Windows용 Visual C++ 빌드를 보고했습니다."
    fi
fi
if [[ "$result" == "N/A" ]]; then
    status="N/A"
    summary="조회한 대상 DB 서버는 Unix 계열 빌드입니다. D-13은 Windows 데이터 원본과 드라이버에 적용됩니다."
fi

pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "$query" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
