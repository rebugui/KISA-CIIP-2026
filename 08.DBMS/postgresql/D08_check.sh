#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-08
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 안전한 암호화 알고리즘 사용
# @Description : 로그인 역할의 비밀번호 검증 알고리즘 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-08"
ITEM_NAME="안전한 암호화 알고리즘 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함"
GUIDELINE_THREAT="SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="SHA-256 이상의 암호화 알고리즘 적용"

pg_item_query() {
    printf '%s\n' "SELECT 'CIIP:D08:' || COUNT(*) || ':' ||
        COUNT(*) FILTER (WHERE rolpassword LIKE 'SCRAM-SHA-256\$%') || ':' ||
        COUNT(*) FILTER (WHERE rolpassword ~ '^md5[0-9a-f]{32}\$') || ':END'
        FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL;"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence="- 비밀번호 검증 형식: 확인 불가"
    local summary="대상 PostgreSQL 서버의 활성 비밀번호 계정 검증 형식을 확인하세요."
    local query="$(pg_item_query)"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -d postgres -c "$query" </dev/null 2>/dev/null)" &&
        [[ "$state" =~ ^CIIP:D08:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) scram=$((10#${BASH_REMATCH[2]})) md5=$((10#${BASH_REMATCH[3]}))
        local unknown=$((total - scram - md5))
        if (( unknown >= 0 )); then
            evidence="- 비밀번호가 설정된 로그인 역할: ${total}개"
            evidence+=$'\n'"- SCRAM-SHA-256: ${scram}개"$'\n'"- MD5: ${md5}개"$'\n'"- 확인 필요: ${unknown}개"
            if (( total )); then
                pg_report_details "신규 비밀번호의 기본 암호 방식" "SHOW password_encryption;"
                pg_report_details "역할" "SELECT rolname || ': ' || CASE
                    WHEN rolpassword LIKE 'SCRAM-SHA-256\$%' THEN 'SCRAM-SHA-256'
                    WHEN rolpassword ~ '^md5[0-9a-f]{32}\$' THEN 'MD5' ELSE '확인 필요' END
                    FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL ORDER BY rolname;"
            fi
            if (( md5 )); then
                result="VULNERABLE" status="취약"
                summary="로그인 역할에 MD5 비밀번호 검증 형식이 남아 있습니다."
            elif (( total && ! unknown )); then
                result="GOOD" status="양호"
                summary="확인된 로그인 역할의 비밀번호 검증 형식이 모두 SCRAM-SHA-256입니다."
            fi
        fi
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
