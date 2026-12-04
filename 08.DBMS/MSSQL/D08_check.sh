#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-08
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 안전한암호화알고리즘사용
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-08"
ITEM_NAME="안전한암호화알고리즘사용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함"
GUIDELINE_THREAT="SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="SHA-256 이상의 암호화 알고리즘 적용"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D08:', COUNT(*), ':',
            COUNT(CASE WHEN SUBSTRING(password_hash,1,1) IN (0x02,0x03) THEN 1 END), ':',
            COUNT(CASE WHEN SUBSTRING(password_hash,1,1) = 0x01 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
SQL
}

diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 SQL Server의 전체 로그인 검증 형식을 읽을 수 있는 관리자 권한을 확인하세요."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
        [[ "$state" =~ ^CIIP:D08:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) strong=$((10#${BASH_REMATCH[2]})) weak=$((10#${BASH_REMATCH[3]}))
        local unknown=$((total - strong - weak))
        if (( unknown >= 0 )); then
            evidence="활성 SQL 로그인 ${total}개, 버전 2·3 검증값 ${strong}개, 버전 1 검증값 ${weak}개, 확인 필요 ${unknown}개"
            if (( weak )); then
                result="VULNERABLE" status="취약"
                summary="활성 SQL 로그인에 레거시 비밀번호 검증 형식이 남아 있습니다."
            elif (( total && ! unknown )); then
                result="GOOD" status="양호"
                summary="활성 SQL 로그인에 SHA-512 기반의 버전 2 또는 3 검증 형식이 적용됩니다."
            else
                summary="활성 SQL 로그인 또는 저장된 검증 형식을 확정할 수 없습니다."
            fi
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server verifier format counts" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
