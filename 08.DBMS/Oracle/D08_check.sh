#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-08
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 안전한 암호화 알고리즘 사용
# @Description : 해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_password_verifier_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
-- Read only the format labels; never select verifier contents.
WITH formatted AS (
    SELECT TRIM(PASSWORD_VERSIONS) AS versions
    FROM SYS.DBA_USERS
    WHERE AUTHENTICATION_TYPE = 'PASSWORD'
      AND ACCOUNT_STATUS NOT LIKE '%LOCKED%'
      AND (ORACLE_MAINTAINED = 'N' OR USERNAME IN ('SYS', 'SYSTEM'))
)
SELECT 'CIIP:D08:' || COUNT(*) || ':' ||
       COUNT(CASE WHEN versions = '12C' THEN 1 END) || ':' ||
       COUNT(CASE WHEN REGEXP_LIKE(versions, '(^|[[:space:]])(10G|11G)([[:space:]]|$)') THEN 1 END) ||
       ':END'
FROM formatted;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-08
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_password_verifier_inventory
    exit 0
fi

ITEM_ID="D-08"
ITEM_NAME="안전한 암호화 알고리즘 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함"
GUIDELINE_THREAT="SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="SHA-256 이상의 암호화 알고리즘 적용"

diagnose() {
    local output stats total strong weak unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스의 DBA_USERS 비밀번호 검증 형식을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_password_verifier_inventory)"; then
        stats="$(awk '/^CIIP:D08:/{print}' <<< "$output")"
        if [[ "$stats" =~ ^CIIP:D08:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
            total=$((10#${BASH_REMATCH[1]}))
            strong=$((10#${BASH_REMATCH[2]}))
            weak=$((10#${BASH_REMATCH[3]}))
            unknown=$((total - strong - weak))
            if (( total && unknown >= 0 )); then
                evidence="활성 비밀번호 계정 ${total}개, 12C 전용 ${strong}개, 10G·11G 포함 ${weak}개, 확인 필요 ${unknown}개"
                if (( weak )); then
                    result="VULNERABLE"
                    status="취약"
                    summary="활성 계정에 10G 또는 11G의 레거시 비밀번호 검증 형식이 남아 있습니다."
                elif (( ! unknown )); then
                    result="GOOD"
                    status="양호"
                    summary="확인된 활성 비밀번호 계정에 SHA-512 기반 12C 검증 형식이 적용됩니다."
                else
                    summary="일부 계정의 검증 형식을 확정할 수 없습니다."
                fi
            fi
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle DBA_USERS password format counts" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
