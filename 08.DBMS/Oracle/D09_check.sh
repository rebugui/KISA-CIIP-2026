#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-09
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 일정 횟수의 로그인 실패 시 이에 대한 잠금 정책 설정
# @Description : DBMS 설정 중 일정 횟수의 로그인 실패 시 계정 잠금 정책에 대한 설정이 되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_login_lock_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
-- Resolve per-account DEFAULT resources against the DEFAULT profile.
WITH profiles AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'FAILED_LOGIN_ATTEMPTS' THEN LIMIT END) AS attempts,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_LOCK_TIME' THEN LIMIT END) AS lock_time
    FROM SYS.DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_LOCK_TIME')
    GROUP BY PROFILE
), settings AS (
    SELECT CASE WHEN p.attempts = 'DEFAULT' THEN d.attempts ELSE p.attempts END AS attempts,
           CASE WHEN p.lock_time = 'DEFAULT' THEN d.lock_time ELSE p.lock_time END AS lock_time
    FROM SYS.DBA_USERS u
    LEFT JOIN profiles p ON p.PROFILE = u.PROFILE
    LEFT JOIN profiles d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
      AND u.ACCOUNT_STATUS NOT LIKE '%LOCKED%'
      AND (u.ORACLE_MAINTAINED = 'N' OR u.USERNAME IN ('SYS', 'SYSTEM'))
), computed AS (
    SELECT CASE
        WHEN attempts = 'UNLIMITED' OR REGEXP_LIKE(TRIM(attempts), '^0+$') THEN 'DISABLED'
        WHEN REGEXP_LIKE(TRIM(lock_time), '^0+([.,]0+)?$') THEN 'DISABLED'
        WHEN REGEXP_LIKE(TRIM(attempts), '^[1-9][0-9]*$')
          AND (lock_time = 'UNLIMITED' OR
               REGEXP_LIKE(TRIM(lock_time), '^([1-9][0-9]*([.,][0-9]+)?|0?[.,][0-9]*[1-9][0-9]*)$'))
          THEN 'ENABLED'
        ELSE 'UNKNOWN'
    END AS state
    FROM settings
)
SELECT 'CIIP:D09:' || COUNT(*) || ':' ||
       COUNT(CASE WHEN state = 'ENABLED' THEN 1 END) || ':' ||
       COUNT(CASE WHEN state = 'DISABLED' THEN 1 END) || ':END'
FROM computed;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-09
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_login_lock_inventory
    exit 0
fi

ITEM_ID="D-09"
ITEM_NAME="일정 횟수의 로그인 실패 시 이에 대한 잠금 정책 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함"
GUIDELINE_THREAT="일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인 시도 횟수를 제한하는 값을 설정한 경우"
GUIDELINE_CRITERIA_BAD="로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="로그인 시도 횟수 제한 값 설정"

diagnose() {
    local output stats total enabled disabled unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스의 사용자와 프로파일을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_login_lock_inventory)"; then
        stats="$(awk '/^CIIP:D09:/{print}' <<< "$output")"
        if [[ "$stats" =~ ^CIIP:D09:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
            total=$((10#${BASH_REMATCH[1]}))
            enabled=$((10#${BASH_REMATCH[2]}))
            disabled=$((10#${BASH_REMATCH[3]}))
            unknown=$((total - enabled - disabled))
            if (( total && unknown >= 0 )); then
                evidence="활성 비밀번호 계정 ${total}개, 실패 후 잠금 적용 ${enabled}개, 잠금 정책 비활성 ${disabled}개, 확인 필요 ${unknown}개"
                if (( disabled )); then
                    result="VULNERABLE"
                    status="취약"
                    summary="로그인 실패 제한 또는 잠금 시간이 적용되지 않은 계정이 있습니다."
                elif (( ! unknown )); then
                    result="GOOD"
                    status="양호"
                    summary="확인된 활성 비밀번호 계정에 로그인 실패 후 잠금 정책이 적용됩니다."
                else
                    summary="일부 계정에 적용된 프로파일의 값을 확인하세요."
                fi
            fi
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle login lock policy counts" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
