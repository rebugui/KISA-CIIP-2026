#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-09
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 일정횟수의로그인실패시이에대한잠금정책설정
# @Description : MySQL connection_control 플러그인으로 로그인 실패 잠금 정책 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-09"
ITEM_NAME="일정횟수의로그인실패시이에대한잠금정책설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함"
GUIDELINE_THREAT="일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인 시도 횟수를 제한하는 값을 설정한 경우"
GUIDELINE_CRITERIA_BAD="로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="로그인 시도 횟수 제한 값 설정"

diagnose() {
    local query stats total restricted unrestricted unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL에 연결할 수 있는 계정과 mysql.user 조회 권한을 확인하세요."
    query="
        WITH account_policy AS (
            SELECT plugin,
                   COALESCE(JSON_UNQUOTE(JSON_EXTRACT(User_attributes,
                       '$.Password_locking.failed_login_attempts')), '0') AS attempts,
                   COALESCE(JSON_UNQUOTE(JSON_EXTRACT(User_attributes,
                       '$.Password_locking.password_lock_time_days')), '0') AS lock_days
            FROM mysql.user
            WHERE account_locked = 'N'
              AND user NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
        ), classified AS (
            SELECT CASE
                WHEN plugin NOT IN ('caching_sha2_password','sha256_password','mysql_native_password')
                    THEN 'UNKNOWN'
                WHEN attempts NOT REGEXP '^[0-9]{1,5}$'
                  OR lock_days NOT REGEXP '^(-1|[0-9]{1,5})$' THEN 'UNKNOWN'
                WHEN attempts+0 = 0 OR lock_days+0 = 0 THEN 'UNRESTRICTED'
                ELSE 'RESTRICTED'
            END AS policy
            FROM account_policy
        )
        SELECT COUNT(*),
               COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END),
               COUNT(CASE WHEN policy = 'UNRESTRICTED' THEN 1 END)
        FROM classified
    "

    if stats="$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "$query" 2>/dev/null)" &&
        [[ "$stats" =~ ^([0-9]{1,9})$'\t'([0-9]{1,9})$'\t'([0-9]{1,9})$ ]]; then
        total=$((10#${BASH_REMATCH[1]}))
        restricted=$((10#${BASH_REMATCH[2]}))
        unrestricted=$((10#${BASH_REMATCH[3]}))
        unknown=$((total - restricted - unrestricted))
        if (( total && unknown >= 0 )); then
            evidence="활성 계정 ${total}개, 실패 횟수에 따른 잠금 ${restricted}개, 잠금 정책 없음 ${unrestricted}개, 추가 확인 ${unknown}개"
            if (( unrestricted )); then
                result="VULNERABLE"
                status="취약"
                summary="로그인 실패 횟수 또는 잠금 시간이 설정되지 않은 활성 계정이 있습니다."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 활성 계정에 로그인 실패 횟수와 잠금 시간이 설정됐습니다."
            else
                summary="외부 인증 계정의 잠금 정책 또는 명확하지 않은 카탈로그 값을 확인하세요."
            fi
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 서버 설정을 조회하지 못했습니다."
        else
            evidence="활성 계정 수와 로그인 실패 잠금 정책 판정에 필요한 조회 결과를 확보하지 못했습니다."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only mysql.user failed-login locking policy counts" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
