#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-05
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 비밀번호 재사용에 대한 제약 설정
# @Description : 비밀번호 재사용 제약 설정 유무를 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-05"
ITEM_NAME="비밀번호 재사용에 대한 제약 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="비밀번호 재사용 제약 설정 적용 여부를 점검하여 비밀번호 변경 시 이전 비밀번호 재사용을 제약하여 형식적인 비밀번호 변경을 원천적으로 차단하기 위함"
GUIDELINE_THREAT="비밀번호 재사용 제약 설정이 적용되어 있지 않을 경우 비밀번호 변경 전 사용했던 비밀번호를 재사용함으로써 비인가자의 계정 비밀번호 추측 공격에 대한 시간을 더 많이 허용하여 비밀번호 유출 위험이 증가함"
GUIDELINE_CRITERIA_GOOD="비밀번호 재사용 제한 설정을 적용한 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 재사용 제한 설정을 적용하지 않은 경우"
GUIDELINE_REMEDIATION="PASSWORD_REUSE_TIME, PASSWORD_REUSE_MAX 파라미터 설정"

mysql_item_sql() {
    cat <<'SQL'
WITH account_policy AS (
    SELECT plugin,
           COALESCE(Password_reuse_history, @@GLOBAL.password_history) AS reuse_history,
           COALESCE(Password_reuse_time, @@GLOBAL.password_reuse_interval) AS reuse_days
    FROM mysql.user
    -- 비밀번호를 쓰지 않는 로컬 소켓 인증과 로그인 불가 계정은 대상이 아니다.
    WHERE account_locked = 'N' AND plugin NOT IN ('auth_socket','unix_socket','mysql_no_login')
), classified AS (
    SELECT CASE
        WHEN plugin NOT IN ('caching_sha2_password','sha256_password','mysql_native_password')
            THEN 'UNKNOWN'
        WHEN reuse_history > 0 OR reuse_days > 0 THEN 'RESTRICTED'
        WHEN reuse_history = 0 AND reuse_days = 0 THEN 'UNRESTRICTED'
        ELSE 'UNKNOWN'
    END AS policy
    FROM account_policy
)
SELECT COUNT(*),
       COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END),
       COUNT(CASE WHEN policy = 'UNRESTRICTED' THEN 1 END)
FROM classified;
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

diagnose() {
    local stats total restricted unrestricted unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL에 연결할 수 있는 계정과 mysql.user 조회 권한을 확인하세요."

    local mysql_display_submitted=0
    if mysql_item_rows stats &&
        [[ "$stats" =~ ^([0-9]{1,9})$'\t'([0-9]{1,9})$'\t'([0-9]{1,9})$ ]]; then
        mysql_rows_ready=1
        total=$((10#${BASH_REMATCH[1]}))
        restricted=$((10#${BASH_REMATCH[2]}))
        unrestricted=$((10#${BASH_REMATCH[3]}))
        unknown=$((total - restricted - unrestricted))
        if (( total && unknown >= 0 )); then
            evidence="- 활성 계정: ${total}개"$'\n'"- 재사용 제한: ${restricted}개"
            evidence+=$'\n'"- 재사용 제한 없음: ${unrestricted}개"$'\n'"- 추가 확인: ${unknown}개"
            mysql_details evidence "계정" "SELECT CONCAT(User, '@', Host, ': ', plugin,
                IF(plugin IN ('auth_socket','unix_socket','mysql_no_login'), ' (비밀번호를 쓰지 않아 제외)',
                   CONCAT(', 재사용 금지 횟수 ', COALESCE(Password_reuse_history, @@GLOBAL.password_history),
                          ', 기간 ', COALESCE(Password_reuse_time, @@GLOBAL.password_reuse_interval), '일')))
                FROM mysql.user WHERE account_locked = 'N' ORDER BY User, Host"
            if (( unrestricted )); then
                result="VULNERABLE"
                status="취약"
                summary="비밀번호 재사용 횟수 및 기간 제한이 모두 해제된 활성 계정이 있습니다."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 활성 계정에 비밀번호 재사용 제한이 적용됩니다."
            else
                summary="외부 인증 계정의 재사용 정책 또는 명확하지 않은 카탈로그 값을 확인하세요."
            fi
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ "${total:-}" == 0 && "${unknown:-}" == 0 ]]; then
            evidence="- 활성 계정: 0개"
        else
            evidence="- 활성 계정 수·재사용 정책: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi
    if ! command -v mysql >/dev/null 2>&1; then evidence+=$'\n- mysql: 명령 없음'; fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
