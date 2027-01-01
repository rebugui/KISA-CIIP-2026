#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-08
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 안전한 암호화 알고리즘 사용
# @Description : 안전한 암호화 알고리즘 사용 유무를 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-08"
ITEM_NAME="안전한 암호화 알고리즘 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함"
GUIDELINE_THREAT="SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="SHA-256 이상의 암호화 알고리즘 적용"

mysql_item_sql() {
    cat <<'SQL'
SELECT COUNT(*),
       COUNT(CASE WHEN plugin IN ('caching_sha2_password','sha256_password') THEN 1 END),
       COUNT(CASE WHEN plugin IN ('mysql_native_password','mysql_old_password') THEN 1 END)
FROM mysql.user
-- 비밀번호를 쓰지 않는 로컬 소켓 인증과 로그인 불가 계정은 대상이 아니다.
WHERE account_locked = 'N' AND plugin NOT IN ('auth_socket','unix_socket','mysql_no_login');
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

diagnose() {
    local stats total strong weak unknown
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 MySQL에 연결할 수 있는 계정과 mysql.user 조회 권한을 확인하세요."

    local mysql_display_submitted=0
    if mysql_item_rows stats &&
        [[ "$stats" =~ ^([0-9]{1,9})$'\t'([0-9]{1,9})$'\t'([0-9]{1,9})$ ]]; then
        mysql_rows_ready=1
        total=$((10#${BASH_REMATCH[1]}))
        strong=$((10#${BASH_REMATCH[2]}))
        weak=$((10#${BASH_REMATCH[3]}))
        unknown=$((total - strong - weak))
        if (( total && unknown >= 0 )); then
            evidence="- 활성 계정: ${total}개"$'\n'"- SHA-256 이상: ${strong}개"
            evidence+=$'\n'"- 레거시 플러그인: ${weak}개"$'\n'"- 추가 확인: ${unknown}개"
            mysql_details evidence "계정" "SELECT CONCAT(User, '@', Host, ': ', plugin,
                IF(plugin IN ('auth_socket','unix_socket','mysql_no_login'), ' (비밀번호를 쓰지 않아 제외)', ''))
                FROM mysql.user WHERE account_locked = 'N' ORDER BY User, Host"
            if (( weak )); then
                result="VULNERABLE"
                status="취약"
                summary="활성 계정에서 SHA-256 기준에 미달하는 인증 플러그인을 확인했습니다."
            elif (( ! unknown )); then
                result="GOOD"
                status="양호"
                summary="확인한 활성 계정이 모두 SHA-256 기반 인증 플러그인을 사용합니다."
            else
                summary="기타 인증 플러그인의 알고리즘 또는 외부 인증 방식을 확인하세요."
            fi
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ "${total:-}" == 0 && "${unknown:-}" == 0 ]]; then
            evidence="- 활성 계정: 0개"
        else
            evidence="- 활성 계정 수·인증 플러그인: 확인 불가 (유효한 조회 결과 없음)"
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
