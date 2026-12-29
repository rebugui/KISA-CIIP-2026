#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : D-01
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : 기본 계정의 비밀번호, 정책 등을 변경하여 사용
# @Description : DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

mysql_item_sql() {
    cat <<'SQL'
SELECT COUNT(CASE WHEN User = 'root' THEN 1 END),
       COUNT(CASE WHEN User = 'root' AND account_locked = 'N' THEN 1 END),
       COUNT(CASE WHEN account_locked = 'N' AND
            User IN ('', 'root')
              AND plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')
              AND COALESCE(authentication_string,'') = '' THEN 1 END)
FROM mysql.user;
SQL
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# CHANGED/UNCHANGED는 담당자 진술이며 변경 이력의 자동 검증 결과가 아닙니다.
# 실제 카탈로그의 빈 비밀번호/전체 잠금 외에는 후속 증적 대조가 필요합니다.
diagnose() {
    local stats roots active risks mysql_display_submitted
    local result="MANUAL" status="수동진단" evidence=""
    local review="${CIIP_MYSQL_DEFAULT_CREDENTIAL_REVIEW:-}"
    local summary="대상 MySQL 서버에 연결하고 설치 기본 계정의 잠금 및 초기 비밀번호 변경 이력을 확인하세요."
    if mysql_item_rows stats && [[ "$stats" =~ ^([0-9]{1,9})$'\t'([0-9]{1,9})$'\t'([0-9]{1,9})$ ]]; then
        mysql_rows_ready=1
        roots=$((10#${BASH_REMATCH[1]}))
        active=$((10#${BASH_REMATCH[2]}))
        risks=$((10#${BASH_REMATCH[3]}))
        evidence="- 기본 관리자: ${roots}개"$'\n'"- 활성 기본 관리자: ${active}개"
        evidence+=$'\n'"- 기본 비밀번호 인증의 활성 root/익명 계정 중 비밀번호 미설정: ${risks}개"
        mysql_details evidence "기본 계정" "SELECT CONCAT(IF(User = '', '(익명)', User), '@', Host, ': ', plugin,
                IF(account_locked = 'Y', ', 잠금', ', 활성'),
                IF(plugin IN ('caching_sha2_password','sha256_password','mysql_native_password')
                   AND COALESCE(authentication_string, '') = '', ', 비밀번호 미설정', ''))
            FROM mysql.user WHERE User IN ('root','') ORDER BY User, Host"
        if (( risks )); then
            result="VULNERABLE"
            status="취약"
            summary="비밀번호가 설정되지 않은 활성 기본 관리자 또는 익명 계정이 있습니다."
        elif (( roots && ! active )); then
            result="GOOD"
            status="양호"
            summary="조회한 모든 기본 관리자 계정이 잠겨 있습니다."
        fi
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="- mysql: 명령 없음"$'\n'"- 기본 계정 상태: 확인 불가 (mysql 클라이언트를 PATH에서 찾을 수 없음)"
        else
            evidence="- 기본 관리자 계정 수·잠금 상태: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi

    if [[ -n "$review" ]]; then
        evidence+=$'\n'"- 담당자 진술 (초기 비밀번호 변경): ${review}. 진술만으로 변경 여부를 확정하지 않습니다."
    fi
    if [[ "$result" == MANUAL ]]; then
        evidence+=$'\n'"- 후속 확인: 설치 기록과 계정별 비밀번호 변경 작업·승인 기록을 대조하여 초기 비밀번호 변경 여부를 확인하세요. 실제 비밀번호는 보고서에 기록하지 마세요."
        summary="초기 비밀번호 변경 이력은 담당자 진술과 별도의 작업·승인 기록을 대조하여 확인하세요."
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
