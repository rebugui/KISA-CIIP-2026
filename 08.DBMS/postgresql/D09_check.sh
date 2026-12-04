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
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 일정횟수의로그인실패시이에대한잠금정책설정
# @Description : PostgreSQL auth_delay 확장 및 pg_hba.conf로 로그인 실패 잠금 정책 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-09"
ITEM_NAME="일정횟수의로그인실패시이에대한잠금정책설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함"
GUIDELINE_THREAT="일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인 시도 횟수를 제한하는 값을 설정한 경우"
GUIDELINE_CRITERIA_BAD="로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="로그인 시도 횟수 제한 값 설정"

pg_item_query() {
    printf '%s\n' "SELECT 'CIIP:D09:' ||
        CASE WHEN EXISTS (
            SELECT 1 FROM unnest(string_to_array(current_setting('shared_preload_libraries'), ',')) AS m(module)
            WHERE btrim(module, ' \"') IN ('auth_delay', '\$libdir/auth_delay')
        ) AND EXISTS (
            SELECT 1 FROM pg_catalog.pg_settings
            WHERE name = 'auth_delay.milliseconds' AND vartype = 'integer' AND setting ~ '^[1-9][0-9]*$'
        )
        THEN 'DELAY' ELSE 'NO_DELAY_CONFIRMED' END || ':END';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local state evidence=""
    local summary="대상 PostgreSQL 서버의 로그인 실패 통제 증적을 확인하세요."
    local query="$(pg_item_query)"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -d postgres -c "$query" </dev/null 2>/dev/null)"; then
        case "$state" in
            CIIP:D09:DELAY:END)
                evidence="auth_delay 실패 응답 지연 적용"
                summary="인증 실패 응답 지연이 설정되어 있습니다. 실패 횟수 기준의 잠금은 인증 시스템에서 확인하세요."
                ;;
            CIIP:D09:NO_DELAY_CONFIRMED:END)
                evidence="활성 auth_delay 설정 증적 없음"
                summary="기관에서 사용하는 외부 인증 시스템 등의 실패 횟수 기준과 잠금 적용 증적을 확인하세요."
                ;;
        esac
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "read-only PostgreSQL auth_delay configuration" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
