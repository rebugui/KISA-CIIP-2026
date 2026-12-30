#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-01
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 기본 계정의 비밀번호, 정책 등을 변경하여 사용
# @Description : DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

pg_item_query() {
    printf '%s\n' "SELECT 'CIIP:D01:' || CASE
        WHEN COUNT(*) = 0 THEN 'UNKNOWN'
        WHEN COUNT(*) FILTER (WHERE rolcanlogin) = 0 THEN 'LOCKED'
        WHEN COUNT(*) FILTER (WHERE rolcanlogin AND rolpassword IS NULL) > 0 THEN 'ACTIVE_WITHOUT_PASSWORD'
        ELSE 'ACTIVE'
    END || ':END' FROM pg_catalog.pg_authid WHERE oid = 10 OR rolname = 'postgres';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence="- 기본 관리자 계정: 확인 불가"
    local summary="대상 PostgreSQL 서버의 기본 관리자 계정 상태와 조회 권한을 확인하세요."
    local query="$(pg_item_query)"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -d postgres -c "$query" </dev/null 2>/dev/null)"; then
        case "$state" in
            CIIP:D01:LOCKED:END)
                result="GOOD" status="양호" evidence="- 기본 관리자 계정: 로그인 비활성화 (NOLOGIN)"
                summary="확인된 기본 관리자 계정 모두 로그인이 비활성화되어 있습니다."
                ;;
            CIIP:D01:ACTIVE_WITHOUT_PASSWORD:END)
                evidence="- 기본 관리자(OID 10 또는 postgres) 중 비밀번호 미설정 로그인 계정 있음"
                local names display
                if ! pg_has_submission && names="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                    "${connection[@]}" -d postgres -c "SELECT json_agg(rolname ORDER BY oid) FROM pg_catalog.pg_authid
                    WHERE (oid = 10 OR rolname = 'postgres') AND rolcanlogin AND rolpassword IS NULL" </dev/null 2>/dev/null)" &&
                    [[ "$names" == \[*\] ]]; then
                    ciip_display_name display "$names"
                    evidence+=$'\n'"- 미설정 역할: $display"
                fi
                summary="기본 계정의 실제 적용 인증 방식과 초기 비밀번호 변경·잠금 기준을 확인하세요."
                ;;
            CIIP:D01:ACTIVE:END)
                evidence="- 로그인 가능 계정의 비밀번호 인증 정보: 설정됨"
                summary="계정 관리 기록에서 초기 비밀번호 변경 여부와 관리자 계정 정책을 확인하세요."
                ;;
        esac
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
