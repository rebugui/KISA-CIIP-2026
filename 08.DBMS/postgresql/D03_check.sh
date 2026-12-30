#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡도 정책 설정"

pg_item_query() {
    local max_days="$1"
    printf '%s\n' "SELECT 'CIIP:D03:' || COUNT(*) || ':' ||
            COUNT(*) FILTER (WHERE rolvaliduntil IS NULL OR
                rolvaliduntil > CURRENT_TIMESTAMP + make_interval(days => $max_days)) || ':END'
            FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL;"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local max_days="${CIIP_POSTGRESQL_PASSWORD_MAX_DAYS:-}" query state
    local result="MANUAL" status="수동진단" evidence="- 기관의 비밀번호 최대 사용 일수: 확인 불가"
    local summary="기관의 비밀번호 최대 사용 일수와 실제 복잡도 적용 증적을 확인하세요."
    local limit="미지정"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    if [[ -n "$max_days" ]]; then
        limit="형식 오류 (1부터 99999까지의 숫자로 지정)"
        evidence="- 기관의 비밀번호 최대 사용 일수: $limit"
    fi

    if [[ "$max_days" =~ ^[1-9][0-9]{0,4}$ ]]; then
        query="$(pg_item_query "$max_days")"
        evidence="- 비밀번호 만료 설정: 확인 불가"
        summary="대상 서버의 계정 만료 설정을 조회할 수 있는지 확인하세요."
        if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
            "${connection[@]}" -d postgres -c "$query" </dev/null 2>/dev/null)" &&
            [[ "$state" =~ ^CIIP:D03:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
            local total=$((10#${BASH_REMATCH[1]})) violations=$((10#${BASH_REMATCH[2]}))
            if (( violations <= total )); then
                evidence="- 비밀번호가 설정된 로그인 역할: ${total}개"$'\n'"- 만료 기준 초과 또는 무기한: ${violations}개"
                if (( total )); then
                    pg_report_details "역할" "SELECT rolname || ': ' || CASE WHEN rolvaliduntil IS NULL OR rolvaliduntil = 'infinity' THEN '무기한'
                        ELSE '만료 ' || rolvaliduntil::text END ||
                        CASE WHEN rolvaliduntil IS NULL OR rolvaliduntil > CURRENT_TIMESTAMP + make_interval(days => $max_days)
                             THEN ' (기준 초과)' ELSE '' END
                        FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL ORDER BY rolname;"
                fi
                if (( violations )); then
                    result="VULNERABLE" status="취약"
                    summary="기관 기준보다 긴 비밀번호 잔여 기간 또는 무기한 설정을 확인했습니다."
                else
                    summary="비밀번호의 최초 설정 시점과 실제 복잡도 검증을 기관 기준과 대조하세요."
                fi
            fi
        fi
        evidence+=$'\n'"- 기관의 비밀번호 최대 사용 일수: ${max_days}일"
    elif pg_has_submission; then
        command_none "유효한 기관 승인 최대 사용 일수가 지정되지 않음"
    elif state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -d postgres -c "SELECT COUNT(*) FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL;" \
        </dev/null 2>/dev/null)" && [[ "$state" =~ ^[0-9]{1,9}$ ]]; then
        # Without the institution's limit the expiry dates are shown only, never judged.
        evidence="- 비밀번호가 설정된 로그인 역할: ${state}개"
        if (( state )); then
            pg_report_details "역할" "SELECT regexp_replace(rolname, '[[:cntrl:]]', '?', 'g') || ': ' ||
                CASE WHEN rolvaliduntil IS NULL OR rolvaliduntil = 'infinity' THEN '무기한' ELSE '만료 ' || rolvaliduntil::text END
                FROM pg_catalog.pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL ORDER BY rolname;"
        fi
        evidence+=$'\n'"- 기관의 비밀번호 최대 사용 일수: $limit"
    else
        evidence="- 비밀번호 만료 설정: 확인 불가"$'\n'"$evidence"
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
