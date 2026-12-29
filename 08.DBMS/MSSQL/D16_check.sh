#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-16
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 하
# @Title       : Windows 인증 모드 사용
# @Description : DB 로그인 시 Windows 인증 모드 적절성 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-16"
ITEM_NAME="Windows 인증 모드 사용"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="적절한 Windows 인증 모드를 적용하여 적합한 복잡성 수준을 유지하기 위함"
GUIDELINE_THREAT="혼합 인증 모드를 사용하고 sa 계정이 활성화되어 있는 경우, 잘 알려진 sa 계정에 대한 계정 추측 공격의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Windows 인증 모드를 사용하고 sa 계정이 비활성화되어 있는 경우 sa 계정 활성화 시 강력한 암호 정책을 설정한 경우"
GUIDELINE_CRITERIA_BAD="혼합 인증 모드를 사용하고, 활성화된 sa 계정에 대한 강력한 암호 정책 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="Windows 인증 모드 사용"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D16:', CONVERT(int, SERVERPROPERTY('IsIntegratedSecurityOnly')),
            ':', is_disabled, ':', is_policy_checked, ':END')
        FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
SQL
}

diagnose() {
    local state mode disabled policy
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 인스턴스의 인증 모드와 기본 관리자 계정 상태를 확인할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D16:([01]):([01]):([01]):END$ ]]; then
        mode="${BASH_REMATCH[1]}" disabled="${BASH_REMATCH[2]}" policy="${BASH_REMATCH[3]}"
        local -a authentication=("혼합 인증" "통합 인증 전용") login_state=("활성" "비활성") policy_state=("미적용" "적용")
        evidence="- 인증 모드: ${authentication[mode]}"$'\n'"- 기본 관리자 로그인: ${login_state[disabled]}"$'\n'"- 비밀번호 정책: ${policy_state[policy]}"
        summary="대상 인증 정책과 기본 관리자 로그인에 적용되는 비밀번호 정책의 강도를 확인하세요."
        if [[ "$mode:$disabled" == "1:1" ]]; then
            result="GOOD" status="양호"
            summary="통합 인증 전용이며 기본 관리자 로그인이 비활성화되어 있습니다."
        elif [[ "$mode:$disabled:$policy" == "0:0:0" ]]; then
            result="VULNERABLE" status="취약"
            summary="혼합 인증 모드에서 활성 기본 관리자 로그인에 비밀번호 정책을 적용하지 않습니다."
        fi
    fi

    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
