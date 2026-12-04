#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-25
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고사항 적용
# @Description : 대상 인스턴스의 실행 빌드와 승인된 보안 패치 기준 비교
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-25"

ITEM_NAME="주기적 보안 패치 및 벤더 권고사항 적용"
SEVERITY="상"
GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

mssql_item_sql() {
    cat <<'SQL'
SELECT CONCAT('CIIP:D25:', CONVERT(varchar(128), SERVERPROPERTY('ProductVersion')), ':END');
SQL
}

diagnose() {
    local state build approved="${CIIP_MSSQL_APPROVED_BUILD:-}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 SQL Server 인스턴스의 실행 빌드를 조회할 수 없습니다."
    local pattern='[0-9]+(\.[0-9]+){3}'

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D25:($pattern):END$ ]]; then
        build="${BASH_REMATCH[1]}"
        evidence="대상 SQL Server 실행 빌드 ${build}"
        summary="벤더의 보안 권고를 검토하고 대상 인스턴스에 승인된 전체 빌드를 CIIP_MSSQL_APPROVED_BUILD에 지정하세요."
        if [[ "$approved" =~ ^$pattern$ ]]; then
            evidence+=" / 기관 승인 빌드 ${approved}"
            if [[ "$build" == "$approved" ]]; then
                result="GOOD" status="양호"
                summary="실행 빌드가 기관의 승인 빌드와 일치합니다."
            else
                result="VULNERABLE" status="취약"
                summary="실행 빌드가 이 인스턴스에 지정된 기관의 승인 빌드와 일치하지 않습니다."
            fi
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server running build" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
