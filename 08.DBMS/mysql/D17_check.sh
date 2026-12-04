#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : Audit Table은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : UPDATE 권한을 제어하여 데이터 무단 수정 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-17"
ITEM_NAME="Audit Table은 데이터베이스 관리자 계정으로 접근하도록 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

mysql_item_sql() { mysql_audit_sql; }

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# 감사 파일·테이블·외부 저장소의 실제 접근 주체를 검토한 뒤
# CIIP_MYSQL_AUDIT_ACCESS_REVIEW에 RESTRICTED 또는 EXPOSED를 지정합니다.
diagnose() {
    local stats result="MANUAL" status="수동진단" evidence=""
    local summary="감사 기록의 실제 저장 위치와 유효 접근 권한을 확인하세요."

    if stats="$(mysql_item_rows)" &&
        [[ "$stats" =~ ^([01])$'\t'([01])$'\t'([01])$'\t'([A-Z,]+)$'\t'([01])$ ]]; then
        mysql_rows_ready=1
        evidence="일반 로그 ${BASH_REMATCH[1]}, 감사 플러그인 활성 ${BASH_REMATCH[3]}, 일반·느린 로그 출력 ${BASH_REMATCH[4]}, 전역 sql_log_off ${BASH_REMATCH[5]}"
        case "${CIIP_MYSQL_AUDIT_ACCESS_REVIEW:-}" in
            RESTRICTED)
                result="GOOD"
                status="양호"
                summary="감사 저장소의 유효 접근 권한이 승인된 관리자에게 제한된 것으로 확인했습니다."
                ;;
            EXPOSED)
                result="VULNERABLE"
                status="취약"
                summary="승인되지 않은 계정이 감사 저장소에 접근할 수 있는 것으로 확인했습니다."
                ;;
        esac
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 서버 설정을 조회하지 못했습니다."
        else
            evidence="감사 플러그인·로그 출력 설정 판정에 필요한 조회 결과를 확보하지 못했습니다."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only MySQL audit storage and access evidence" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
