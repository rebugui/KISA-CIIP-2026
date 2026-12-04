#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-22
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 하
# @Title       : 데이터베이스자원제한기능설정
# @Description : RESOURCE_LIMIT를 TRUE로 설정하여 자원의 과도한 사용 방지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/oracle_catalog.sh"

ITEM_ID="D-22"

ITEM_NAME="데이터베이스 자원 제한 기능 설정"
SEVERITY="하"

GUIDELINE_PURPOSE="RESOURCE_LIMIT 값을 TRUE로 설정하여 자원의 과도한 사용을 방지하여 데이터베이스의 안정성을 보장하고, 효율적인 자원 관리를 수행하기 위함"
GUIDELINE_THREAT="자원 제한 기능을 TRUE로 설정하지 않을 경우, 특정 사용자가 과도하게 많은 자원을 소비할 수 있으며 이로 인해 시스템에 과부하가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="RESOURCE_LIMIT 설정이 TRUE로 되어 있는 경우"
GUIDELINE_CRITERIA_BAD="RESOURCE_LIMIT 설정이 FALSE로 되어 있는 경우"
GUIDELINE_REMEDIATION="RESOURCE_LIMIT 설정을 TRUE로 설정 변경"

# Oracle 연결 정보 초기화 (fallback if library not loaded)
ORACLE_USER="${ORACLE_USER:-system}"
ORACLE_PASSWORD="${ORACLE_PASSWORD:-manager}"
ORACLE_HOST="${ORACLE_HOST:-localhost}"
ORACLE_PORT="${ORACLE_PORT:-1521}"
ORACLE_SID="${ORACLE_SID:-ORCL}"
ORACLE_SYSDBA="${ORACLE_SYSDBA:-sys as sysdba}"

diagnose() {
    local output setting
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스에서 RESOURCE_LIMIT의 유효 설정을 조회할 수 있는지 확인하세요."

    if output="$(query_oracle_catalog "${SCRIPT_DIR}/resource_limit_inventory.sql")"; then
        setting="$(awk '/^CIIP:D22:/{print}' <<< "$output")"
        case "$setting" in
            CIIP:D22:TRUE:END)
                result="GOOD" status="양호" evidence="RESOURCE_LIMIT=TRUE"
                summary="조회된 모든 인스턴스에서 RESOURCE_LIMIT이 활성화되어 있습니다."
                ;;
            CIIP:D22:FALSE:END)
                result="VULNERABLE" status="취약" evidence="RESOURCE_LIMIT=FALSE"
                summary="RESOURCE_LIMIT이 꺼진 인스턴스가 있습니다."
                ;;
        esac
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle effective resource limit" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
