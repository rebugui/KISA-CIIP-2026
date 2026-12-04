#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : DB 사용자 계정의 개별적 부여 및 사용
# @Description : DB 접근 시 사용자별로 서로 다른 계정을 사용하는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/dbms_account_sharing.sh"
source "${LIB_DIR}/oracle_catalog.sh"

ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정의 개별적 부여 및 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

# 서비스별로 계정명<TAB>사용 유형 증적을 지정합니다.
# 사용 유형은 INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN입니다.
diagnose() (
    local usage="${CIIP_ORACLE_ACCOUNT_USAGE_EVIDENCE:-}" snapshot
    if [[ -f "$usage" && -r "$usage" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if query_oracle_catalog "${SCRIPT_DIR}/account_usage_inventory.sql" > "$snapshot"; then
            diagnose_dbms_account_sharing "$snapshot" "$usage" ""
            return
        fi
    fi
    diagnose_dbms_account_sharing "" "$usage" ""
)

diagnose
